/** V10-P2 tenancy visibility + FactGraph bridge; pure, sync, fail-closed. */
import { AUTH_HDR_KEYS, buildEvidenceFactGraph } from '../fact-graph/builder.ts'
import {
  detectShareOrGrantSignals, hasShareOrGrantInput, isAuthDenied, isHttp2xx, isHttpDeniedOrNotFound, isNotFoundOutcome,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange, MintedCanaryInput, RawFactExchangeInput } from '../fact-graph/types.ts'

export interface OracleExchangeLike {
  readonly exchangeId: string; readonly seq?: number; readonly origin: string; readonly method: string; readonly path: string
  readonly query?: Readonly<Record<string, string>>; readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown; readonly status: number; readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string; readonly responseJson?: unknown
  readonly actorPersona: string | null; readonly actorTenant: string | null; readonly actorRole?: string | null
  readonly isShareOrGrantMutation?: boolean
  /** C10: broker credential fingerprint. */
  readonly credentialFingerprint?: string | null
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
/** RC-1: `public` is token-wise (never `publicId`). */
const SHAREY_KEY_RE = /(?:grant|share|member|collaborat|invite|permission|role|acl|access)/

/** R3-05 B10/F1/R5-1/RC-1 per-token key polarity; embedded stems fail closed. */
const AFFIRMATIVE_STEM_RE = /^(?:visib|publish|discover|listed|search|index)/
const PRIVATE_STEM_RE = /^(?:privat|privacy|hidden|unlisted)/
const TRUE_AFFIRMATIVE_STEM_RE = /^(?:visib|publish|discover|listed|search|index|audience|exposure)/
/** RC-1: whole-token `public(ly)` head stem. */
const PUBLIC_STEM_RE = /^public(?:ly)?$/
/** May follow a `public` head (`publicAccess`). */
const PUBLIC_FOLLOW_TOKENS: ReadonlySet<string> = new Set([
  'flag', 'enabled', 'enable', 'access', 'readable', 'writable', 'visible', 'visibility', 'share', 'shared',
])
const NEGATION_PREFIXES: readonly string[] = Object.freeze(['dis', 'non', 'not', 'no', 'un', 'in', 'de'])
/** RC-1: split prefixes (`unPublished`) negate the next stem. */
const NEGATION_TOKENS: ReadonlySet<string> = new Set(['not', 'non', 'no', 'un', 'de', 'dis'])
const AUX_TOKENS: ReadonlySet<string> = new Set(['is', 'has', 'are', 'was', 'should', 'can', 'be'])
const AUX_PREFIXES: readonly string[] = Object.freeze(['is', 'has', 'are', 'was', 'should', 'can', 'be'])
/** UI nouns (`isBackButtonHidden`), unless the routed resource. */
const UI_ELEMENT_TOKENS: ReadonlySet<string> = new Set([
  'button', 'bar', 'header', 'footer', 'icon', 'label', 'badge', 'menu', 'nav', 'modal', 'tooltip', 'field', 'column', 'row',
  'section', 'card', 'progress', 'back', 'next', 'close', 'logo', 'branding', 'powered', 'watermark', 'banner', 'placeholder',
  'input', 'control', 'widget', 'panel', 'tab', 'sidebar',
])
const VISIBILITY_STEMS: readonly string[] = Object.freeze([
  'visib', 'publish', 'discover', 'listed', 'search', 'index', 'privat', 'privacy', 'hidden', 'audience', 'exposure',
  'public',
])
type VisibilityPolarity = 'pos' | 'neg' | 'ambig'
interface StemReading { readonly base: 'pos' | 'neg'; readonly negated: boolean }
/** `signedInVisible` -> `[signed, in, visible]`. */
function splitKeyTokens(raw: string): string[] {
  const out: string[] = []
  for (const part of raw.split(/[^A-Za-z0-9]+/)) {
    if (!part) continue
    const camel = part.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    for (const tok of camel.split(' ')) if (tok) out.push(tok.toLowerCase())
  }
  return out
}
/** RC-1: `public` heads only when last or before flag words. */
function isPublicHeadTokenAt(tokens: readonly string[], index: number): boolean {
  if (!PUBLIC_STEM_RE.test(tokens[index] ?? '')) return false
  for (let j = index + 1; j < tokens.length; j += 1) if (!PUBLIC_FOLLOW_TOKENS.has(tokens[j]!)) return false
  return true
}
/** Raw key carries a semantic whole-token `public` head. */
function keyHasPublicHead(raw: string): boolean {
  const tokens = splitKeyTokens(raw)
  return tokens.some((_, i) => isPublicHeadTokenAt(tokens, i))
}
/** One token (optional negation prefix / auxiliary). */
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
type Nouns = ReadonlySet<string> | undefined
const sing = (t: string): string => t.replace(/s$/, '')
/** A non-empty all-UI-noun side of `hidden` (aux skipped). */
const uiSide = (s: readonly string[], res: Nouns): boolean => {
  const c = s.filter(t => !AUX_TOKENS.has(t))
  return c.length > 0 && c.every(t => !res?.has(sing(t)) && (UI_ELEMENT_TOKENS.has(t) || UI_ELEMENT_TOKENS.has(sing(t))))
}
function visibilityKeyPolarity(raw: string, res: Nouns): VisibilityPolarity | null {
  const tokens = splitKeyTokens(raw)
  if (tokens.length === 0) return null
  if (tokens.length === 1) {
    const token = tokens[0]!
    const reading = stemReading(token, true)
    if (reading) return reading.negated ? flipPolarity(reading.base) : reading.base
    // Embedded stem (`signedinvisible`): ambiguous, fail closed.
    return VISIBILITY_STEMS.some(stem => token.indexOf(stem) > 0) ? 'ambig' : null
  }
  const readings = new Set<'pos' | 'neg'>()
  let pendingNegation = false, sawEmbeddedAmbiguity = false
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i]!
    if (NEGATION_TOKENS.has(token)) { pendingNegation = !pendingNegation; continue }
    if (AUX_TOKENS.has(token)) continue
    if (token === 'hidden' && (uiSide(tokens.slice(0, i), res) || uiSide(tokens.slice(i + 1), res))) { pendingNegation = false; continue }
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
/** Strict boolean spellings. */
const BOOLEAN_LIKE_TRUE: ReadonlySet<string> = new Set(['true', 'yes', 'on', '1'])
const BOOLEAN_LIKE_FALSE: ReadonlySet<string> = new Set(['false', 'no', 'off', '0'])
const PRIVATE_VALUE_RE = /^(?:private|priv|self|owner|hidden|unlisted|false|0|no|none|off)$/i

const ID_CHAR_RE = /[A-Za-z0-9_-]/

export const normStr = (raw: string | null | undefined): string => (typeof raw === 'string' ? raw.trim().toLowerCase() : '')
export const isNamedTenant = (t: string): boolean => t.length > 0 && !PUBLIC_TENANTS.has(t)
/** RFC 3986 dot segment (incl. %2e / %2f / %5c forms). */
const DOT_SEGMENT_RE = /(?:^|[/\\]|%2f|%5c)(?:\.|%2e){1,2}(?:[/\\;?#]|%2f|%5c|$)/i
/** Ambiguous target (k1-fuzz): `#` fragment or dot segment. */
export const ambiguousTarget = (p: string): boolean => p.includes('#') || DOT_SEGMENT_RE.test(p.split('?')[0] ?? '')
const pathOnly = (raw: string): string => ((raw.split('?')[0] ?? '/').replace(/\/+$/, '') || '/')
const sameBasePath = (a: string, b: string): boolean => pathOnly(a) === pathOnly(b)
const isShareSegment = (s: string): boolean => SHARE_GRANT_SEG_A_RE.test(s) || SHARE_GRANT_SEG_B_RE.test(s) || SHARE_GRANT_SEG_C_RE.test(s)

/** Boundary-checked `needle` search (no dynamic RegExp). */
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

/** FactGraph key (`exchangeId#seq`). */
export const oracleFactId = (ex: Pick<OracleExchangeLike, 'exchangeId' | 'seq'>): string =>
  typeof ex.seq === 'number' && Number.isFinite(ex.seq) ? `${ex.exchangeId}#${ex.seq}` : ex.exchangeId

function normHeaders(h?: Readonly<Record<string, string>>): Record<string, string> | null {
  if (!h) return null
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(h)) out[k.trim().toLowerCase()] = v
  return out
}
const optMark = (v: unknown): unknown => (v === undefined ? '__undef__' : v)

/** Seq-sorted graph; identical repeats dedup, conflicts fail closed. */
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
      ex.credentialFingerprint ?? null,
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

/** Denied / not found (HTTP or envelope). */
export const isDeniedOrNotFoundFact = (fact: FactExchange): boolean =>
  isHttpDeniedOrNotFound(fact.status) || isAuthDenied(fact) || isNotFoundOutcome(fact)
  || fact.semanticOutcome === 'denied' || fact.semanticOutcome === 'not_found'

/** Literal marker/canary containment in a `FactExchange` request. */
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
/** Same operation AND object (path/query; body if multiplexed). */
export function sameConcreteTarget(a: FactExchange, b: FactExchange): boolean {
  if (a.operationKey !== b.operationKey || !sameBasePath(a.pathAndQuery, b.pathAndQuery) || queryKey(a.pathAndQuery) !== queryKey(b.pathAndQuery)) {
    return false
  }
  return a.transport === 'rest' || safeSerialize(a.requestJson ?? a.requestBody ?? null) === safeSerialize(b.requestJson ?? b.requestBody ?? null)
}

export function objectHasShareKey(node: unknown, depth = 0, res?: Nouns): boolean {
  if (depth > 5 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(item => objectHasShareKey(item, depth + 1, res))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const norm = k.toLowerCase().replace(/[_-]/g, '')
    if (SHARE_GRANT_KEYS.has(norm) && v !== false && v !== null && v !== 'private' && v !== '') return true
    if (visibilityValueIsPublic(k, v, res) === true) return true
    if (v && typeof v === 'object' && objectHasShareKey(v, depth + 1, res)) return true
  }
  return false
}
/** Not an explicitly private value. */
const valueIsNonPrivate = (v: unknown): boolean => (typeof v === 'boolean' ? !v : nonEmptyGrantValue(v))
/** R3-05 F1: `neg` keys invert only booleans (`"none"` public); `ambig` public if either is. */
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
function visibilityValueIsPublic(rawKey: string, v: unknown, res: Nouns): boolean | null {
  switch (visibilityKeyPolarity(rawKey, res)) {
    case 'pos': return posReading(v)
    case 'neg': return negReading(v)
    case 'ambig': return posReading(v) || negReading(v)
    default: return null
  }
}
/** Public/share intent in a request or anchor response. */
export function objectHasPublicShareIntent(node: unknown, depth = 0, res?: Nouns): boolean {
  if (depth > 6 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(item => objectHasPublicShareIntent(item, depth + 1, res))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const norm = k.toLowerCase().replace(/[_-]/g, ''), publicHead = keyHasPublicHead(k)
    const sharey = SHARE_GRANT_KEYS.has(norm) || SHAREY_KEY_RE.test(norm) || publicHead
    // R3-05 B10/F1: any public visibility polarity is share intent.
    if (visibilityValueIsPublic(k, v, res) === true) return true
    if (sharey) {
      const publicish = typeof v === 'string'
        && (PUBLIC_VALUE_RE.test(v.trim().toLowerCase()) || (v.trim().length > 0 && (SHAREY_KEY_RE.test(norm) || publicHead)))
      if (v === true || publicish) return true
      if (Array.isArray(v) && v.length > 0 && (SHAREY_KEY_RE.test(norm) || publicHead)) return true
      if (v && typeof v === 'object' && Object.keys(v).length > 0 && (SHAREY_KEY_RE.test(norm) || publicHead)) return true
    }
    if (v && typeof v === 'object' && objectHasPublicShareIntent(v, depth + 1, res)) return true
  }
  return false
}
/** BH4-01/C29: `victimId`/`canary` bound the response scan; `scopes` = attested victim ids. */
export function isShareOrGrantFact(
  f0: FactExchange, explicitFlag?: boolean, includeResponse = false, victimId: string | null = null, dflt: ReadonlySet<string> | null = null,
  canary: string | null = null, scopes: readonly string[] = [],
): boolean {
  const strip = (k: string, v: unknown): boolean => typeof v === 'string' && Boolean(dflt?.has(pk(k, v)))
  const fact = ownScopeCaps(dflt?.size ? { ...f0, responseJson: stripWhere(f0.responseJson, strip) } : f0, scopes) // C26
  const pathPart = fact.pathAndQuery.split('?', 1)[0] ?? ''
  if (explicitFlag === true || isShareSegment(pathPart) || isShareSegment(fact.opId)) return true
  const cs = includeResponse && canary ? canaryScope(fact.responseJson, canary, victimId) : null
  const scope = cs ?? (includeResponse && victimId ? victimResponseScope(fact.responseJson, victimId) : null)
  const fullResponse = includeResponse && scope === null
  if (detectShareOrGrantSignals(fact, fullResponse).some(s => s !== 'path_share_grant')) return true
  const res = new Set(splitKeyTokens(`${pathPart} ${fact.opId}`).map(sing))
  const hit = (j: unknown): boolean => objectHasShareKey(j, 0, res) || objectHasPublicShareIntent(j, 0, res)
  if (hit(fact.requestJson) || (fullResponse && hit(fact.responseJson)) || (cs !== null && pubFlag(fact.responseJson, res))) return true
  return scope !== null && responseScopeHasShare(scope, res)
}
/** C29 own-tenant capability arrays: `*id` = attested ids, else caller-relation enums. */
const OUTSIDER_RE = /guest|extern|shar|invit|grant|collab|link/, ID_TAIL_RE = /ids?$/
const plainKey = (k: string): boolean => !OUTSIDER_RE.test(nk(k)) && !publicishScalar(k) && visibilityKeyPolarity(k, undefined) === null
const ownId = (v: unknown, own: ReadonlySet<string>): boolean => isScalar(v) && own.has(normStr(String(v)))
/** Rest: plain non-sharey keys, attested `*id`s, no email. */
const restClean = (n: unknown, own: ReadonlySet<string>, d = 0): boolean => d < 9 && (isScalar(n) ? !String(n).includes('@')
  : Object.entries(n as object).every(([k, v]) => (Array.isArray(n) || (plainKey(k) && !SHAREY_KEY_RE.test(nk(k))
    && (!ID_TAIL_RE.test(nk(k)) || ownId(v, own)))) && restClean(v, own, d + 1)))
const ownCap = (e: unknown, own: ReadonlySet<string>): boolean => isObj(e) && Object.keys(e).some(k => ID_TAIL_RE.test(nk(k)))
  && Object.entries(e).every(([k, v]) => ID_TAIL_RE.test(nk(k)) ? ownId(v, own) : CALLER_RELATION_KEYS.has(nk(k)) && nk(k) !== 'acl'
    && [v].flat().every(x => typeof x === 'string' && ENUM_RE.test(x) && plainKey(x)))
function ownScopeCaps(f: FactExchange, scopes: readonly string[]): FactExchange {
  const own = new Set(scopes.map(normStr).filter(t => isNamedTenant(t) && !t.includes('*'))), body = f.requestBody?.trim()
  if (!own.size || !isObj(f.requestJson) || (body && canonicalBodyText(f.requestJson) !== canonicalBodyText(body))) return f
  const req = stripWhere(f.requestJson, (k, v) => plainKey(k) && Array.isArray(v) && v.length > 0 && v.every(e => ownCap(e, own)))
  return restClean(req, own) && safeSerialize(req) !== safeSerialize(f.requestJson) ? { ...f, requestJson: req, requestBody: null } : f
}

const SAFE_READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
/** R3-05 BH4-02: mutating verb segment. */
const ACTION_SEG_RE = /(?:^|[/_.:-])(?:add|set|update|create|enable|disable|make|assign|change|remove|delete|transfer|invite|grant|share)/i
const PUBLISH_SEG_RE = /(?:^|[/_.:-])publish/i
const OVERRIDE_HDR_RE = /^x-(?:http-)?method(?:-override)?$/i
const gqlSurvivingData = (j: unknown): boolean => (Array.isArray(j) ? j : [j]).some(r => {
  const d = r && typeof r === 'object' ? (r as { data?: unknown }).data : null
  return Boolean(d && typeof d === 'object' && Object.values(d as Record<string, unknown>).some(v => v !== null && v !== undefined))
})
/** BH4-02: succeeded state-changing grant. */
export function isEffectiveGrant(fact: FactExchange, explicitFlag?: boolean): boolean {
  const gqlData = fact.transport === 'graphql' && isHttp2xx(fact.status) && gqlSurvivingData(fact.responseJson)
  const refused = !(isHttp2xx(fact.status) || fact.semanticOutcome === 'ok') || fact.hasTypedDenialError || isDeniedOrNotFoundFact(fact)
  if (!gqlData && refused) return false
  if (!gqlData && fact.semanticOutcome === 'invalid' && !fact.isSubstantive) return false
  const pathPart = fact.pathAndQuery.split('?', 1)[0] ?? ''
  const overridden = /[?&]_method=/i.test(fact.pathAndQuery) || Object.keys(fact.requestHeaders ?? {}).some(h => OVERRIDE_HDR_RE.test(h))
  const safeRead = !overridden && (SAFE_READ_METHODS.has(fact.method.trim().toUpperCase()) || (fact.transport !== 'rest' && fact.isReadOperation))
  if (safeRead && explicitFlag !== true && !SHARE_GRANT_SEG_A_RE.test(pathPart) && !SHARE_GRANT_SEG_A_RE.test(fact.opId)
    && !SHARE_GRANT_SEG_C_RE.test(pathPart) && !ACTION_SEG_RE.test(pathPart) && !PUBLISH_SEG_RE.test(pathPart)
    && !hasShareOrGrantInput({ pathAndQuery: fact.pathAndQuery })) return false
  return isShareOrGrantFact(fact, explicitFlag, false)
}

const VICTIM_ID_KEYS: ReadonlySet<string> = new Set(['id', 'uuid', 'resourceid', 'objectid', 'recordid', 'entityid', 'itemid'])
const ownsId = (rec: Record<string, unknown>, id: string): boolean => Object.entries(rec).some(([k, v]) =>
  VICTIM_ID_KEYS.has(k.toLowerCase().replace(/[_-]/g, '')) && (typeof v === 'string' || typeof v === 'number') && String(v).trim() === id)
const isScalar = (v: unknown): boolean => v === null || typeof v !== 'object'
const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v)
const VIS_SCOPE_RE = /(?:shar|visib|priva|public|audience|exposure|listed|discover)/
/** Id-free metadata (`meta`), no nested id owners. */
const entityFree = (v: unknown, d = 0): boolean => d > 6 || isScalar(v) || (Array.isArray(v)
  ? v.every(x => entityFree(x, d + 1))
  : !ownsAnyId(v as Record<string, unknown>) && Object.values(v as Record<string, unknown>).every(x => entityFree(x, d + 1)))
const ownsAnyId = (rec: Record<string, unknown>): boolean => Object.keys(rec).some(k => VICTIM_ID_KEYS.has(k.toLowerCase().replace(/[_-]/g, '')))
/** R3-05 BH4-01: EVERY outermost `id` owner + ancestors' wide `ownFields`. */
function victimResponseScope(node: unknown, id: string, d = 0, out: unknown[] = []): unknown[] | null {
  if (d > 8 || !node || typeof node !== 'object') return null
  let hit = false
  if (Array.isArray(node)) { for (const x of node) hit = victimResponseScope(x, id, d + 1, out) !== null || hit; return hit ? out : null }
  const rec = node as Record<string, unknown>
  if (ownsId(rec, id)) { out.push(rec); return out }
  for (const v of Object.values(rec)) if (v && typeof v === 'object') hit = victimResponseScope(v, id, d + 1, out) !== null || hit
  if (!hit) return null
  out.push(ownFields(rec, true))
  return out
}
/** Scalars + share keys (narrow: no member roster / non-share caller relation); `wide` adds metadata. */
const ownFields = (rec: object, wide: boolean): unknown => Object.fromEntries(Object.entries(rec).filter(([k, x]) => isScalar(x)
  || (Array.isArray(x) && x.every(isScalar)) || VIS_SCOPE_RE.test(k.toLowerCase()) || (wide && isObj(x) && entityFree(x))
  || (SHAREY_KEY_RE.test(nk(k)) && (wide || narrowKeep(nk(k), x)))))
const narrowKeep = (n: string, x: unknown): boolean =>
  !n.includes('member') && (!CALLER_RELATION_KEYS.has(n) || callerRelationIsShare(n, x))
/** C29: ONE canary victim object (+ container wide, ancestors narrow), else `null`. */
function canaryScope(root: unknown, canary: string, victimId: string | null): unknown[] | null {
  const hits = new Map<string, unknown[]>()
  let bad = !victimId || !root || typeof root !== 'object'
  const walk = (n: object, path: readonly Record<string, unknown>[], d: number): void => {
    if (d > 8) { bad ||= safeSerialize(n).includes(canary); return }
    const p = isObj(n) ? [...path, n] : path
    for (const v of Object.values(n)) {
      if (v && typeof v === 'object') walk(v, p, d + 1)
      else if (v != null && String(v).includes(canary)) {
        if (!isObj(n)) { bad = true; continue }
        const i = p.findIndex(r => ownsId(r, victimId!)) // outermost victim-id owner
        if (i < 0) { bad = true; continue }
        const s = [p[i]!, ...p.slice(0, i).reverse().map((r, k) => ownFields(r, k === 0))]
        hits.set(safeSerialize(s), s)
      }
    }
  }
  if (!bad) walk(root as object, [], 0)
  const [s] = hits.values()
  return bad || hits.size !== 1 ? null : s!
}
/** C29: an affirmative public/shared flag anywhere. */
const pubFlag = (n: unknown, res: Nouns, d = 0): boolean => d < 9 && !isScalar(n) && Object.entries(n as object).some(([k, v]) =>
  pubFlag(v, res, d + 1) || (VIS_SCOPE_RE.test(k.toLowerCase())
  && (visibilityValueIsPublic(k, v, res) === true || (/^(?:is)?shared$/i.test(k) && nonEmptyGrantValue(v)))))
/** Caller-relation keys: scalars are the reader's own access. */
const CALLER_RELATION_KEYS: ReadonlySet<string> = new Set(['permission', 'permissions', 'role', 'roles', 'access', 'acl'])
const STRONG_SHARE_STEMS: readonly string[] = Object.freeze(['share', 'sharing', 'grant', 'collaborat', 'invite'])
const PUBLICISH_TOKENS: ReadonlySet<string> = new Set(['public', 'anyone', 'everyone', 'anonymous', 'anon', 'unauthenticated', 'world', 'all'])
const publicishScalar = (v: unknown): boolean => typeof v === 'string' && splitKeyTokens(v).some(t => PUBLICISH_TOKENS.has(t))
function nonEmptyGrantValue(v: unknown): boolean {
  if (typeof v === 'boolean') return v
  if (typeof v === 'number') return v !== 0
  if (typeof v === 'string') { const s = v.trim(); return s.length > 0 && !PRIVATE_VALUE_RE.test(s) }
  if (Array.isArray(v)) return v.length > 0
  return Boolean(v && typeof v === 'object' && Object.keys(v as Record<string, unknown>).length > 0)
}
/** Capability-map keys (`canRead`): the reader's own rights. */
const CAPABILITY_KEY_RE = /^(?:can|may|has|is|allow|read|write|edit|view|update|delete|create|manage|admin|own|execute|list)/
/** Public-ish scalar, grantee array, `acl`, or (BH4-01) non-capability map entry. */
function callerRelationIsShare(norm: string, v: unknown): boolean {
  if (isScalar(v)) return publicishScalar(v)
  if (norm === 'acl') return nonEmptyGrantValue(v)
  if (Array.isArray(v)) return v.some(x => publicishScalar(x) || (Boolean(x) && typeof x === 'object' && nonEmptyGrantValue(x)))
  return Object.entries(v as Record<string, unknown>).some(([k, x]) => !CAPABILITY_KEY_RE.test(k.toLowerCase()) || publicishScalar(x)
    || (!isScalar(x) && nonEmptyGrantValue(x)))
}
/** Copy without caller-relation keys. */
function withoutCallerRelation(node: unknown, d = 0): unknown {
  if (d > 8 || !node || typeof node !== 'object') return node
  if (Array.isArray(node)) return node.map(x => withoutCallerRelation(x, d + 1))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (!CALLER_RELATION_KEYS.has(k.toLowerCase().replace(/[_-]/g, ''))) out[k] = withoutCallerRelation(v, d + 1)
  }
  return out
}
function responseNodeHasShare(node: unknown, depth: number, res: Nouns): boolean {
  if (depth > 6 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return node.some(item => responseNodeHasShare(item, depth + 1, res))
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const norm = k.toLowerCase().replace(/[_-]/g, '')
    if (visibilityValueIsPublic(k, v, res) === true) return true
    if (CALLER_RELATION_KEYS.has(norm)) {
      if (callerRelationIsShare(norm, v)) return true
    } else if ((SHARE_GRANT_KEYS.has(norm) || STRONG_SHARE_STEMS.some(stem => norm.includes(stem))) && nonEmptyGrantValue(v)) return true
    if (v && typeof v === 'object' && responseNodeHasShare(v, depth + 1, res)) return true
  }
  return false
}
/** Share signals inside the victim scope. */
function responseScopeHasShare(scope: readonly unknown[], res: Nouns): boolean {
  return hasShareOrGrantInput({ requestJson: withoutCallerRelation(scope) }) || responseNodeHasShare(scope, 0, res)
}

/** C26: digit-free enum; boolean text is a flag. */
const ENUM_RE = /^[A-Za-z][A-Za-z_-]{0,47}$/, LINK_RE = /^(?:[a-z][a-z0-9+.-]*:\/\/|\/)/i
const nk = (k: string): string => k.toLowerCase().replace(/[^a-z0-9]/g, '')
const pk = (k: string, v: string): string => `${nk(k)}\u0000${v}`
const isBoolText = (v: string): boolean => { try { return typeof JSON.parse(v.toLowerCase()) === 'boolean' } catch { return false } }
/** Every key/scalar sent; `false` when deep. */
function collectSent(n: unknown, out: Set<string>, d = 0): boolean {
  if (d > 8) return false
  if (n === null || typeof n !== 'object') return n === null || n === undefined || Boolean(out.add(nk(String(n))))
  return Object.entries(n).every(([k, v]) => (Array.isArray(n) || out.add(nk(k))) && collectSent(v, out, d + 1))
}
/** Unsent enums on 'pos' keys; `false` when deep or on unsent links. */
function collectDefaults(n: unknown, sent: ReadonlySet<string>, out: Set<string>, d = 0): boolean {
  if (d > 8) return false
  return !n || typeof n !== 'object' || Object.entries(n).every(([k, v]) => {
    if (typeof v !== 'string') return collectDefaults(v, sent, out, d + 1)
    if (sent.has(nk(v))) return true
    if (LINK_RE.test(v.trim())) return false
    if (!Array.isArray(n) && ENUM_RE.test(v) && !isBoolText(v) && !sent.has(nk(k)) && visibilityKeyPolarity(k, undefined) === 'pos') {
      out.add(pk(k, v))
    }
    return true
  })
}
function stripWhere(n: unknown, drop: (k: string, v: unknown) => boolean, d = 0): unknown {
  if (d > 8 || !n || typeof n !== 'object') return n
  if (Array.isArray(n)) return n.map(x => stripWhere(x, drop, d + 1))
  return Object.fromEntries(Object.entries(n).filter(([k, v]) => !drop(k, v)).map(([k, v]) => [k, stripWhere(v, drop, d + 1)]))
}
/**
 * C26: enum pairs the server DEFAULTED on the victim create (never sent); `null` unless a share-free non-read create, anon
 * 401/403 and an authenticated outsider denied on the probe target (B10a), no anon/outsider success. Booleans kept.
 */
export function serverDefaultedEnums(
  graph: EvidenceFactGraph, pool: readonly OracleExchangeLike[], anchor: FactExchange, probe: FactExchange, raw: OracleExchangeLike,
): ReadonlySet<string> | null {
  const vt = normStr(anchor.tenant), body = typeof anchor.requestBody === 'string' ? anchor.requestBody.trim() : ''
  if (!isNamedTenant(vt) || vt === normStr(probe.tenant) || anchor.isReadOperation || anchor.pathAndQuery.includes('%')) return null
  if (isShareOrGrantFact(anchor, raw.isShareOrGrantMutation, false)) return null
  if (body && (anchor.requestJson == null || canonicalBodyText(anchor.requestJson) !== canonicalBodyText(body))) return null
  const req = (f: FactExchange): string => stableJson([f.actorPersona, f.requestHeaders, f.requestBody])
  const on = pool.map(x => graph.exchangesById.get(oracleFactId(x))).filter((f): f is FactExchange => Boolean(f)
    && f!.exchangeId !== probe.exchangeId && f!.seq > anchor.seq && sameConcreteTarget(f!, probe))
  const anon = on.filter(f => !isNamedTenant(normStr(f.tenant))), out = on.filter(f => !anon.includes(f) && normStr(f.tenant) !== vt)
  const cred = (f: FactExchange): string => stableJson(Object.entries(f.requestHeaders).filter(([h, v]) => AUTH_HDR_KEYS.has(h) && v.trim()).sort())
  // R3-05: credential-free anon refusal; authenticated outsider.
  if (!anon.some(f => isAuthDenied(f) && cred(f) === '[]')) return null
  if (anon.some(f => isHttp2xx(f.status) || f.semanticOutcome === 'ok' || f.isSubstantive)) return null
  const authd = (f: FactExchange): boolean => cred(f) !== '[]' && (f.status === 403 || isNotFoundOutcome(f))
    && (normStr(f.actorPersona) !== normStr(probe.actorPersona) || cred(f) === cred(probe))
  if (!out.some(f => authd(f) && req(f) !== req(probe))) return null
  if (out.some(f => !isDeniedOrNotFoundFact(f) && (isHttp2xx(f.status) || f.semanticOutcome === 'ok'))) return null
  const sent = new Set([nk(probe.tenant ?? ''), nk(probe.actorPersona ?? ''), ...anchor.pathAndQuery.split(/[/?&=]/).map(nk)])
  const dflt = new Set<string>()
  return collectSent(anchor.requestJson, sent) && collectSent(anchor.requestHeaders, sent) && collectDefaults(anchor.responseJson, sent, dflt)
    ? dflt : null
}

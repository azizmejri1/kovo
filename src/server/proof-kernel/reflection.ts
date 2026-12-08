/**
 * Proof Kernel — Single Fail-Closed Reflection & Carrier Normalization Stage (`R3-17`).
 * Pure leaf module (zero runtime imports from other `src/server/*` modules).
 * Owns `normalizeRequestCarrier()` and all oracle echo/anti-reflection predicates.
 */

export interface RequestCarrierInput {
  pathAndQuery?: string | null | undefined; requestBody?: string | null | undefined
  requestJson?: unknown; requestHeaders?: Readonly<Record<string, string>> | null | undefined
}

export interface NormalizeCarrierOptions {
  decodePercent?: boolean
  malformedMode?: 'flag' | 'reject'
  strictJson?: boolean
}

export interface NormalizedRequestCarrier {
  readonly raw: string; readonly malformedEscape: boolean; readonly hadMalformedPercentEscape: boolean
  readonly malformedReason: string | null; readonly malformedJson: boolean
  readonly inputComponents: string[]; readonly transportHeaderComponents: string[]
  readonly combinedDecoded: string; readonly comparable: string; readonly alnumCore: string
  readonly comparables: string[]; readonly alnumCores: string[]; readonly params: Record<string, string>
}

export class MalformedCarrierError extends Error {
  readonly reason: string
  constructor(reason: string) {
    super(`Malformed request carrier (${reason}); anti-reflection fails closed.`)
    this.name = 'MalformedCarrierError'
    this.reason = reason
  }
}

export interface ReflectionEchoStepInput {
  pathAndQuery?: string; requestJson?: unknown; requestBody?: string
  requestHeaders?: Record<string, string> | null; json?: unknown; body?: string
}

export interface ExpressionChallengeShape {
  readonly operandA: number; readonly operandB: number; readonly operator: '*' | '+'; readonly expectedOutput: string
}

export interface SignedUrlResponseInput {
  responseBody?: string | null; responseJson?: unknown; responseHeaders?: Record<string, string> | null
}

export interface RequestReflectionIndex {
  readonly malformedEscape: boolean
  readonly normalizedRequestTokens: readonly string[]
  readonly requestAlnumCores: readonly string[]
}

/** Single authoritative regex for authentication, session, bypass, and signature request headers (`R3-17`). */
export const AUTH_OR_BYPASS_HEADER_RE = /^(?:authorization|proxy-authorization|cookie|x-api-key|api-key|x-auth(?:[-_][a-z0-9_-]+)?|x-access-token|x-token(?:[-_][a-z0-9_-]+)?|x-session(?:[-_][a-z0-9_-]+)?|x-user(?:name|[-_][a-z0-9_-]+)?|x-forwarded-(?:for|host|proto|user|email|groups|roles|uri|url)|x-original-(?:url|uri|forwarded-for)|x-rewrite-url|x-real-ip|x-client-ip|x-remote-(?:user|addr|ip)|x-custom-ip-authorization|x-admin(?:[-_][a-z0-9_-]+)?|x-role(?:s)?|x-impersonate(?:[-_][a-z0-9_-]+)?|x-internal(?:[-_][a-z0-9_-]+)?|x-bypass(?:[-_][a-z0-9_-]+)?|x-middleware-(?:subrequest|invoke)|forwarded|client-ip|true-client-ip|cf-connecting-ip|x-tenant(?:[-_][a-z0-9_-]+)?|x-signature|x-hub-signature(?:[-_][a-z0-9_-]+)?)$/i

/** Single authoritative regex for authentication and bypass query/body parameter keys (`R3-17`). */
export const AUTH_BYPASS_PARAM_KEY_RE = /^(?:token|access_?token|id_?token|auth|auth_?token|jwt|session|session_?id|sid|api_?key|apikey|key|sig|signature|bypass|admin|is_?admin|role|impersonate|as_?user|user|user_id|uid|override|debug|password|passcode|otp|code|assertion|saml|credential|claims)$/i

const TRANSPORT_HEADERS: ReadonlySet<string> = new Set((
  'host content-length content-type accept accept-encoding accept-language connection user-agent date '
  + 'cache-control pragma upgrade-insecure-requests'
).split(' '))
const SEC_FETCH_HEADER_RE = /^sec-fetch-[a-z-]+$/
const SIGNED_URL_SIG_PARAM_RE = /^(?:x-goog-signature|x-amz-signature|signature|sig)$/i
const SIGNED_URL_INLINE_RE = /https?:\/\/[^\s"'<>\\]+/gi
const NONCE_LIKE_RUN_RE = /[A-Za-z0-9_-]{16,}/g
const INVIS_CTRL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u00AD\u034F\u061C\u115F\u1160]/g
const INVIS_FMT_RE = /[\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]/g

const isTransportHeader = (lk: string): boolean => TRANSPORT_HEADERS.has(lk) || SEC_FETCH_HEADER_RE.test(lk)
const isHexDigitCode = (c: number): boolean => (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)
const safeJsonText = (value: unknown): string => { try { return JSON.stringify(value) ?? '' } catch { return '' } }
const decodeCodePoint = (full: string, code: number): string => {
  if (!Number.isInteger(code) || code < 1 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return full
  try { return String.fromCodePoint(code) } catch { return full }
}

/** Shared bounded JSON flattener (`depth <= 6`, `<= 256` leaves). */
export function flattenJson(value: unknown, prefix = '', depth = 0, out = new Map<string, string>()): Map<string, string> {
  if (out.size >= 256 || depth > 6 || value === null || value === undefined) return out
  if (Array.isArray(value)) {
    for (let i = 0; i < Math.min(value.length, 16); i += 1) flattenJson(value[i], `${prefix}[${i}]`, depth + 1, out)
  } else if (typeof value === 'object') {
    for (const [k, child] of Object.entries(value as Record<string, unknown>)) flattenJson(child, prefix ? `${prefix}.${k}` : k, depth + 1, out)
  } else {
    out.set(prefix, String(value))
  }
  return out
}

/** Strip HTML comments (`<!-- ... -->`) in linear O(n) time. */
export function stripHtmlComments(html: string): string {
  let out = '', pos = 0
  while (pos < html.length) {
    const start = html.indexOf('<!--', pos)
    if (start < 0) { out += html.slice(pos); break }
    out += html.slice(pos, start)
    const end = html.indexOf('-->', start + 4)
    if (end < 0) break
    pos = end + 3
  }
  return out
}

/** Decode HTML named and numeric (decimal + hex) entities (up to 2 passes). */
export function decodeHtmlAndNumericEntities(input: string): string {
  if (!input.includes('&')) return input
  let out = input
  for (let pass = 0; pass < 2; pass += 1) {
    const next = out
      .replace(/&#0*(\d{1,7});/g, (f, n: string) => decodeCodePoint(f, Number(n)))
      .replace(/&#x0*([0-9a-f]{1,6});/gi, (f, h: string) => decodeCodePoint(f, Number.parseInt(h, 16)))
      .replace(/&nbsp;/gi, ' ').replace(/&quot;/gi, '"').replace(/&apos;/gi, "'")
      .replace(/&lt;/gi, '<').replace(/&gt;/gi, '>').replace(/&amp;/gi, '&')
    if (next === out) break
    out = next
  }
  return out
}

function decodePercentSafe(raw: string, plusAsSpace: boolean, strictBarePercent: boolean): { decoded: string; malformedReason: string | null } {
  const bounded = raw.slice(0, 64 * 1024)
  let current = plusAsSpace ? bounded.replace(/\+/g, ' ') : bounded
  let malformedReason: string | null = null
  for (let pass = 0; pass < 3 && current.includes('%'); pass += 1) {
    let out = '', changed = false, i = 0
    const hasValidHexPercent = /%[0-9a-fA-F]{2}/.test(current)
    while (i < current.length) {
      if (current[i] !== '%') { out += current[i]!; i += 1; continue }
      if (i + 2 >= current.length || !isHexDigitCode(current.charCodeAt(i + 1)) || !isHexDigitCode(current.charCodeAt(i + 2))) {
        const looksMalformed = i + 1 < current.length && (/[g-zG-Z]/.test(current[i + 1]!)
          || (isHexDigitCode(current.charCodeAt(i + 1)) && (i + 2 >= current.length || !isHexDigitCode(current.charCodeAt(i + 2)))))
        const truncated = i + 1 >= current.length
        if (pass === 0 ? (strictBarePercent || hasValidHexPercent || looksMalformed || truncated) : (looksMalformed || truncated)) {
          malformedReason ??= 'malformed_percent_escape'
        }
        out += '%'; i += 1; continue
      }
      let runEnd = i
      while (runEnd + 2 < current.length && current[runEnd] === '%'
        && isHexDigitCode(current.charCodeAt(runEnd + 1)) && isHexDigitCode(current.charCodeAt(runEnd + 2))) runEnd += 3
      const run = current.slice(i, runEnd)
      try {
        const dec = decodeURIComponent(run)
        out += dec; if (dec !== run) changed = true
      } catch {
        malformedReason ??= 'invalid_utf8_percent_escape'
        for (let k = i; k < runEnd; k += 3) {
          const b = Number.parseInt(current.slice(k + 1, k + 3), 16)
          if (b >= 0x09 && b <= 0x7e) { out += String.fromCharCode(b); changed = true } else out += current.slice(k, k + 3)
        }
      }
      i = runEnd
    }
    current = out; if (!changed) break
  }
  return { decoded: current, malformedReason }
}

const decodePercentLenient = (raw: string, plusAsSpace = false): string => decodePercentSafe(raw, plusAsSpace, false).decoded

function decodeUnicodeAndBackslashEscapes(raw: string): { decoded: string; malformedReason: string | null } {
  if (!raw.includes('\\')) return { decoded: raw, malformedReason: null }
  const malformedReason = /\\u(?![0-9a-fA-F]{4}|\{[0-9a-fA-F]{1,6}\})/.test(raw) ? 'malformed_unicode_escape' : null
  const decoded = raw
    .replace(/\\u\{([0-9a-f]{1,6})\}/gi, (f, h: string) => decodeCodePoint(f, Number.parseInt(h, 16)))
    .replace(/\\u([0-9a-f]{4})/gi, (_f, h: string) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/\\x([0-9a-f]{2})/gi, (_f, h: string) => String.fromCharCode(Number.parseInt(h, 16)))
    .replace(/\\(["'\\/])/g, '$1').replace(/\\[nrt]/g, ' ')
  return { decoded, malformedReason }
}

const stripZeroWidthAndInvisible = (input: string): string =>
  input.replace(INVIS_CTRL_RE, '').replace(INVIS_FMT_RE, '').replace(/\p{Cf}/gu, '')

function stripMarkupTagsLinear(input: string): string {
  let current = input
  for (let pass = 0; pass < 3; pass += 1) {
    const wc = stripHtmlComments(current)
    let out = '', i = 0
    while (i < wc.length) {
      const ch = wc[i]!
      if (ch === '<') {
        const nx = wc[i + 1] ?? ''
        if ((nx >= 'a' && nx <= 'z') || (nx >= 'A' && nx <= 'Z') || nx === '/' || nx === '!' || nx === '?') {
          let closeIdx = -1
          for (let j = i + 1, lim = Math.min(wc.length, i + 512); j < lim; j += 1) {
            if (wc[j] === '>') { closeIdx = j; break }
            if (wc[j] === '<') break
          }
          if (closeIdx > i) { i = closeIdx + 1; continue }
        }
      }
      out += ch; i += 1
    }
    if (out === current) break
    current = out
  }
  return current
}

function decodeAndFold(value: string, decodePercent: boolean, plusAsSpace: boolean, strictBarePercent: boolean): {
  decoded: string; foldedClean: string; malformedReason: string | null
} {
  const uni = decodeUnicodeAndBackslashEscapes(value.slice(0, 64 * 1024))
  const pct = decodePercent ? decodePercentSafe(uni.decoded, plusAsSpace, strictBarePercent) : { decoded: uni.decoded, malformedReason: null }
  const decoded = decodeHtmlAndNumericEntities(pct.decoded)
  return { decoded, foldedClean: stripZeroWidthAndInvisible(decoded.normalize('NFKC')), malformedReason: uni.malformedReason ?? pct.malformedReason }
}

function normalizeFragment(value: string, decodePercent: boolean, plusAsSpace: boolean, strictBarePercent: boolean): {
  decoded: string; comparable: string; alnumCore: string; malformedReason: string | null
} {
  const base = decodeAndFold(value, decodePercent, plusAsSpace, strictBarePercent)
  const comparable = stripMarkupTagsLinear(base.foldedClean).replace(/\s+/g, ' ').trim().toLowerCase()
  return { decoded: base.decoded, comparable, alnumCore: comparable.replace(/[^a-z0-9]/g, ''), malformedReason: base.malformedReason }
}

function collectJsonLeavesWithPaths(value: unknown, outLeaves: string[], outParams: Record<string, string>, prefix = '', depth = 0): void {
  if (depth > 8 || outLeaves.length >= 256 || value === null || value === undefined) return
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    const s = String(value); outLeaves.push(s); outParams[prefix ? `body:${prefix}` : 'body:$'] = s; return
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < Math.min(value.length, 64); i += 1) collectJsonLeavesWithPaths(value[i], outLeaves, outParams, `${prefix}[${i}]`, depth + 1)
  } else if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      outLeaves.push(k); collectJsonLeavesWithPaths(v, outLeaves, outParams, prefix ? `${prefix}.${k}` : k, depth + 1)
    }
  }
}

function finalizeCarrier(carrier: NormalizedRequestCarrier, options?: NormalizeCarrierOptions): NormalizedRequestCarrier {
  if (options?.malformedMode === 'reject' && carrier.malformedEscape) throw new MalformedCarrierError(carrier.malformedReason ?? 'malformed_carrier')
  return carrier
}

function extractBodyTextFromInput(input: RequestCarrierInput): string {
  if (typeof input.requestBody === 'string') return input.requestBody
  if (typeof input.requestJson === 'string') return input.requestJson
  return input.requestJson !== undefined ? safeJsonText(input.requestJson) : ''
}

type CarrierPushFn = (raw: string, plusAsSpace: boolean, strictBarePercent: boolean, decodePct?: boolean) => string

function ingestAmpPairs(raw: string, keyPrefix: string, pushInput: CarrierPushFn, params: Record<string, string>): void {
  for (const pair of raw.split('&')) {
    if (!pair) continue
    const eq = pair.indexOf('=')
    const dk = pushInput(eq >= 0 ? pair.slice(0, eq) : pair, true, true)
    const dv = eq >= 0 ? pushInput(pair.slice(eq + 1), true, true) : ''
    if (dk) params[`${keyPrefix}${dk}`] = dv
  }
}

function ingestCarrierHeaders(
  headers: Readonly<Record<string, string>> | null | undefined,
  decodePercent: boolean,
  pushInput: CarrierPushFn,
  out: { headerLines: string[]; transportHeaderComponents: string[]; comparables: string[]; alnumCores: string[]; setMalformed: (r: string) => void },
): string {
  let contentType = ''
  for (const [k, v] of Object.entries(headers ?? {})) {
    const lk = k.trim().toLowerCase(), sv = String(v ?? '')
    out.headerLines.push(`${k}:${sv}`)
    if (lk === 'content-type') contentType = sv.toLowerCase()
    if (isTransportHeader(lk)) {
      if (!sv) continue
      out.transportHeaderComponents.push(sv)
      const frag = normalizeFragment(sv, decodePercent, false, false)
      if (frag.malformedReason) out.setMalformed(frag.malformedReason)
      if (frag.decoded !== sv) out.transportHeaderComponents.push(frag.decoded)
      if (frag.comparable) out.comparables.push(frag.comparable)
      if (frag.alnumCore) out.alnumCores.push(frag.alnumCore)
    } else if (sv) {
      pushInput(sv, false, false)
    }
  }
  return contentType
}

function ingestCarrierBody(
  input: RequestCarrierInput,
  rawBody: string,
  contentType: string,
  strictJson: boolean,
  pushInput: CarrierPushFn,
  out: { inputComponents: string[]; params: Record<string, string>; setMalformed: (r: string) => void },
): boolean {
  let malformedJson = false
  if (rawBody) {
    const trimmed = rawBody.trim()
    const isForm = contentType.includes('application/x-www-form-urlencoded')
      || (!contentType.includes('json') && !trimmed.startsWith('{') && !trimmed.startsWith('[') && !trimmed.startsWith('<')
        && !trimmed.startsWith('--') && trimmed.includes('=') && !trimmed.includes('\n'))
    const looksJson = contentType.includes('json') || trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed.startsWith('"')
    if (isForm) {
      ingestAmpPairs(rawBody, 'body:', pushInput, out.params)
    } else if (looksJson) {
      const rawUni = decodeUnicodeAndBackslashEscapes(rawBody)
      if (rawUni.malformedReason) out.setMalformed(rawUni.malformedReason)
      else if (rawUni.decoded !== rawBody) out.inputComponents.push(rawUni.decoded)
      try {
        const leaves: string[] = []
        collectJsonLeavesWithPaths(JSON.parse(rawBody), leaves, out.params)
        for (const leaf of leaves) pushInput(leaf, false, false)
        pushInput(rawBody, false, false, false)
      } catch {
        malformedJson = true
        if (strictJson) out.setMalformed('malformed_json_body')
        pushInput(rawBody, false, false)
      }
    } else {
      out.params['body:$'] = rawBody
      pushInput(rawBody, false, false)
    }
  } else if (input.requestJson !== undefined && typeof input.requestJson !== 'string') {
    const leaves: string[] = []
    collectJsonLeavesWithPaths(input.requestJson, leaves, out.params)
    for (const leaf of leaves) pushInput(leaf, false, false)
  }
  return malformedJson
}

/** R3-05 review: an object-id query key (`id`/`uuid`/`slug`, `*_id`, `*Id`) carried by BOTH requests with different values. */
export function swapsQueryObjectId(a: string | null | undefined, b: string | null | undefined): boolean {
  const ids = (s: string | null | undefined) => new Map((s ?? '').split('#')[0]!.split('?').slice(1).join('?').split('&')
    .map(p => p.split('=', 2)).filter(([k]) => /^(?:\w+[_-])?(?:id|uuid|slug)$|[a-z\d]Id$/.test(k!)) as [string, string][])
  const pb = ids(b)
  return [...ids(a)].some(([k, v]) => pb.has(k) && pb.get(k) !== v)
}

/** Single canonical fail-closed request carrier normalizer (`R3-17`, merging `R4-C-2`, `R4-C-3`, `R4-C-6`). */
export function normalizeRequestCarrier(input: RequestCarrierInput | string, options?: NormalizeCarrierOptions): NormalizedRequestCarrier {
  const decodePercent = options?.decodePercent !== false, strictJson = options?.strictJson !== false
  if (typeof input === 'string') {
    const frag = normalizeFragment(input, decodePercent, false, true), malformedEscape = frag.malformedReason !== null
    return finalizeCarrier({
      raw: input.slice(0, 64 * 1024), malformedEscape, hadMalformedPercentEscape: malformedEscape,
      malformedReason: frag.malformedReason, malformedJson: false,
      inputComponents: input ? [input, ...(frag.decoded !== input ? [frag.decoded] : [])] : [],
      transportHeaderComponents: [], combinedDecoded: frag.decoded, comparable: frag.comparable, alnumCore: frag.alnumCore,
      comparables: frag.comparable ? [frag.comparable] : [], alnumCores: frag.alnumCore ? [frag.alnumCore] : [], params: {},
    }, options)
  }

  const inputComponents: string[] = [], transportHeaderComponents: string[] = []
  const comparables: string[] = [], alnumCores: string[] = [], headerLines: string[] = []
  const params: Record<string, string> = {}
  let malformedReason: string | null = null
  const setMalformed = (r: string) => { malformedReason ??= r }

  const pushInput: CarrierPushFn = (raw, plusAsSpace, strictBarePercent, decodePct) => {
    if (!raw) return ''
    inputComponents.push(raw)
    const frag = normalizeFragment(raw, decodePct ?? decodePercent, plusAsSpace, strictBarePercent)
    if (frag.malformedReason) setMalformed(frag.malformedReason)
    if (frag.decoded !== raw) inputComponents.push(frag.decoded)
    if (frag.comparable) comparables.push(frag.comparable)
    if (frag.alnumCore) alnumCores.push(frag.alnumCore)
    return frag.decoded
  }

  const pq = input.pathAndQuery ?? ''
  if (pq) {
    const withoutHash = pq.split('#', 1)[0] ?? ''
    const qIdx = withoutHash.indexOf('?')
    const rawPath = qIdx >= 0 ? withoutHash.slice(0, qIdx) : withoutHash
    const rawQuery = qIdx >= 0 ? withoutHash.slice(qIdx + 1) : ''
    for (const seg of rawPath.split('/')) if (seg) pushInput(seg, false, true)
    if (rawQuery) ingestAmpPairs(rawQuery, '', pushInput, params)
  }

  const contentType = ingestCarrierHeaders(input.requestHeaders, decodePercent, pushInput, {
    headerLines, transportHeaderComponents, comparables, alnumCores, setMalformed,
  })
  const rawBody = extractBodyTextFromInput(input)
  const malformedJson = ingestCarrierBody(input, rawBody, contentType, strictJson, pushInput, { inputComponents, params, setMalformed })
  const malformedEscape = malformedReason !== null
  return finalizeCarrier({
    raw: `${pq}\n${headerLines.join('\n')}\n${rawBody}`.slice(0, 64 * 1024),
    malformedEscape, hadMalformedPercentEscape: malformedEscape, malformedReason, malformedJson,
    inputComponents, transportHeaderComponents, combinedDecoded: inputComponents.join('\n'),
    comparable: comparables.join(' ').replace(/\s+/g, ' ').trim(), alnumCore: alnumCores.join(''), comparables, alnumCores, params,
  }, options)
}

/** Convenience deletion-normalized alphanumeric core helper backed by `normalizeRequestCarrier`. */
export const deletionNormalizeComparable = (value: string): string => normalizeRequestCarrier(value).alnumCore

/** Canonicalize text for echo comparison while preserving HTML tag boundaries on error pages. */
export const normalizeEchoComparable = (value: string): string =>
  decodeAndFold(value, true, false, false).foldedClean.replace(/\s+/g, ' ').trim().toLowerCase()

function tokenizeAmpPairs(raw: string, includeBare: boolean, add: (val: string | null | undefined) => void): void {
  const vals: string[] = []
  for (const pair of raw.split('&')) {
    if (!pair) continue
    const eq = pair.indexOf('=')
    if (eq >= 0) {
      const rk = pair.slice(0, eq), rv = pair.slice(eq + 1), decVal = decodePercentLenient(rv, true)
      add(decodePercentLenient(rk, true)); add(rv); add(rv.replace(/\+/g, ' ')); add(decVal)
      if (decVal) vals.push(decVal)
    } else if (includeBare) {
      const dec = decodePercentLenient(pair, true)
      add(pair); add(dec); if (dec) vals.push(dec)
    }
  }
  if (vals.length > 1) add(vals.join(''))
}

function tokenizeNonJsonRequestBody(rawBody: string, add: (val: string | null | undefined) => void): void {
  const bounded = rawBody.slice(0, 32 * 1024)
  add(bounded)
  const trimmed = bounded.trim()
  if (!trimmed) return
  if (trimmed.startsWith('--') && /\r?\n\r?\n/.test(trimmed)) {
    const nl = trimmed.search(/\r?\n/)
    const boundary = nl > 2 ? trimmed.slice(0, nl).trim() : null
    if (boundary && boundary.length <= 128) {
      for (const part of trimmed.split(boundary)) {
        const sep = part.search(/\r?\n\r?\n/)
        if (sep < 0) continue
        add(part.slice(sep).replace(/^\r?\n\r?\n/, '').replace(/\r?\n$/, ''))
        for (const m of part.slice(0, sep).matchAll(/(?:name|filename)="([^"]{1,512})"/gi)) add(m[1])
      }
    }
  }
  if (trimmed.startsWith('<')) {
    for (const m of trimmed.matchAll(/<!\[CDATA\[([\s\S]{1,4096}?)\]\]>/g)) add(m[1])
    for (const m of trimmed.matchAll(/>([^<]{1,4096})</g)) { const t = decodeHtmlAndNumericEntities(m[1]!.trim()); if (t) add(t) }
    for (const m of trimmed.matchAll(/=\s*(?:"([^"]{1,1024})"|'([^']{1,1024})')/g)) {
      const a = decodeHtmlAndNumericEntities((m[1] ?? m[2] ?? '').trim()); if (a) add(a)
    }
  }
  if (trimmed.includes('=')) {
    try { for (const [k, v] of new URLSearchParams(trimmed).entries()) { add(k); add(v) } } catch { /* fallback below */ }
    tokenizeAmpPairs(trimmed, false, add)
  }
}

/** Extract all request-side tokens across path, query, JSON, form/XML/multipart, headers, and cookies. */
export function extractRequestEchoTokens(step: ReflectionEchoStepInput): string[] {
  const tokens = new Set<string>()
  const add = (value: string | null | undefined): void => {
    if (!value) return
    const trimmed = value.trim()
    if (trimmed.length < 4) return
    tokens.add(trimmed)
    const dec = decodePercentLenient(trimmed)
    if (dec.length >= 4) tokens.add(dec)
  }
  if (step.pathAndQuery) {
    add(step.pathAndQuery)
    const qIdx = step.pathAndQuery.indexOf('?')
    const rawPath = qIdx >= 0 ? step.pathAndQuery.slice(0, qIdx) : step.pathAndQuery
    for (const seg of rawPath.split('/').filter(Boolean)) { add(seg); add(seg.replace(/\+/g, ' ')) }
    if (qIdx >= 0) tokenizeAmpPairs(step.pathAndQuery.slice(qIdx + 1), true, add)
    try { for (const [k, v] of new URL(step.pathAndQuery, 'http://kovo.invalid').searchParams.entries()) { add(k); add(v) } } catch { /* captured above */ }
  }
  if (step.requestJson !== undefined) {
    if (typeof step.requestJson === 'string') {
      tokenizeNonJsonRequestBody(step.requestJson, add)
    } else {
      const jsonValues: string[] = []
      for (const v of flattenJson(step.requestJson).values()) { add(v); if (v) jsonValues.push(v) }
      if (jsonValues.length > 1) add(jsonValues.join(''))
    }
  }
  if (typeof step.requestBody === 'string' && step.requestBody.length > 0) tokenizeNonJsonRequestBody(step.requestBody, add)
  for (const [name, val] of Object.entries(step.requestHeaders ?? {})) {
    add(val)
    if (name.toLowerCase() !== 'cookie') continue
    for (const pair of val.split(';')) {
      const tp = pair.trim(); add(tp)
      const eq = tp.indexOf('=')
      if (eq >= 0) { const cv = tp.slice(eq + 1).trim(); add(cv); add(cv.replace(/\+/g, ' ')) }
    }
  }
  return [...tokens].sort((a, b) => b.length - a.length)
}

/** True when `step`'s request carrier has any malformed percent or JSON unicode escape (fail-closed). */
export const hasMalformedRequestCarrier = (step: ReflectionEchoStepInput): boolean => normalizeRequestCarrier({
  pathAndQuery: step.pathAndQuery ?? null, requestBody: step.requestBody ?? null,
  requestJson: step.requestJson, requestHeaders: step.requestHeaders ?? null,
}).malformedEscape

/** Strip echoed request carrier tokens from `step`'s response before fingerprint matching (`R4-C-3` / `H-16`). */
export function stripRequestEchoes(step: ReflectionEchoStepInput): string {
  let text = `${step.body ?? ''}\n${step.json === undefined ? '' : safeJsonText(step.json)}`.slice(0, 32 * 1024)
  const rawTokens = extractRequestEchoTokens(step)
  for (const token of rawTokens) {
    const escapedJson = JSON.stringify(token).slice(1, -1)
    const baseHtml = token.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;')
    for (const variant of new Set([
      token, decodePercentLenient(token), encodeURIComponent(token), escapedJson,
      baseHtml.replaceAll("'", '&#39;'), baseHtml.replaceAll("'", '&#039;'),
    ])) if (variant.length >= 4) text = text.split(variant).join(' ')
  }
  let normalized = normalizeEchoComparable(text)
  const normTokens = new Set<string>()
  for (const rawTok of rawTokens) {
    const basic = normalizeEchoComparable(rawTok); if (basic.length >= 4) normTokens.add(basic)
    const deleted = normalizeRequestCarrier(rawTok).comparable; if (deleted.length >= 4) normTokens.add(deleted)
  }
  for (const nt of [...normTokens].sort((a, b) => b.length - a.length)) if (normalized.includes(nt)) normalized = normalized.split(nt).join(' ')
  return normalized
}

/** Build a reusable per-step anti-reflection containment index (backed by `normalizeRequestCarrier`). */
export function buildRequestReflectionIndex(step: ReflectionEchoStepInput): RequestReflectionIndex {
  const malformedEscape = hasMalformedRequestCarrier(step)
  const normalizedRequestTokens: string[] = [], requestAlnumCores: string[] = []
  for (const rawTok of extractRequestEchoTokens(step)) {
    const basic = normalizeEchoComparable(rawTok); if (basic.length >= 4) normalizedRequestTokens.push(basic)
    const norm = normalizeRequestCarrier(rawTok)
    if (norm.comparable.length >= 4) normalizedRequestTokens.push(norm.comparable)
    if (norm.alnumCore.length >= 4) requestAlnumCores.push(norm.alnumCore)
  }
  return { malformedEscape, normalizedRequestTokens, requestAlnumCores }
}

/** Containment anti-reflection predicate (returns true / fail-closed if echoed or carrier malformed). */
export function isMatchEchoedFromRequest(index: RequestReflectionIndex, matchedText: string): boolean {
  if (index.malformedEscape) return true
  const normMatch = normalizeEchoComparable(matchedText)
  if (normMatch.length >= 4 && index.normalizedRequestTokens.some(t => t.includes(normMatch))) return true
  const coreMatch = deletionNormalizeComparable(matchedText)
  return coreMatch.length >= 4 && index.requestAlnumCores.some(c => c.includes(coreMatch))
}

function maskExpressionOperands(text: string, challenge: ExpressionChallengeShape): string {
  const a = String(challenge.operandA), b = String(challenge.operandB)
  if (!a || !b) return text
  let out = '', cursor = 0, searchFrom = 0
  while (searchFrom <= text.length - a.length) {
    const pos = text.indexOf(a, searchFrom)
    if (pos === -1) break
    let i = pos + a.length, opMatched = false
    while (i < text.length && /\s/.test(text[i]!)) i += 1
    if (challenge.operator === '+') { if (text[i] === '+') { i += 1; opMatched = true } }
    else if (text[i] === '\\' && text[i + 1] === '*') { i += 2; opMatched = true }
    else if (text[i] === '*') { i += 1; opMatched = true }
    if (opMatched) {
      while (i < text.length && /\s/.test(text[i]!)) i += 1
      if (text.startsWith(b, i)) { out += `${text.slice(cursor, pos)} `; cursor = i + b.length; searchFrom = cursor; continue }
    }
    searchFrom = pos + 1
  }
  return cursor === 0 ? text : out + text.slice(cursor)
}

function isOrderedSubsequence(needle: string, haystack: string): boolean {
  if (!needle) return false
  let j = 0
  for (let i = 0; i < haystack.length && j < needle.length; i += 1) if (haystack[i] === needle[j]) j += 1
  return j === needle.length
}

const stripInertSanitizerChars = (v: string): string =>
  stripMarkupTagsLinear(stripZeroWidthAndInvisible(decodeHtmlAndNumericEntities(v).normalize('NFKC')))

/** Anti-reflection predicate for host-minted evaluated-expression challenges (`R4-C-2`). */
export function carrierReflectsExpressionOutput(carrier: NormalizedRequestCarrier, challenge: ExpressionChallengeShape): boolean {
  if (carrier.malformedEscape) return true
  const expected = challenge.expectedOutput, expectedDigits = expected.replace(/[^0-9]/g, '')
  if (!expected || !expectedDigits) return true
  for (const comp of carrier.inputComponents) {
    if (comp.includes(expected)) return true
    const cleaned = stripInertSanitizerChars(comp)
    if (cleaned.includes(expected) || cleaned.replace(/[^0-9]/g, '').includes(expectedDigits)) return true
    if (isOrderedSubsequence(expectedDigits, maskExpressionOperands(cleaned, challenge).replace(/[^0-9]/g, ''))) return true
  }
  const joinedCleaned = stripInertSanitizerChars(carrier.combinedDecoded)
  if (joinedCleaned.includes(expected) || joinedCleaned.replace(/[^0-9]/g, '').includes(expectedDigits)) return true
  return carrier.transportHeaderComponents.some(th => th.includes(expected) || stripInertSanitizerChars(th).includes(expected))
}

/** Extract signed URL and signature needles from an HTTP response for anti-reflection checks. */
export function extractSignedUrlNeedlesFromResponse(exchange: SignedUrlResponseInput): string[] {
  const haystacks: string[] = []
  if (typeof exchange.responseBody === 'string' && exchange.responseBody) haystacks.push(exchange.responseBody)
  if (exchange.responseJson !== undefined) { const s = safeJsonText(exchange.responseJson); if (s) haystacks.push(s) }
  for (const v of Object.values(exchange.responseHeaders ?? {})) if (v) haystacks.push(v)
  const needles = new Set<string>()
  for (const text of haystacks) {
    for (const m of text.matchAll(SIGNED_URL_INLINE_RE)) {
      const rawUrl = m[0].replace(/[),.;]+$/, '')
      if (rawUrl.length >= 24) needles.add(rawUrl)
      try {
        for (const [k, v] of new URL(rawUrl).searchParams.entries()) {
          if (!SIGNED_URL_SIG_PARAM_RE.test(k) || v.length < 16) continue
          needles.add(v)
          const dec = decodePercentLenient(v); if (dec.length >= 16) needles.add(dec)
        }
      } catch { /* ignore malformed URL */ }
    }
  }
  return [...needles]
}

/** Single canonical signed-URL / cryptographic-signature anti-reflection predicate (`R4-C-6` / `R3-17`). */
export function carrierEchoesSignedUrlNeedles(carrier: NormalizedRequestCarrier, needles: readonly string[]): boolean {
  if (carrier.malformedEscape) return true
  const expanded: string[] = []
  for (const needle of needles) {
    if (needle.length < 16) continue
    expanded.push(needle)
    const dec = decodePercentSafe(needle, false, false)
    if (!dec.malformedReason && dec.decoded !== needle && dec.decoded.length >= 16) expanded.push(dec.decoded)
  }
  if (expanded.length === 0) return false
  const allComponents = [...carrier.inputComponents, ...carrier.transportHeaderComponents, carrier.combinedDecoded]
  for (const needle of expanded) {
    const normNeedle = normalizeRequestCarrier(needle, { decodePercent: false }), cleanedNeedle = stripInertSanitizerChars(needle)
    if (carrier.raw.includes(needle)) return true
    if (normNeedle.comparable.length >= 16 && carrier.comparables.some(c => c.includes(normNeedle.comparable))) return true
    if (normNeedle.alnumCore.length >= 16 && carrier.alnumCores.some(c => c.includes(normNeedle.alnumCore))) return true
    if (allComponents.some(c => c && (c.includes(needle) || stripInertSanitizerChars(c).includes(cleanedNeedle)))) return true
  }
  return false
}

/** Shared traversal/path-separator differential check over two normalized carriers (`R4-C-6` / `R3-17`). */
export function hasTraversalOrSeparatorDifferential(
  ctlCarrier: NormalizedRequestCarrier,
  prbCarrier: NormalizedRequestCarrier,
  mode: 'single_param' | 'any_component' = 'single_param',
): boolean {
  if (mode === 'any_component') {
    const ctlSet = new Set(ctlCarrier.inputComponents.map(c => c.toLowerCase()))
    return prbCarrier.inputComponents.some(comp => !ctlSet.has(comp.toLowerCase()) && /(?:\.\.|[\\/])/.test(comp))
  }
  const allKeys = [...new Set([...Object.keys(ctlCarrier.params), ...Object.keys(prbCarrier.params)])]
  if (allKeys.length === 0) return false
  const diffKeys = allKeys.filter(k => (ctlCarrier.params[k] ?? '') !== (prbCarrier.params[k] ?? ''))
  if (diffKeys.length !== 1) return false
  const ctlVal = ctlCarrier.params[diffKeys[0]!] ?? '', prbVal = prbCarrier.params[diffKeys[0]!] ?? ''
  const prbNorm = normalizeRequestCarrier(prbVal, { decodePercent: true }).comparable
  if (prbVal.includes('..') || prbNorm.includes('..')) return true
  if (!/[\\/]/.test(ctlVal) && (/[\\/]/.test(prbVal) || /[\\/]/.test(prbNorm))) return true
  return ctlVal.length > 0 && prbVal.startsWith(ctlVal) && /[\\/]/.test(prbVal.slice(ctlVal.length))
}

const looksVolatileValue = (text: string): boolean =>
  /(?=.*[A-Za-z])(?=.*[0-9])[A-Za-z0-9_-]{8,}/.test(text) || /[0-9a-f]{12,}/i.test(text)

function stripInjectedAndNonces(text: string, injected: readonly string[]): string {
  let out = text
  for (const v of injected) if (v) out = out.split(v).join('')
  return out.replace(NONCE_LIKE_RUN_RE, '').trim()
}

/** Boolean-differential anti-reflection predicate (`R3-17`). */
export function isBooleanDifferentialEchoOnly(
  controlRaw: string,
  probeRaw: string,
  leaf: string,
  param: string,
  injectedValues: readonly string[],
): boolean {
  const lowerLeaf = leaf.toLowerCase(), lowerParam = param.toLowerCase()
  return lowerLeaf === lowerParam || lowerLeaf.endsWith(lowerParam)
    || (probeRaw !== controlRaw && stripInjectedAndNonces(probeRaw, injectedValues) === stripInjectedAndNonces(controlRaw, injectedValues))
    || (probeRaw !== controlRaw && looksVolatileValue(probeRaw) && (controlRaw === '' || looksVolatileValue(controlRaw)))
    || (probeRaw.includes(param) && controlRaw.includes(param))
}

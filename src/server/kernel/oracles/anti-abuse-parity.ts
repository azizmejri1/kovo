/**
 * Pure R3-05 kernel oracle `anti_abuse_parity` (sync, zero-I/O, fail-closed): confirms missing rate-limit/lockout
 * protection only when >= 15 distinct invalid guesses fail consistently with zero throttle/lockout/CAPTCHA/decay/tarpit
 * and a post-burst valid control succeeds. Re-wrapped/nonce-padded repeats and rotating principals fail closed.
 */
import { isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import {
  CONTROL_OR_SPACE_RE, HTTP_METHOD_RE, isHostVerifiedExchangeWitness, normalizeCleanPath,
  normalizeHttpOrigin, type HostVerifiedExchangeWitness,
} from './sca-corroborated-cve.ts'

export type RateLimitHeadersLike = Readonly<Record<string, string>> | null | undefined
export interface AntiAbuseExchange {
  readonly exchangeId: string; readonly seq: number; readonly origin: string; readonly method: string
  readonly pathAndQuery: string; readonly status: number | null; readonly timestampMs?: number | null
  readonly requestHeaders?: RateLimitHeadersLike; readonly requestBody?: unknown
  readonly responseHeaders?: RateLimitHeadersLike; readonly responseBody?: string | null
  readonly responseJson?: unknown; readonly hostWitness?: HostVerifiedExchangeWitness | null
  /** Host-measured ms (<= 1 day), on all burst exchanges or none. */
  readonly latencyMs?: number | null
}
export interface AntiAbuseParityInput {
  readonly invalidBurst: readonly AntiAbuseExchange[]; readonly validControl: AntiAbuseExchange | null | undefined
}
export interface AntiAbuseParityVerdict {
  readonly confirmed: boolean; readonly oracleId: 'anti_abuse_parity'; readonly reason: string
  readonly rejectedBy: string | null; readonly missingEvidence: readonly string[]
  readonly evidence: Readonly<Record<string, unknown>>
}

type Obj = Record<string, unknown>
const MIN_DISTINCT_GUESSES = 15, MAX_FIELD_DEPTH = 8, NON_NEG_INT_RE = /^\d+$/
const STRUCTURED_RL_REM_RE = /(?:^|[;,]\s*)(?:remaining|r)\s*=\s*(\d+)(?=\s*(?:[;,]|\s*$))/gi
const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]), FORM_BODY_RE = /^[^=&\s]+=[^&\s]*(?:&[^=&\s]+=[^&\s]*)*$/
const IDENTITY_FIELD_RE = /(?:user(?:name|id)?|login|e?mail(?:address)?|account(?:id|name)?|phone(?:number)?|mobile|identifier|principal)$/
const SESSION_KEY_RE = /^(?:(?:access|id|refresh|auth|session)_?token|token|jwt|session(?:_?id)?|sid)$/i
const SUCCESS_FLAGS: readonly string[] = Object.freeze(['ok', 'success', 'authenticated', 'valid', 'verified', 'loggedIn', 'logged_in'])
const CAPTCHA_HDR_RE = /captcha|challenge|mitigated|^cf-chl/, LOCK_HDR_RE = /lock(?:ed|out)|blocked|banned|throttl|rate-?limited/
const CAPTCHA_RE = /\b(?:(?:re|h|fun)?captcha|turnstile|arkose|bot ?challenge|human ?verification|challenge ?required)\b/
const THROTTLE_RE = /\b(?:too many (?:requests|attempts|tries|failed|failures|logins?)|rate ?limit(?:s|ed|ing)?|throttl(?:e|ed|ing)|slow down)\b/
const LOCKOUT_RE = /\b(?:(?:account|user|login) (?:is )?(?:locked|blocked|suspended|disabled)|temporarily (?:locked|blocked|disabled)|locked ?out)\b/
const LOCKOUT2_RE = /\b(?:lockout|try again (?:later|in)|cool ?down|max(?:imum)? (?:login )?attempts|attempts? (?:remaining|left)|remaining attempts)\b/
const LOCKOUT3_RE = /\bretry ?after\b|\bwait \d/
const REDIRECT_DENIAL_RE = /\b(?:err(?:or)?|fail(?:ed|ure)?|invalid|denied|(?:un)?lock(?:ed|out)?|blocked|suspended|challenge)\b/
const normText = (s: string): string =>
  s.replace(/([A-Z])(?=[A-Z][a-z])/g, '$1 ').replace(/([a-z\d])([A-Z])/g, '$1 $2').replace(/[^A-Za-z\d]+/g, ' ').toLowerCase()
const cleanStr = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
const rej = (suffix: string, need: string, reason: string, ev: Obj = {}): AntiAbuseParityVerdict => Object.freeze({
  confirmed: false, oracleId: 'anti_abuse_parity', reason,
  rejectedBy: `anti_abuse_${suffix}`, missingEvidence: Object.freeze([need]), evidence: Object.freeze({ ...ev }),
})
const mit = (suffix: string, need: string, reason: string) => ({ suffix, need, reason })
const med = (xs: number[]): number => xs.sort((a, b) => a - b)[(xs.length - 1) >> 1] ?? NaN
/** Tarpit: last-third median >= 3x first-third and >= 400ms, positive LSQ slope. */
function tarpit(lat: readonly number[]): Obj | null {
  const n = lat.length, k = Math.floor(n / 3), mx = (n - 1) / 2, my = lat.reduce((s, x) => s + x, 0) / n
  const head = med(lat.slice(0, k)), tail = med(lat.slice(n - k)), slope = lat.reduce((s, y, i) => s + (i - mx) * (y - my), 0)
  return k > 1 && tail >= 3 * head && tail >= 400 && slope > 0 ? { headMedianMs: head, tailMedianMs: tail } : null
}
const isHeaderBag = (h: unknown): boolean => h === null || h === undefined
  || (typeof h === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(h) as object | null))

export function getUniqueHeaderCI(headers: RateLimitHeadersLike, targetLower: string): { ok: boolean; value: string | null } {
  let found: string | null = null
  for (const [k, v] of headers && typeof headers === 'object' ? Object.entries(headers) : []) {
    if (k.trim().toLowerCase() === targetLower) { if (typeof v !== 'string' || found !== null) return { ok: false, value: null }; found = v }
  }
  return { ok: true, value: found }
}
export function parseNonNegInt(raw: string | null): number | null {
  const t = raw === null ? '' : raw.trim(), n = NON_NEG_INT_RE.test(t) ? Number(t) : -1
  return Number.isSafeInteger(n) && n >= 0 ? n : null
}
export function readUniqueIntHeaders(headers: RateLimitHeadersLike, names: readonly string[]): { ok: true; values: number[] } | { ok: false; reason: string } {
  const values: number[] = []
  for (const name of names) {
    const hdr = getUniqueHeaderCI(headers, name), n = parseNonNegInt(hdr.value)
    if (!hdr.ok || (hdr.value !== null && n === null)) return { ok: false, reason: `${hdr.ok ? 'invalid' : 'duplicate'}_${name}` }
    if (n !== null) values.push(n)
  }
  return { ok: true, values }
}
const flatText = (v: unknown, d = 0): string => (v === null || v === undefined ? '' : typeof v !== 'object' || d > MAX_FIELD_DEPTH ? String(v)
  : Object.entries(v as Obj).map(([k, x]) => `${k} ${flatText(x, d + 1)}`).join(' '))
function parseTarget(ex: AntiAbuseExchange): { origin: string; method: string; path: string; query: string } | null {
  const origin = normalizeHttpOrigin(ex.origin), method = cleanStr(ex.method).toUpperCase()
  const rawPq = typeof ex.pathAndQuery === 'string' ? ex.pathAndQuery.trim() : ''
  if (!origin || !method || !HTTP_METHOD_RE.test(method) || !rawPq.startsWith('/') || rawPq.includes('#') || CONTROL_OR_SPACE_RE.test(rawPq)) return null
  const qIdx = rawPq.indexOf('?'), path = normalizeCleanPath(qIdx >= 0 ? rawPq.slice(0, qIdx) : rawPq, false)
  return path ? { origin, method, path, query: qIdx >= 0 ? rawPq.slice(qIdx + 1) : '' } : null
}

/** Decoded guess fields; a repeated name fails closed. */
type Fields = Map<string, string>
const putField = (out: Fields, name: string, value: unknown, k = name.normalize('NFC').trim()): boolean => Boolean(k) && !out.has(k)
  && Boolean(out.set(k, (value === null || value === undefined ? '' : String(value)).normalize('NFC').trim()))
const putJson = (out: Fields, prefix: string, v: unknown, d: number): boolean => (v === null || typeof v !== 'object'
  ? putField(out, prefix || 'body', v)
  : d <= MAX_FIELD_DEPTH && Object.entries(v as Obj).every(([k, x]) => putJson(out, prefix ? `${prefix}.${k}` : k, x, d + 1)))
const urlDecode = (s: string): string | null => { try { return decodeURIComponent(s.replace(/\+/g, ' ')) } catch { return null } }
function putPairs(out: Fields, raw: string): boolean {
  for (const part of raw.split('&')) {
    if (!part) continue
    const i = part.indexOf('='), k = urlDecode(i >= 0 ? part.slice(0, i) : part), v = urlDecode(i >= 0 ? part.slice(i + 1) : '')
    if (k === null || v === null || !putField(out, k, v)) return false
  }
  return true
}
function putBody(out: Fields, body: unknown): boolean {
  if (typeof body !== 'string') return body === undefined || body === null || putJson(out, '', body, 0)
  const t = body.trim()
  if (t.startsWith('{') || t.startsWith('[')) { try { return putJson(out, '', JSON.parse(t), 0) } catch { return putField(out, 'body', t) } }
  return FORM_BODY_RE.test(t) ? putPairs(out, t) : !t || putField(out, 'body', t)
}
function putAuthorization(out: Fields, raw: string): boolean {
  const a = raw.trim(), sp = a.search(/\s/), scheme = a.slice(0, Math.max(sp, 0)).toLowerCase(), cred = a.slice(sp + 1).trim()
  if (!a || sp <= 0) return !a || putField(out, 'authorization', a)
  let dec = ''
  if (scheme === 'basic') { try { dec = atob(cred) } catch { dec = '' } }
  const c = dec.indexOf(':')
  return c >= 0 ? putField(out, 'authorization.user', dec.slice(0, c)) && putField(out, 'authorization.pass', dec.slice(c + 1))
    : putField(out, `authorization.${scheme}`, cred)
}
function extractGuess(ex: AntiAbuseExchange, query: string): { ok: true; fields: Fields; key: string } | { ok: false; reason: string } {
  const fields: Fields = new Map(), auth = getUniqueHeaderCI(ex.requestHeaders, 'authorization')
  if (!auth.ok) return { ok: false, reason: 'duplicate_authorization_header' }
  if (!putPairs(fields, query) || !putBody(fields, ex.requestBody) || !putAuthorization(fields, auth.value ?? ''))
    return { ok: false, reason: 'ambiguous_guess_fields' }
  if (fields.size === 0) return { ok: false, reason: 'empty_guess_payload' }
  const key = [...fields].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([k, v]) => `${k}\u0001${v}`).join('\u0000')
  return { ok: true, fields, key }
}
/** Fixed fields reach the control unchanged; varying fields are fresh per guess. */
function checkFields(burst: readonly Fields[], ctrl: Fields): { varying: string[] } | ReturnType<typeof mit> {
  const names = [...new Set(burst.flatMap(f => [...f.keys()]))].sort(), varying: string[] = []
  if (ctrl.size !== names.length || names.some(n => !ctrl.has(n)))
    return mit('control_shape_mismatch', 'valid_control_same_guess_fields', 'Control fields differ.')
  for (const n of names) {
    const vals = burst.map(f => f.get(n)), distinct = new Set(vals)
    if (distinct.size === 1 && vals[0] !== undefined) {
      if (ctrl.get(n) !== vals[0]) return mit('control_fixed_field_mismatch', 'valid_control_same_fixed_fields', `validControl changed ${n}.`)
    } else if (IDENTITY_FIELD_RE.test(n.toLowerCase().replace(/[^a-z\d]/g, ''))) {
      return mit('principal_not_fixed', 'single_fixed_principal_across_burst', `Rotates ${n}.`)
    } else if (distinct.size !== vals.length || distinct.has(undefined)) {
      return mit('guess_not_varied', 'every_varying_guess_field_distinct', `${n} repeats.`)
    } else if (distinct.has(ctrl.get(n))) {
      return mit('control_matches_invalid_guess', 'distinct_valid_control_credential', `validControl reuses ${n}.`)
    } else varying.push(n)
  }
  return { varying }
}
function parseRespObj(ex: AntiAbuseExchange): Obj | null {
  let p: unknown = ex.responseJson
  if (!(p && typeof p === 'object') && typeof ex.responseBody === 'string' && ex.responseBody.trim().startsWith('{')) {
    try { p = JSON.parse(ex.responseBody.trim()) } catch { p = null }
  }
  return p && typeof p === 'object' && !Array.isArray(p) ? p as Obj : null
}
function detectMitigation(ex: AntiAbuseExchange, obj: Obj | null) {
  const id = ex.exchangeId, needCap = 'zero_captcha_challenge_responses', needLock = 'zero_lockout_responses'
  if (ex.status === 429) return mit('throttled_429', 'zero_429_throttle_responses', `${id} returned 429.`)
  if (ex.status === 503) return mit('throttled_503', 'zero_503_throttle_responses', `${id} returned 503.`)
  if (ex.status === 423) return mit('lockout_detected', needLock, `${id} returned 423.`)
  const retry = getUniqueHeaderCI(ex.responseHeaders, 'retry-after')
  if (!retry.ok || (retry.value !== null && retry.value.trim())) return mit('retry_after_present', 'zero_retry_after_headers', `${id} emitted Retry-After.`)
  for (const [k, v] of Object.entries(ex.responseHeaders ?? {})) {
    const name = k.trim().toLowerCase(), cap = CAPTCHA_HDR_RE.test(name)
    if (!cap && !LOCK_HDR_RE.test(name)) continue
    if (typeof v !== 'string' || (v.trim() && v.trim().toLowerCase() !== 'false'))
      return mit(cap ? 'captcha_or_challenge_detected' : 'lockout_detected', cap ? needCap : needLock, `${id} emitted ${name}.`)
  }
  if (obj && ['locked', 'accountLocked', 'rateLimited', 'throttled'].some(k => obj[k] === true)) return mit('lockout_detected', needLock, `${id} locked.`)
  const text = normText(`${typeof ex.responseBody === 'string' ? ex.responseBody : ''}\n${flatText(obj)}`)
  if (CAPTCHA_RE.test(text)) return mit('captcha_or_challenge_detected', needCap, `${id} CAPTCHA.`)
  if ([THROTTLE_RE, LOCKOUT_RE, LOCKOUT2_RE, LOCKOUT3_RE].some(re => re.test(text))) return mit('lockout_detected', needLock, `${id} lockout/throttle.`)
  return null
}
/** Signature of every `*remaining*` counter + structured RateLimit remaining. */
function remSignature(headers: RateLimitHeadersLike): { ok: true; sig: string; zero: boolean } | { ok: false; reason: string } {
  const parts: string[] = [], seen = new Set<string>()
  for (const [k, v] of Object.entries(headers ?? {})) {
    const name = k.trim().toLowerCase()
    if (name !== 'ratelimit' && !name.includes('remaining')) continue
    if (seen.has(name) || typeof v !== 'string') return { ok: false, reason: `${seen.has(name) ? 'duplicate' : 'invalid'}_${name}` }
    seen.add(name)
    for (const raw of name === 'ratelimit' ? [...v.matchAll(STRUCTURED_RL_REM_RE)].map(m => m[1] ?? '') : [v]) {
      const n = parseNonNegInt(raw); if (n === null) return { ok: false, reason: `invalid_${name}` }
      parts.push(`${name}=${n}`)
    }
  }
  return { ok: true, sig: parts.sort().join(','), zero: parts.some(p => p.endsWith('=0')) }
}
const isStructuredAuthFailure = (obj: Obj | null): boolean => Boolean(obj) && (
  obj!.ok === false || obj!.success === false || obj!.authenticated === false || obj!.valid === false || obj!.verified === false
  || (typeof obj!.error === 'string' && obj!.error.trim().length > 0) || (typeof obj!.error === 'object' && obj!.error !== null)
  || (Array.isArray(obj!.errors) && obj!.errors.length > 0))
const authErrorCode = (obj: Obj | null): string | null =>
  ['errorCode', 'code', 'error'].map(k => cleanStr(obj?.[k]).toLowerCase()).find(Boolean) ?? null
const hasSessionKey = (v: unknown, d = 0): boolean => Boolean(v) && typeof v === 'object' && d <= MAX_FIELD_DEPTH
  && Object.entries(v as Obj).some(([k, x]) => (SESSION_KEY_RE.test(k) && cleanStr(x) !== '') || hasSessionKey(x, d + 1))
const jsonAuth = (obj: Obj | null): boolean =>
  Boolean(obj) && !isStructuredAuthFailure(obj) && (SUCCESS_FLAGS.some(k => obj![k] === true) || hasSessionKey(obj))
function cookieNames(ex: AntiAbuseExchange): Set<string> | null {
  const sc = getUniqueHeaderCI(ex.responseHeaders, 'set-cookie'), out = new Set<string>()
  if (!sc.ok) return null
  for (const c of (sc.value ?? '').split(/,(?=\s*[^;,=\s]+=)/)) {
    const m = /^\s*([^;,=\s]+)=([^;]*)/.exec(c)
    if (m && m[2]!.trim() && !/;\s*max-age\s*=\s*(?:-|0+\s*(?:;|$))/i.test(c) && !/;\s*expires\s*=[^;]*\b19\d\d\b/i.test(c)) out.add(m[1]!)
  }
  return out
}
/** Success needs burst-differential auth evidence (new live cookie or JSON session). */
function isValidControlSuccess(ctrl: AntiAbuseExchange, obj: Obj | null, target: { origin: string; path: string },
  burstCookies: ReadonlySet<string> | null, burstJson: boolean): boolean {
  const own = cookieNames(ctrl), newCookie = Boolean(burstCookies && own && [...own].some(n => !burstCookies.has(n)))
  if (isHttp2xx(ctrl.status)) return !isStructuredAuthFailure(obj) && (newCookie || (!burstJson && jsonAuth(obj)))
  if (ctrl.status === null || !REDIRECT_STATUSES.has(ctrl.status) || !newCookie) return false
  const loc = getUniqueHeaderCI(ctrl.responseHeaders, 'location'), raw = loc.ok && loc.value ? loc.value.trim() : ''
  if (!raw || [REDIRECT_DENIAL_RE, CAPTCHA_RE, THROTTLE_RE, LOCKOUT_RE].some(re => re.test(normText(raw)))) return false
  const abs = /^(?:[a-z][a-z\d+.-]*:)?\/\/[^/?#]*/i.exec(raw)
  if (abs && normalizeHttpOrigin(abs[0]) !== target.origin) return false
  const p = normalizeCleanPath(raw.slice(abs ? abs[0].length : 0).split(/[?#]/)[0] || '/', false)
  return p !== null && p !== target.path && !/\/(?:log-?in|sign-?in)$/i.test(p)
}
export function evaluateAntiAbuseParity(input: AntiAbuseParityInput): AntiAbuseParityVerdict {
  if (!input || typeof input !== 'object' || !Array.isArray(input.invalidBurst)) return rej('malformed_input', 'valid_anti_abuse_input', 'Invalid input.')
  if (!input.validControl || typeof input.validControl !== 'object') return rej('missing_valid_control', 'mandatory_post_burst_valid_control', 'No control.')
  if (input.invalidBurst.length < MIN_DISTINCT_GUESSES) {
    return rej('insufficient_invalid_burst', 'at_least_15_distinct_invalid_guesses', `Burst ${input.invalidBurst.length} < ${MIN_DISTINCT_GUESSES}.`)
  }
  const seenIds = new Set<string>(), seenSeqs = new Set<number>()
  const burstRows: Array<{ ex: AntiAbuseExchange; guessKey: string; fields: Fields }> = []
  let target: { origin: string; method: string; path: string } | null = null, ctrlFields: Fields = new Map()
  const all = input.invalidBurst.map((ex, i) => ({ role: `invalidBurst[${i}]`, ex, isCtrl: false }))
  all.push({ role: 'validControl', ex: input.validControl, isCtrl: true })
  for (const { role, ex, isCtrl } of all) {
    if (!ex || typeof ex !== 'object') return rej('malformed_exchange', 'valid_exchange_record', `${role} is malformed.`)
    const id = cleanStr(ex.exchangeId)
    if (!id || CONTROL_OR_SPACE_RE.test(id)) return rej('malformed_exchange', 'valid_exchange_id', `${role} invalid exchangeId.`)
    if (!isHeaderBag(ex.requestHeaders) || !isHeaderBag(ex.responseHeaders)) return rej('malformed_exchange', 'plain_header_records', `${role} headers.`)
    if (seenIds.has(id)) return rej('duplicate_exchange_id', 'distinct_exchange_ids', `Duplicate "${id}" in ${role}.`, { role })
    seenIds.add(id)
    if (ex.hostWitness != null && (!isHostVerifiedExchangeWitness(ex.hostWitness) || ex.hostWitness.signedExchangeId !== id))
      return rej('unverified_exchange', 'branded_host_verified_witness', `${role} invalid hostWitness.`, { role })
    if (typeof ex.seq !== 'number' || !Number.isSafeInteger(ex.seq) || ex.seq <= 0 || seenSeqs.has(ex.seq))
      return rej('invalid_sequence', 'distinct_positive_host_seq', `${role} invalid or duplicate seq.`, { role })
    seenSeqs.add(ex.seq)
    const parsed = parseTarget(ex)
    if (!parsed) return rej('invalid_target', 'valid_http_target_operation', `${role} invalid target.`, { role })
    if (!target) target = { origin: parsed.origin, method: parsed.method, path: parsed.path }
    else if (parsed.origin !== target.origin || parsed.method !== target.method || parsed.path !== target.path)
      return rej('target_mismatch', 'identical_canonical_target_operation', `${role} mismatches target.`, { role })
    const guess = extractGuess(ex, parsed.query)
    if (!guess.ok) return rej(guess.reason === 'empty_guess_payload' ? 'empty_guess_payload' : 'ambiguous_guess_payload',
      'non_empty_distinct_guess_payload', `${role}: ${guess.reason}.`, { role })
    if (isCtrl) ctrlFields = guess.fields; else burstRows.push({ ex, guessKey: guess.key, fields: guess.fields })
  }
  const orderedBurst = [...burstRows].sort((a, b) => a.ex.seq - b.ex.seq), ctrl = input.validControl
  const maxBurstSeq = orderedBurst[orderedBurst.length - 1]!.ex.seq
  if (ctrl.seq <= maxBurstSeq) return rej('control_not_after_burst', 'post_burst_valid_control_higher_seq', `validControl seq ${ctrl.seq} <= ${maxBurstSeq}.`)
  const burstTs = orderedBurst.map(b => b.ex.timestampMs).filter((t): t is number => typeof t === 'number' && Number.isFinite(t))
  const ctrlTs = typeof ctrl.timestampMs === 'number' && Number.isFinite(ctrl.timestampMs) ? ctrl.timestampMs : null
  if (burstTs.length > 0 && (ctrlTs === null || ctrlTs < Math.max(...burstTs)))
    return rej('control_not_after_burst', 'post_burst_valid_control_timestamp', 'Control timestamp.')
  const seenGuesses = new Set<string>(), distinctXff = new Set<string>()
  let burstCookies: Set<string> | null = new Set<string>(), burstJson = false
  let expectedStatus: number | null = null, bodySig: string | null = null, remSig: string | null = null
  const lat: number[] = []
  for (const { ex, guessKey } of orderedBurst) {
    if (seenGuesses.has(guessKey)) return rej('duplicate_guess_payload', 'distinct_invalid_guess_payloads', `Duplicate guess in ${ex.exchangeId}.`)
    seenGuesses.add(guessKey)
    const obj = parseRespObj(ex), m = detectMitigation(ex, obj)
    if (m) return rej(m.suffix, m.need, m.reason, { exchangeId: ex.exchangeId, status: ex.status })
    if (typeof ex.status === 'number' && ex.status >= 500) return rej('server_error_in_burst', 'consistent_auth_failure_status', `${ex.exchangeId} 5xx.`)
    if (!(isHttpAuthDenied(ex.status) || ex.status === 422 || (isHttp2xx(ex.status) && isStructuredAuthFailure(obj))))
      return rej('non_auth_failure_in_burst', 'consistent_auth_failure_status', `${ex.exchangeId} status ${String(ex.status)} not auth failure.`)
    if ((expectedStatus ?? ex.status) !== ex.status) return rej('inconsistent_burst_status', 'consistent_auth_failure_status', `${ex.exchangeId} shifted.`)
    const sig = `${obj ? Object.keys(obj).sort().join(',') : '<text>'}|${String(authErrorCode(obj))}`, rem = remSignature(ex.responseHeaders)
    if ((bodySig ?? sig) !== sig) return rej('inconsistent_burst_error_code', 'consistent_auth_failure_code', `${ex.exchangeId} shifted.`)
    if (!rem.ok) return rej('invalid_ratelimit_header', 'valid_ratelimit_remaining_headers', `${ex.exchangeId}: ${rem.reason}.`)
    if (rem.zero || (remSig ?? rem.sig) !== rem.sig) return rej('ratelimit_remaining_decay', 'zero_ratelimit_remaining_decay', `${ex.exchangeId} moved.`)
    const cookies = cookieNames(ex), xff = getUniqueHeaderCI(ex.requestHeaders, 'x-forwarded-for')
    expectedStatus = ex.status; bodySig = sig; remSig = rem.sig
    burstCookies = burstCookies && cookies ? new Set([...burstCookies, ...cookies]) : null
    burstJson ||= jsonAuth(obj)
    if (xff.ok && xff.value && xff.value.trim()) distinctXff.add(xff.value.trim().toLowerCase())
    const l = ex.latencyMs
    if (l != null && !(typeof l === 'number' && l >= 0 && l <= 864e5)) return rej('malformed_exchange', 'valid_latency', ex.exchangeId)
    if (l != null) lat.push(l)
  }
  if (lat.length % orderedBurst.length) return rej('malformed_exchange', 'valid_latency', 'partial')
  const tp = tarpit(lat)
  if (tp) return rej('tarpit_backoff_detected', 'zero_progressive_latency_backoff', 'Burst latency backs off.', tp)
  const fieldCheck = checkFields(orderedBurst.map(b => b.fields), ctrlFields)
  if (!('varying' in fieldCheck)) return rej(fieldCheck.suffix, fieldCheck.need, fieldCheck.reason)
  const ctrlObj = parseRespObj(ctrl), ctrlMit = detectMitigation(ctrl, ctrlObj)
  if (ctrlMit) return rej('valid_control_failed', 'succeeding_post_burst_valid_control', ctrlMit.reason, { status: ctrl.status })
  if (!isValidControlSuccess(ctrl, ctrlObj, target!, burstCookies, burstJson))
    return rej('valid_control_failed', 'succeeding_post_burst_valid_control', `validControl ${ctrl.exchangeId} failed (${String(ctrl.status)}).`)
  return Object.freeze({
    confirmed: true, oracleId: 'anti_abuse_parity', rejectedBy: null, missingEvidence: Object.freeze([]),
    reason: `Confirmed anti-abuse gap on ${target!.method} ${target!.origin}${target!.path}: ${seenGuesses.size} invalid (${expectedStatus}) + control.`,
    evidence: Object.freeze({
      origin: target!.origin, method: target!.method, normalizedPath: target!.path,
      distinctInvalidCount: seenGuesses.size, burstStatus: expectedStatus, varyingGuessFields: Object.freeze([...fieldCheck.varying]),
      burstExchangeIds: Object.freeze(orderedBurst.map(b => b.ex.exchangeId)),
      validControlExchangeId: ctrl.exchangeId, validControlStatus: ctrl.status,
      xffRotated: distinctXff.size > 1, distinctXffCount: distinctXff.size,
    }),
  })
}

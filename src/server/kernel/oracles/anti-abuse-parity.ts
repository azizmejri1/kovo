/**
 * Pure R3-05 confirmation-kernel oracle: Anti-Abuse Parity (`anti_abuse_parity`).
 * Synchronous, deterministic, zero-I/O, fail-closed: confirms missing rate-limit/lockout protection
 * on an auth/token/OTP/reset operation only when >= 15 distinct invalid guesses return consistent
 * auth failure with zero throttle/lockout/CAPTCHA/decay and a post-burst valid control succeeds.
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
}
export interface AntiAbuseParityInput {
  readonly invalidBurst: readonly AntiAbuseExchange[]; readonly validControl: AntiAbuseExchange | null | undefined
}
export interface AntiAbuseParityVerdict {
  readonly confirmed: boolean; readonly oracleId: 'anti_abuse_parity'; readonly reason: string
  readonly rejectedBy: string | null; readonly missingEvidence: readonly string[]
  readonly evidence: Readonly<Record<string, unknown>>
}

const MIN_DISTINCT_GUESSES = 15, NON_NEG_INT_RE = /^\d+$/
const STRUCTURED_RL_REM_RE = /(?:^|[;,]\s*)(?:remaining|r)\s*=\s*(\d+)(?=\s*(?:[;,]|\s*$))/gi
const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
const CHALLENGE_HDRS: readonly string[] = Object.freeze([
  'x-captcha-required', 'x-challenge-required', 'cf-mitigated', 'x-ratelimit-blocked', 'x-account-locked',
])
const CAPTCHA_RE = /\b(?:captcha|recaptcha|hcaptcha|turnstile|arkose|funcaptcha|g-recaptcha|cf-turnstile|bot[_ -]?challenge|human[_ -]?verification)\b/i
const CHALLENGE_RE = /\b(?:challenge[_ -]?required|too[_ -]?many[_ -]?requests|rate[_ -]?limit(?:ed|ing)?|throttl(?:ed|ing))\b/i
const LOCKOUT_RE = /\b(?:account[_ -]?locked|temporarily[_ -]?locked|locked[_ -]?out|lockout|try[_ -]?again[_ -]?later|cooldown|max[_ -]?attempts)\b/i
const REDIRECT_DENIAL_RE = /(?:[?&](?:error|err|locked|lockout|captcha|challenge)=|\b(?:captcha|challenge|lockout)\b)/i
const cleanStr = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
const rej = (suffix: string, need: string, reason: string, ev: Record<string, unknown> = {}): AntiAbuseParityVerdict => Object.freeze({
  confirmed: false, oracleId: 'anti_abuse_parity', reason,
  rejectedBy: `anti_abuse_${suffix}`, missingEvidence: Object.freeze([need]), evidence: Object.freeze({ ...ev }),
})
const mit = (suffix: string, need: string, reason: string) => ({ suffix, need, reason })

export function getUniqueHeaderCI(headers: RateLimitHeadersLike, targetLower: string): { ok: boolean; value: string | null } {
  if (!headers || typeof headers !== 'object') return { ok: true, value: null }
  let found: string | null = null
  for (const [k, v] of Object.entries(headers)) {
    if (k.trim().toLowerCase() !== targetLower) continue
    if (typeof v !== 'string' || found !== null) return { ok: false, value: null }
    found = v
  }
  return { ok: true, value: found }
}
export function parseNonNegInt(raw: string | null): number | null {
  if (raw === null) return null
  const t = raw.trim(); if (!NON_NEG_INT_RE.test(t)) return null
  const n = Number(t); return Number.isSafeInteger(n) && n >= 0 ? n : null
}
export function readUniqueIntHeaders(headers: RateLimitHeadersLike, names: readonly string[]): { ok: true; values: number[] } | { ok: false; reason: string } {
  const values: number[] = []
  for (const name of names) {
    const hdr = getUniqueHeaderCI(headers, name)
    if (!hdr.ok) return { ok: false, reason: `duplicate_${name}` }
    if (hdr.value === null) continue
    const n = parseNonNegInt(hdr.value); if (n === null) return { ok: false, reason: `invalid_${name}` }
    values.push(n)
  }
  return { ok: true, values }
}
function canonicalJson(value: unknown, depth = 0): string {
  if (depth > 8 || value === null || value === undefined) return ''
  if (typeof value === 'string') return JSON.stringify(value.trim())
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  if (Array.isArray(value)) return `[${value.map(v => canonicalJson(v, depth + 1)).join(',')}]`
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v, depth + 1)}`).join(',')}}`
  }
  return String(value)
}

function parseTarget(ex: AntiAbuseExchange): { origin: string; method: string; path: string; queryKey: string } | null {
  const origin = normalizeHttpOrigin(ex.origin), method = cleanStr(ex.method).toUpperCase()
  const rawPq = typeof ex.pathAndQuery === 'string' ? ex.pathAndQuery.trim() : ''
  if (!origin || !method || !HTTP_METHOD_RE.test(method) || !rawPq.startsWith('/') || rawPq.includes('#') || CONTROL_OR_SPACE_RE.test(rawPq)) return null
  const qIdx = rawPq.indexOf('?'), path = normalizeCleanPath(qIdx >= 0 ? rawPq.slice(0, qIdx) : rawPq, false)
  if (!path) return null
  const q = qIdx >= 0 ? rawPq.slice(qIdx + 1) : ''
  return { origin, method, path, queryKey: q ? q.split('&').filter(Boolean).sort().join('&') : '' }
}
function extractGuessKey(ex: AntiAbuseExchange, queryKey: string): { ok: true; key: string } | { ok: false; reason: string } {
  const auth = getUniqueHeaderCI(ex.requestHeaders, 'authorization')
  if (!auth.ok) return { ok: false, reason: 'duplicate_authorization_header' }
  let bodyKey = ''
  if (typeof ex.requestBody === 'string') {
    const t = ex.requestBody.trim()
    if (t.startsWith('{') || t.startsWith('[')) { try { bodyKey = canonicalJson(JSON.parse(t)) } catch { bodyKey = t } } else bodyKey = t
  } else if (ex.requestBody !== undefined && ex.requestBody !== null) bodyKey = canonicalJson(ex.requestBody)
  const authKey = auth.value ? auth.value.trim() : ''
  return !queryKey && !bodyKey && !authKey
    ? { ok: false, reason: 'empty_guess_payload' } : { ok: true, key: `q=${queryKey}\u0000b=${bodyKey}\u0000a=${authKey}` }
}

function parseRespObj(ex: AntiAbuseExchange): Record<string, unknown> | null {
  if (ex.responseJson && typeof ex.responseJson === 'object' && !Array.isArray(ex.responseJson)) return ex.responseJson as Record<string, unknown>
  if (typeof ex.responseBody === 'string' && ex.responseBody.trim().startsWith('{')) {
    try { const p = JSON.parse(ex.responseBody.trim()); if (p && typeof p === 'object' && !Array.isArray(p)) return p as Record<string, unknown> }
    catch { /* non-JSON */ }
  }
  return null
}

function detectMitigation(ex: AntiAbuseExchange, obj: Record<string, unknown> | null) {
  const id = ex.exchangeId, needCap = 'zero_captcha_challenge_responses', needLock = 'zero_lockout_responses'
  if (ex.status === 429) return mit('throttled_429', 'zero_429_throttle_responses', `${id} returned 429.`)
  if (ex.status === 503) return mit('throttled_503', 'zero_503_throttle_responses', `${id} returned 503.`)
  if (ex.status === 423) return mit('lockout_detected', needLock, `${id} returned 423.`)
  const retry = getUniqueHeaderCI(ex.responseHeaders, 'retry-after')
  if (!retry.ok || (retry.value !== null && retry.value.trim())) return mit('retry_after_present', 'zero_retry_after_headers', `${id} emitted Retry-After.`)
  for (const name of CHALLENGE_HDRS) {
    const h = getUniqueHeaderCI(ex.responseHeaders, name)
    if (!h.ok || (h.value !== null && h.value.trim() && h.value.trim().toLowerCase() !== 'false')) {
      const lk = name === 'x-account-locked' || name === 'x-ratelimit-blocked'
      return mit(lk ? 'lockout_detected' : 'captcha_or_challenge_detected', lk ? needLock : needCap, `${id} emitted ${name}.`)
    }
  }
  if (obj && (obj.captchaRequired === true || obj.challengeRequired === true)) return mit('captcha_or_challenge_detected', needCap, `${id} challenge.`)
  if (obj && (obj.locked === true || obj.accountLocked === true || obj.rateLimited === true || obj.throttled === true))
    return mit('lockout_detected', needLock, `${id} locked.`)
  const text = `${typeof ex.responseBody === 'string' ? ex.responseBody : ''}\n${obj ? canonicalJson(obj) : ''}`
  if (CAPTCHA_RE.test(text)) return mit('captcha_or_challenge_detected', needCap, `${id} CAPTCHA.`)
  if (CHALLENGE_RE.test(text) || LOCKOUT_RE.test(text)) return mit('lockout_detected', needLock, `${id} lockout/throttle.`)
  return null
}
function extractBurstRemaining(headers: RateLimitHeadersLike): { ok: true; value: number | null } | { ok: false; reason: string } {
  const ints = readUniqueIntHeaders(headers, ['ratelimit-remaining', 'x-ratelimit-remaining'])
  if (!ints.ok) return ints
  const rl = getUniqueHeaderCI(headers, 'ratelimit'); if (!rl.ok) return { ok: false, reason: 'duplicate_ratelimit_header' }
  const values = [...ints.values]
  if (rl.value !== null) {
    for (const m of rl.value.matchAll(STRUCTURED_RL_REM_RE)) {
      const n = parseNonNegInt(m[1] ?? null); if (n === null) return { ok: false, reason: 'invalid_ratelimit_remaining' }; values.push(n)
    }
  }
  if (values.length === 0) return { ok: true, value: null }
  return new Set(values).size > 1 ? { ok: false, reason: 'conflicting_remaining_headers' } : { ok: true, value: values[0]! }
}

const isStructuredAuthFailure = (obj: Record<string, unknown> | null): boolean => Boolean(obj) && (
  obj!.ok === false || obj!.success === false || obj!.authenticated === false || obj!.valid === false || obj!.verified === false
  || (typeof obj!.error === 'string' && obj!.error.trim().length > 0) || (typeof obj!.error === 'object' && obj!.error !== null)
  || (Array.isArray(obj!.errors) && obj!.errors.length > 0))
const authErrorCode = (obj: Record<string, unknown> | null): string | null => {
  if (!obj) return null
  for (const k of ['errorCode', 'code', 'error'] as const) if (typeof obj[k] === 'string' && obj[k].trim()) return obj[k].trim().toLowerCase()
  return null
}
function isValidControlSuccess(ex: AntiAbuseExchange, obj: Record<string, unknown> | null, canonicalPath: string): boolean {
  if (isHttp2xx(ex.status)) return !isStructuredAuthFailure(obj)
  if (ex.status === null || !REDIRECT_STATUSES.has(ex.status)) return false
  const loc = getUniqueHeaderCI(ex.responseHeaders, 'location')
  if (!loc.ok || !loc.value || !loc.value.trim() || REDIRECT_DENIAL_RE.test(loc.value)) return false
  const cookie = getUniqueHeaderCI(ex.responseHeaders, 'set-cookie')
  if (cookie.value && cookie.value.trim()) return true
  const stripped = loc.value.trim().replace(/^https?:\/\/[^/]+/i, '').split('?')[0] ?? ''
  return stripped.length > 0 && normalizeCleanPath(stripped, false) !== canonicalPath
}

export function evaluateAntiAbuseParity(input: AntiAbuseParityInput): AntiAbuseParityVerdict {
  if (!input || typeof input !== 'object' || !Array.isArray(input.invalidBurst)) return rej('malformed_input', 'valid_anti_abuse_input', 'Invalid input.')
  if (!input.validControl || typeof input.validControl !== 'object') return rej('missing_valid_control', 'mandatory_post_burst_valid_control', 'No control.')
  if (input.invalidBurst.length < MIN_DISTINCT_GUESSES) {
    return rej('insufficient_invalid_burst', 'at_least_15_distinct_invalid_guesses', `Burst ${input.invalidBurst.length} < ${MIN_DISTINCT_GUESSES}.`)
  }
  const seenIds = new Set<string>(), seenSeqs = new Set<number>(), validatedBurst: Array<{ ex: AntiAbuseExchange; guessKey: string }> = []
  let target: { origin: string; method: string; path: string } | null = null, validCtrlGuessKey = ''
  const all = input.invalidBurst.map((ex, i) => ({ role: `invalidBurst[${i}]`, ex, isCtrl: false }))
  all.push({ role: 'validControl', ex: input.validControl, isCtrl: true })
  for (const { role, ex, isCtrl } of all) {
    if (!ex || typeof ex !== 'object') return rej('malformed_exchange', 'valid_exchange_record', `${role} is malformed.`)
    const id = cleanStr(ex.exchangeId)
    if (!id || CONTROL_OR_SPACE_RE.test(id)) return rej('malformed_exchange', 'valid_exchange_id', `${role} invalid exchangeId.`)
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
    const guess = extractGuessKey(ex, parsed.queryKey)
    if (!guess.ok) return rej('empty_guess_payload', 'non_empty_distinct_guess_payload', `${role}: ${guess.reason}.`, { role })
    if (isCtrl) validCtrlGuessKey = guess.key; else validatedBurst.push({ ex, guessKey: guess.key })
  }
  const orderedBurst = [...validatedBurst].sort((a, b) => a.ex.seq - b.ex.seq), ctrl = input.validControl
  const maxBurstSeq = orderedBurst[orderedBurst.length - 1]!.ex.seq
  if (ctrl.seq <= maxBurstSeq) return rej('control_not_after_burst', 'post_burst_valid_control_higher_seq', `validControl seq ${ctrl.seq} <= ${maxBurstSeq}.`)
  const burstTs = orderedBurst.map(b => b.ex.timestampMs).filter((t): t is number => typeof t === 'number' && Number.isFinite(t))
  if (burstTs.length > 0 && typeof ctrl.timestampMs === 'number' && Number.isFinite(ctrl.timestampMs) && ctrl.timestampMs < Math.max(...burstTs))
    return rej('control_not_after_burst', 'post_burst_valid_control_timestamp', 'validControl timestamp precedes burst.')
  const seenGuesses = new Set<string>(), distinctXff = new Set<string>()
  let expectedStatus: number | null = null, expectedErrCode: string | null = null, maxRem: number | null = null
  for (const { ex, guessKey } of orderedBurst) {
    if (seenGuesses.has(guessKey)) return rej('duplicate_guess_payload', 'distinct_invalid_guess_payloads', `Duplicate guess in ${ex.exchangeId}.`)
    seenGuesses.add(guessKey)
    const obj = parseRespObj(ex), m = detectMitigation(ex, obj)
    if (m) return rej(m.suffix, m.need, m.reason, { exchangeId: ex.exchangeId, status: ex.status })
    if (typeof ex.status === 'number' && ex.status >= 500) return rej('server_error_in_burst', 'consistent_auth_failure_status', `${ex.exchangeId} 5xx.`)
    if (!(isHttpAuthDenied(ex.status) || ex.status === 422 || (isHttp2xx(ex.status) && isStructuredAuthFailure(obj))))
      return rej('non_auth_failure_in_burst', 'consistent_auth_failure_status', `${ex.exchangeId} status ${String(ex.status)} not auth failure.`)
    if (expectedStatus === null) expectedStatus = ex.status
    else if (ex.status !== expectedStatus) return rej('inconsistent_burst_status', 'consistent_auth_failure_status', `${ex.exchangeId} status shifted.`)
    const code = authErrorCode(obj)
    if (expectedErrCode === null) expectedErrCode = code
    else if (code !== null && code !== expectedErrCode) return rej('inconsistent_burst_error_code', 'consistent_auth_failure_code', `Error shifted: ${code}.`)
    const rem = extractBurstRemaining(ex.responseHeaders)
    if (!rem.ok) return rej('invalid_ratelimit_header', 'valid_ratelimit_remaining_headers', `${ex.exchangeId}: ${rem.reason}.`)
    if (rem.value !== null) {
      if (rem.value === 0 || (maxRem !== null && rem.value < maxRem))
        return rej('ratelimit_remaining_decay', 'zero_ratelimit_remaining_decay', `RateLimit-Remaining decayed (${String(maxRem)} -> ${rem.value}).`)
      maxRem = maxRem === null ? rem.value : Math.max(maxRem, rem.value)
    }
    const xff = getUniqueHeaderCI(ex.requestHeaders, 'x-forwarded-for')
    if (xff.ok && xff.value && xff.value.trim()) distinctXff.add(xff.value.trim().toLowerCase())
  }
  if (seenGuesses.has(validCtrlGuessKey)) return rej('control_matches_invalid_guess', 'distinct_valid_control_credential', 'validControl duplicates burst.')
  const ctrlObj = parseRespObj(ctrl), ctrlMit = detectMitigation(ctrl, ctrlObj)
  if (ctrlMit) return rej('valid_control_failed', 'succeeding_post_burst_valid_control', ctrlMit.reason, { status: ctrl.status })
  if (!isValidControlSuccess(ctrl, ctrlObj, target!.path))
    return rej('valid_control_failed', 'succeeding_post_burst_valid_control', `validControl ${ctrl.exchangeId} failed (${String(ctrl.status)}).`)
  return Object.freeze({
    confirmed: true, oracleId: 'anti_abuse_parity', rejectedBy: null, missingEvidence: Object.freeze([]),
    reason: `Confirmed anti-abuse gap on ${target!.method} ${target!.origin}${target!.path}: ${seenGuesses.size} invalid (${expectedStatus}) + control.`,
    evidence: Object.freeze({
      origin: target!.origin, method: target!.method, normalizedPath: target!.path,
      distinctInvalidCount: seenGuesses.size, burstStatus: expectedStatus,
      burstExchangeIds: Object.freeze(orderedBurst.map(b => b.ex.exchangeId)),
      validControlExchangeId: ctrl.exchangeId, validControlStatus: ctrl.status,
      xffRotated: distinctXff.size > 1, distinctXffCount: distinctXff.size,
    }),
  })
}

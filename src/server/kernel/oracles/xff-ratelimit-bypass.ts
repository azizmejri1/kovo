/**
 * Pure R3-05 confirmation-kernel oracle: Differential `X-Forwarded-For` `RateLimit-Remaining` Bypass (`CC-BC`).
 * Synchronous, deterministic, zero-I/O, fail-closed: confirms only when branded exchanges prove consistent
 * baseline decrements, 2 same-IP spoof resets+decrements, non-resetting IP-A control, and pre-expiry timing.
 * Defensive QA framing: falsifies static headers, window rollovers, multi-replica counters, and asymmetry.
 */
import {
  CONTROL_OR_SPACE_RE, HTTP_METHOD_RE, isHostVerifiedExchangeWitness, normalizeCleanPath,
  normalizeHttpOrigin, rejectModernSaasVerdict,
  type HostVerifiedExchangeWitness, type ModernSaasOracleVerdict,
} from './sca-corroborated-cve.ts'

export { createHostVerifiedExchangeWitness, isHostVerifiedExchangeWitness } from './sca-corroborated-cve.ts'
export type { HostVerifiedExchangeWitness, ModernSaasOracleId, ModernSaasOracleVerdict } from './sca-corroborated-cve.ts'

export interface XffRateLimitExchange {
  readonly hostWitness: HostVerifiedExchangeWitness; readonly signedExchangeId?: string
  readonly origin: string; readonly method: string; readonly path: string
  readonly status: number | null; readonly ts: number
  readonly actor: string; readonly credentialFingerprint: string
  readonly requestBodyHash: string; readonly egressIp: string
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
}
export interface XffRateLimitBypassInput {
  readonly baseline: readonly XffRateLimitExchange[]; readonly spoofed: XffRateLimitExchange
  readonly spoofedFollowUp: XffRateLimitExchange; readonly postSpoofControl: XffRateLimitExchange
}

type HeadersLike = Readonly<Record<string, string>> | null | undefined
interface ParsedXff { canonicalChain: string; clientIp: string }
interface ParsedStructuredRateLimit {
  ok: boolean; policyName: string | null; limit: number | null; remaining: number | null; reset: number | null; reason?: string
}
interface ParsedStructuredRateLimitPolicy {
  ok: boolean; policyName: string | null; quota: number | null; window: number | null; reason?: string
}

const MAX_TOTAL_SPAN_MS = 60_000
const MAX_SPOOF_DELTA_MS = 30_000
const CLOCK_SKEW_MARGIN_MS = 1_000
const MIN_EPOCH_MS = 1_000_000_000_000
const MAX_EPOCH_MS = 9_999_999_999_999
const EPOCH_SECONDS_THRESHOLD = 1_000_000_000
const CREDENTIAL_FP_RE = /^[0-9a-f]{64}$/i
const NON_NEG_INT_RE = /^\d+$/
const IPV4_OCTET_RE = /^(?:0|[1-9]\d{0,2})$/
const IPV6_HEX_GROUP_RE = /^[0-9a-f]{1,4}$/i
const STRUCTURED_HEADER_CHAR_BOUND = 1024
const STRUCTURED_SEGMENT_BOUND = 16
const HEADER_CTL_RE = /[\u0000-\u0008\u000a-\u001f\u007f]/
const STRUCTURED_PARAM_KEY_RE = /^[a-z][a-z0-9_-]{0,31}$/
const STRUCTURED_RL_KNOWN_KEYS: ReadonlySet<string> = new Set(['limit', 'remaining', 'r', 'reset', 't'])
const IGNORED_COMPARISON_HEADERS: ReadonlySet<string> = new Set(['x-forwarded-for', 'x-kovo-trace-id'])
const ALT_IP_HEADERS: ReadonlySet<string> = new Set(['x-real-ip', 'forwarded', 'true-client-ip', 'cf-connecting-ip'])

const NEED_REM = 'valid_numeric_ratelimit_remaining'
const NEED_TRACE = 'consistent_or_per_request_trace_id'
const NEED_HDR = 'identical_non_xff_request_headers'
const cleanStr = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
const rej = (suffix: string, need: string, reason: string, ev: Record<string, unknown> = {}) =>
  rejectModernSaasVerdict('xff_ratelimit_bypass', `xff_${suffix}`, [need], reason, ev)

function parseIpv4Bytes(raw: string): readonly [number, number, number, number] | null {
  const parts = raw.split('.')
  if (parts.length !== 4) return null
  const nums: number[] = []
  for (const part of parts) {
    if (!IPV4_OCTET_RE.test(part)) return null
    const n = Number(part)
    if (n < 0 || n > 255) return null
    nums.push(n)
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!]
}

function canonicalizeIp(raw: unknown): string | null {
  const s = cleanStr(raw)
  if (!s || CONTROL_OR_SPACE_RE.test(s) || /[\[\]%/]/.test(s)) return null
  const v4 = parseIpv4Bytes(s)
  if (v4) return v4.join('.')
  if (!s.includes(':')) return null
  const halves = s.split('::')
  if (halves.length > 2) return null
  const parseHalf = (half: string, allowV4Tail: boolean): number[] | null => {
    if (!half) return []
    const groups = half.split(':'), out: number[] = []
    for (let i = 0; i < groups.length; i += 1) {
      const g = groups[i]!
      if (allowV4Tail && i === groups.length - 1 && g.includes('.')) {
        const tail = parseIpv4Bytes(g)
        if (!tail) return null
        out.push((tail[0] << 8) | tail[1], (tail[2] << 8) | tail[3])
      } else {
        if (!IPV6_HEX_GROUP_RE.test(g)) return null
        out.push(Number.parseInt(g, 16))
      }
    }
    return out
  }
  let words: number[]
  if (halves.length === 2) {
    const left = parseHalf(halves[0]!, false), right = parseHalf(halves[1]!, true)
    if (!left || !right) return null
    const fill = 8 - (left.length + right.length)
    if (fill < 1) return null
    words = [...left, ...new Array<number>(fill).fill(0), ...right]
  } else {
    const full = parseHalf(s, true)
    if (!full || full.length !== 8) return null
    words = full
  }
  if (words.slice(0, 5).every(w => w === 0) && words[5] === 0xffff) {
    return `${(words[6]! >> 8) & 0xff}.${words[6]! & 0xff}.${(words[7]! >> 8) & 0xff}.${words[7]! & 0xff}`
  }
  return words.map(w => w.toString(16).padStart(4, '0')).join(':')
}

function collectNonXffHeaders(headers: HeadersLike): Map<string, string> | null {
  const out = new Map<string, string>()
  if (!headers || typeof headers !== 'object') return out
  for (const [k, v] of Object.entries(headers)) {
    const nk = k.trim().toLowerCase()
    if (!nk || IGNORED_COMPARISON_HEADERS.has(nk)) continue
    if (typeof v !== 'string' || out.has(nk)) return null
    out.set(nk, v.trim())
  }
  return out
}

function canonicalNonXffHeaders(headers: HeadersLike): string | null {
  const map = collectNonXffHeaders(headers)
  if (!map) return null
  return [...map.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`).join('\u0000')
}

function diffNonXffHeaderName(a: HeadersLike, b: HeadersLike): string | null {
  const mapA = collectNonXffHeaders(a), mapB = collectNonXffHeaders(b)
  if (!mapA || !mapB) return '<duplicate>'
  for (const k of new Set([...mapA.keys(), ...mapB.keys()])) if (mapA.get(k) !== mapB.get(k)) return k
  return null
}

function getUniqueHeaderCI(headers: HeadersLike, targetLower: string): { ok: boolean; value: string | null } {
  if (!headers || typeof headers !== 'object') return { ok: true, value: null }
  let found: string | null = null
  for (const [k, v] of Object.entries(headers)) {
    if (k.trim().toLowerCase() !== targetLower) continue
    if (typeof v !== 'string' || found !== null) return { ok: false, value: null }
    found = v
  }
  return { ok: true, value: found }
}

function parseXffHeader(headers: HeadersLike): { present: boolean; valid: boolean; parsed: ParsedXff | null } {
  const bad = { present: true, valid: false, parsed: null }
  const hdr = getUniqueHeaderCI(headers, 'x-forwarded-for')
  if (!hdr.ok) return bad
  if (hdr.value === null) return { present: false, valid: true, parsed: null }
  const trimmed = hdr.value.trim()
  if (!trimmed) return bad
  const parts = trimmed.split(',').map(p => p.trim())
  if (parts.some(p => !p)) return bad
  const canonical: string[] = []
  for (const part of parts) {
    const ip = canonicalizeIp(part)
    if (!ip) return bad
    canonical.push(ip)
  }
  return { present: true, valid: true, parsed: { canonicalChain: canonical.join(', '), clientIp: canonical[0]! } }
}

function parseNonNegInt(raw: string | null): number | null {
  if (raw === null) return null
  const trimmed = raw.trim()
  if (!NON_NEG_INT_RE.test(trimmed)) return null
  const n = Number(trimmed)
  return Number.isSafeInteger(n) && n >= 0 ? n : null
}

function splitOutsideQuotes(raw: string, delimiter: ',' | ';'): string[] | null {
  const parts: string[] = []
  let inQuotes = false, escaped = false, start = 0
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!
    if (inQuotes) {
      if (escaped) {
        if (ch !== '"' && ch !== '\\') return null
        escaped = false
      } else if (ch === '\\') escaped = true
      else if (ch === '"') inQuotes = false
    } else if (ch === '"') inQuotes = true
    else if (ch === delimiter) {
      parts.push(raw.slice(start, i).trim())
      if (parts.length >= STRUCTURED_SEGMENT_BOUND) return null
      start = i + 1
    }
  }
  if (inQuotes || escaped) return null
  parts.push(raw.slice(start).trim())
  return parts
}

function parseSfString(raw: string): string | null {
  if (raw.length < 2 || raw[0] !== '"' || raw[raw.length - 1] !== '"') return null
  let out = ''
  for (let i = 1; i < raw.length - 1; ) {
    const ch = raw[i]!
    if (ch === '\\') {
      if (i + 1 >= raw.length - 1) return null
      const next = raw[i + 1]!
      if (next !== '"' && next !== '\\') return null
      out += next; i += 2
    } else if (ch === '"') return null
    else {
      const code = raw.charCodeAt(i)
      if (code < 0x20 || code > 0x7e) return null
      out += ch; i += 1
    }
  }
  return out.length > 0 ? out : null
}

function parseParamSegment(seg: string): { key: string; value: string | null } | null {
  const eqIdx = seg.indexOf('=')
  if (eqIdx === -1) {
    const key = seg.trim().toLowerCase()
    return STRUCTURED_PARAM_KEY_RE.test(key) ? { key, value: null } : null
  }
  const key = seg.slice(0, eqIdx).trim().toLowerCase(), value = seg.slice(eqIdx + 1).trim()
  return STRUCTURED_PARAM_KEY_RE.test(key) && value ? { key, value } : null
}

function splitStructuredHeader(raw: string, tag: 'ratelimit_header' | 'ratelimit_policy') {
  const prefix = tag === 'ratelimit_policy' ? 'ratelimit_policy' : 'ratelimit_header'
  const inv = tag === 'ratelimit_policy' ? 'invalid_ratelimit_policy_header' : 'invalid_ratelimit_header'
  if (raw.length > STRUCTURED_HEADER_CHAR_BOUND) return { ok: false as const, reason: `${prefix}_too_long` }
  if (HEADER_CTL_RE.test(raw)) return { ok: false as const, reason: inv }
  const trimmed = raw.trim()
  if (!trimmed) return { ok: false as const, reason: `empty_${prefix}` }
  const commaParts = splitOutsideQuotes(trimmed, ',')
  return commaParts ? { ok: true as const, trimmed, commaParts } : { ok: false as const, reason: inv }
}

function parseStructuredRateLimit(raw: string): ParsedStructuredRateLimit {
  const bad = (reason: string): ParsedStructuredRateLimit => ({ ok: false, policyName: null, limit: null, remaining: null, reset: null, reason })
  const split = splitStructuredHeader(raw, 'ratelimit_header')
  if (!split.ok) return bad(split.reason)
  const { trimmed, commaParts } = split

  let limit: number | null = null, remaining: number | null = null, reset: number | null = null
  const seenKeys = new Set<string>()
  const applyParam = (key: string, value: string | null): string | null => {
    if (seenKeys.has(key)) return 'duplicate_ratelimit_param'
    seenKeys.add(key)
    if (key === 'limit') {
      const n = parseNonNegInt(value)
      if (n === null) return 'invalid_ratelimit_limit'
      limit = n
    } else if (key === 'remaining' || key === 'r') {
      if (remaining !== null) return 'duplicate_ratelimit_remaining'
      const n = parseNonNegInt(value)
      if (n === null) return 'invalid_ratelimit_remaining'
      remaining = n
    } else if (key === 'reset' || key === 't') {
      if (reset !== null) return 'duplicate_ratelimit_reset'
      const n = parseNonNegInt(value)
      if (n === null) return 'invalid_ratelimit_reset'
      reset = n
    }
    return null
  }

  const inv = 'invalid_ratelimit_header'
  if (trimmed.startsWith('"')) {
    if (commaParts.length !== 1) return bad('multi_policy_ratelimit_ambiguous')
    const segs = splitOutsideQuotes(commaParts[0]!, ';')
    if (!segs || segs.length < 2 || segs.some(s => !s)) return bad(inv)
    const policyName = parseSfString(segs[0]!)
    if (!policyName) return bad('invalid_ratelimit_policy_name')
    for (let i = 1; i < segs.length; i += 1) {
      const param = parseParamSegment(segs[i]!)
      if (!param) return bad(inv)
      const err = applyParam(param.key, param.value)
      if (err) return bad(err)
    }
    return remaining === null && reset === null && limit === null
      ? bad('empty_ratelimit_params') : { ok: true, policyName, limit, remaining, reset }
  }

  if (commaParts.some(p => !p)) return bad(inv)
  const allowSemi = commaParts.length === 1
  for (const member of commaParts) {
    const segs = splitOutsideQuotes(member, ';')
    if (!segs || segs.length === 0 || segs.some(s => !s)) return bad(inv)
    const head = parseParamSegment(segs[0]!)
    if (!head || head.value === null) return bad(inv)
    const headKnown = STRUCTURED_RL_KNOWN_KEYS.has(head.key)
    const headErr = applyParam(head.key, head.value)
    if (headErr) return bad(headErr)
    for (let i = 1; i < segs.length; i += 1) {
      const sub = parseParamSegment(segs[i]!)
      if (!sub) return bad(inv)
      if (STRUCTURED_RL_KNOWN_KEYS.has(sub.key)) {
        if (!allowSemi || !headKnown) return bad('ambiguous_ratelimit_subparam')
        const subErr = applyParam(sub.key, sub.value)
        if (subErr) return bad(subErr)
      }
    }
  }
  return remaining === null && reset === null && limit === null
    ? bad('empty_ratelimit_params') : { ok: true, policyName: null, limit, remaining, reset }
}

function parseStructuredRateLimitPolicy(raw: string): ParsedStructuredRateLimitPolicy {
  const bad = (reason: string): ParsedStructuredRateLimitPolicy => ({ ok: false, policyName: null, quota: null, window: null, reason })
  const inv = 'invalid_ratelimit_policy_header'
  const split = splitStructuredHeader(raw, 'ratelimit_policy')
  if (!split.ok) return bad(split.reason)
  if (split.commaParts.length !== 1) return bad('multi_policy_ratelimit_policy_ambiguous')
  const segs = splitOutsideQuotes(split.commaParts[0]!, ';')
  if (!segs || segs.length === 0 || segs.some(s => !s)) return bad(inv)

  let policyName: string | null = null, quota: number | null = null, window: number | null = null, paramStart = 1
  const head = segs[0]!
  if (head.startsWith('"')) {
    policyName = parseSfString(head)
    if (!policyName) return bad('invalid_ratelimit_policy_name')
  } else if (NON_NEG_INT_RE.test(head)) {
    quota = parseNonNegInt(head)
    if (quota === null) return bad('invalid_ratelimit_policy_quota')
  } else if (head.includes('=')) paramStart = 0
  else return bad(inv)

  const seenKeys = new Set<string>()
  for (let i = paramStart; i < segs.length; i += 1) {
    const param = parseParamSegment(segs[i]!)
    if (!param) return bad(inv)
    if (seenKeys.has(param.key)) return bad('duplicate_ratelimit_policy_param')
    seenKeys.add(param.key)
    if (param.key === 'q') {
      const n = parseNonNegInt(param.value)
      if (n === null) return bad('invalid_ratelimit_policy_quota')
      if (quota !== null && quota !== n) return bad('conflicting_ratelimit_policy_quota')
      quota = n
    } else if (param.key === 'w') {
      const n = parseNonNegInt(param.value)
      if (n === null) return bad('invalid_ratelimit_policy_window')
      window = n
    }
  }
  return quota === null ? bad('missing_ratelimit_policy_quota') : { ok: true, policyName, quota, window }
}

function readUniqueIntHeaders(headers: HeadersLike, names: readonly string[]): { ok: true; values: number[] } | { ok: false; reason: string } {
  const values: number[] = []
  for (const name of names) {
    const hdr = getUniqueHeaderCI(headers, name)
    if (!hdr.ok) return { ok: false, reason: `duplicate_${name}` }
    if (hdr.value === null) continue
    const n = parseNonNegInt(hdr.value)
    if (n === null) return { ok: false, reason: `invalid_${name}` }
    values.push(n)
  }
  return { ok: true, values }
}

function readStructuredRL(headers: HeadersLike): { ok: true; parsed: ParsedStructuredRateLimit | null } | { ok: false; reason: string } {
  const hdr = getUniqueHeaderCI(headers, 'ratelimit')
  if (!hdr.ok) return { ok: false, reason: 'duplicate_ratelimit_header' }
  if (hdr.value === null) return { ok: true, parsed: null }
  const parsed = parseStructuredRateLimit(hdr.value)
  return parsed.ok ? { ok: true, parsed } : { ok: false, reason: parsed.reason ?? 'invalid_ratelimit_header' }
}

function extractRemaining(headers: HeadersLike): { ok: true; value: number } | { ok: false; reason: string } {
  const ints = readUniqueIntHeaders(headers, ['ratelimit-remaining', 'x-ratelimit-remaining'])
  if (!ints.ok) return ints
  const rl = readStructuredRL(headers)
  if (!rl.ok) return rl
  const present = [...ints.values, ...(rl.parsed?.remaining != null ? [rl.parsed.remaining] : [])]
  if (present.length === 0) return { ok: false, reason: 'missing' }
  if (new Set(present).size > 1) return { ok: false, reason: 'conflicting_remaining_headers' }
  return { ok: true, value: present[0]! }
}

function extractLimitPolicy(headers: HeadersLike): string | null {
  const ints = readUniqueIntHeaders(headers, ['ratelimit-limit', 'x-ratelimit-limit'])
  const rl = readStructuredRL(headers)
  const polHdr = getUniqueHeaderCI(headers, 'ratelimit-policy')
  if (!ints.ok || !rl.ok || !polHdr.ok) return null
  const quotas = [...ints.values]
  if (rl.parsed?.limit != null) quotas.push(rl.parsed.limit)
  const rlName = rl.parsed?.policyName ?? null
  let polName: string | null = null, polWindow: number | null = null
  if (polHdr.value !== null) {
    const parsedPol = parseStructuredRateLimitPolicy(polHdr.value)
    if (!parsedPol.ok || parsedPol.quota === null) return null
    quotas.push(parsedPol.quota); polName = parsedPol.policyName; polWindow = parsedPol.window
  }
  if (quotas.length === 0 || new Set(quotas).size > 1) return null
  if (rlName !== null && polName !== null && rlName !== polName) return null
  const effName = polName ?? rlName, parts = [String(quotas[0]!)]
  if (effName !== null) parts.push(`policy=${JSON.stringify(effName)}`)
  if (polWindow !== null) parts.push(`w=${polWindow}`)
  return parts.join(';')
}

function earliestBaselineExpiryMs(baseline: readonly XffRateLimitExchange[]): { ok: true; earliestMs: number | null } | { ok: false; reason: string } {
  let earliest: number | null = null
  const consider = (ms: number): void => { if (earliest === null || ms < earliest) earliest = ms }
  for (const ex of baseline) {
    const resets = readUniqueIntHeaders(ex.responseHeaders, ['ratelimit-reset', 'x-ratelimit-reset'])
    if (!resets.ok) return resets
    for (const val of resets.values) {
      consider(val >= MIN_EPOCH_MS ? val : val >= EPOCH_SECONDS_THRESHOLD ? val * 1000 : ex.ts + val * 1000)
    }
    const rl = readStructuredRL(ex.responseHeaders)
    if (!rl.ok) return rl
    if (rl.parsed?.reset != null) {
      const expiryMs = ex.ts + rl.parsed.reset * 1000
      if (!Number.isSafeInteger(expiryMs)) return { ok: false, reason: 'invalid_ratelimit_reset' }
      consider(expiryMs)
    }
    if (ex.status === 429) {
      const retryHdr = getUniqueHeaderCI(ex.responseHeaders, 'retry-after')
      if (!retryHdr.ok) return { ok: false, reason: 'duplicate_retry_after' }
      if (retryHdr.value !== null) {
        const delta = parseNonNegInt(retryHdr.value)
        if (delta !== null) consider(ex.ts + delta * 1000)
        else {
          const parsedDate = Date.parse(retryHdr.value.trim())
          if (!Number.isFinite(parsedDate)) return { ok: false, reason: 'invalid_retry_after' }
          consider(parsedDate)
        }
      }
    }
  }
  return { ok: true, earliestMs: earliest }
}

const isValidBaselineStatus = (s: number | null) => typeof s === 'number' && Number.isInteger(s) && s >= 100 && s < 500 && s !== 404 && s !== 410
const isValidSpoofedStatus = (s: number | null) => isValidBaselineStatus(s) && s! >= 200 && s !== 429
const matchesStepOrDepleted = (prev: number, curr: number, step: number, status: number | null) =>
  prev - curr === step || (prev <= step && curr === 0 && status === 429)

export function evaluateXffRateLimitBypass(input: XffRateLimitBypassInput): ModernSaasOracleVerdict {
  if (!input || typeof input !== 'object' || !Array.isArray(input.baseline) || !input.spoofed) {
    return rejectModernSaasVerdict(
      'xff_ratelimit_bypass', 'xff_malformed_input', ['baseline', 'spoofed', 'spoofedFollowUp', 'postSpoofControl'],
      'Requires baseline (>=3), spoofed, spoofedFollowUp, and postSpoofControl.',
    )
  }
  if (!input.postSpoofControl) return rej('missing_post_spoof_control', 'mandatory_post_spoof_control', 'Missing postSpoofControl.')
  if (!input.spoofedFollowUp) return rej('missing_spoof_followup', 'mandatory_second_spoof_exchange', 'Missing spoofedFollowUp.')
  if (input.baseline.length < 3) {
    return rej('insufficient_baseline', 'at_least_three_baseline_exchanges', `Baseline < 3 (${input.baseline.length}).`)
  }

  const { baseline, spoofed, spoofedFollowUp: follow, postSpoofControl: ctrl } = input
  const all = [
    ...baseline.map((ex, idx) => ({ role: `baseline[${idx}]`, ex })),
    { role: 'spoofed', ex: spoofed },
    { role: 'spoofedFollowUp', ex: follow },
    { role: 'postSpoofControl', ex: ctrl },
  ]

  // 1. Custody, distinct IDs, timestamps, identical target/actor/credential/body/egressIp/non-XFF headers/policy
  const seenIds = new Set<string>(), traceIds: Array<string | null> = []
  let exp: {
    origin: string; method: string; path: string; actor: string; credFp: string
    bodyHash: string; egressIp: string; headersKey: string; limit: string
  } | null = null

  for (const { role, ex } of all) {
    if (!ex || typeof ex !== 'object') return rej('malformed_exchange', 'valid_exchange_record', `${role} is malformed.`)
    if (!isHostVerifiedExchangeWitness(ex.hostWitness)) {
      return rej('unverified_exchange', 'branded_host_verified_witness', `${role} invalid hostWitness.`, { role })
    }
    const id = ex.hostWitness.signedExchangeId
    if (ex.signedExchangeId !== undefined && (typeof ex.signedExchangeId !== 'string' || ex.signedExchangeId.trim() !== id)) {
      return rej('unverified_exchange', 'matching_signed_exchange_id', `${role} signedExchangeId mismatch.`)
    }
    if (seenIds.has(id)) return rej('duplicate_exchange_id', 'distinct_signed_exchange_ids', `Duplicate "${id}" in ${role}.`, { role })
    seenIds.add(id)
    if (typeof ex.ts !== 'number' || !Number.isInteger(ex.ts) || ex.ts < MIN_EPOCH_MS || ex.ts > MAX_EPOCH_MS) {
      return rej('invalid_timestamp', 'valid_epoch_ms_timestamp', `${role} invalid ts.`, { role })
    }
    const origin = normalizeHttpOrigin(ex.origin)
    if (!origin) return rej('invalid_origin', 'valid_http_or_https_origin', `${role} invalid origin.`)
    const method = cleanStr(ex.method).toUpperCase()
    if (!method || !HTTP_METHOD_RE.test(method)) return rej('invalid_method', 'valid_http_method', `${role} invalid method.`)
    const path = normalizeCleanPath(ex.path, true)
    if (!path) return rej('invalid_path', 'valid_normalized_path', `${role} invalid path.`)
    const actor = cleanStr(ex.actor).toLowerCase()
    if (!actor || CONTROL_OR_SPACE_RE.test(actor)) return rej('actor_mismatch', 'host_attested_actor', `${role} missing actor.`, { role })
    const credFp = cleanStr(ex.credentialFingerprint).toLowerCase()
    if (!CREDENTIAL_FP_RE.test(credFp)) {
      return rej('credential_fingerprint_mismatch', 'host_attested_credential_fingerprint', `${role} invalid credentialFingerprint.`, { role })
    }
    const bodyHash = cleanStr(ex.requestBodyHash).toLowerCase()
    if (!bodyHash || CONTROL_OR_SPACE_RE.test(bodyHash)) return rej('missing_request_body_hash', 'request_body_hash', `${role} missing bodyHash.`)
    const egressIp = canonicalizeIp(ex.egressIp)
    if (!egressIp) return rej('invalid_egress_ip', 'broker_attested_egress_ip', `${role} invalid egressIp.`)
    const limit = extractLimitPolicy(ex.responseHeaders)
    if (!limit) return rej('missing_or_invalid_limit_policy', 'consistent_ratelimit_limit_policy', `${role} missing/invalid limit policy.`)
    const traceHdr = getUniqueHeaderCI(ex.requestHeaders, 'x-kovo-trace-id')
    if (!traceHdr.ok) return rej('trace_id_partition', NEED_TRACE, `${role} duplicate x-kovo-trace-id.`, { role })
    if (traceHdr.value !== null) {
      const t = traceHdr.value.trim()
      if (!t || HEADER_CTL_RE.test(t)) return rej('trace_id_partition', NEED_TRACE, `${role} malformed x-kovo-trace-id.`, { role })
      traceIds.push(t)
    } else traceIds.push(null)
    const headersKey = canonicalNonXffHeaders(ex.requestHeaders)
    if (headersKey === null) {
      return rej('request_headers_asymmetric', NEED_HDR, `${role} duplicate header.`, { role, header: '<duplicate>' })
    }

    if (!exp) {
      exp = { origin, method, path, actor, credFp, bodyHash, egressIp, headersKey, limit }
    } else {
      if (origin !== exp.origin || method !== exp.method || path !== exp.path) {
        return rej('target_mismatch', 'identical_origin_method_path', `${role} mismatches target.`)
      }
      if (actor !== exp.actor) {
        return rej('actor_mismatch', 'identical_actor_across_sequence', `${role} actor ${actor} !== ${exp.actor}.`, {
          role, actor, expectedActor: exp.actor,
        })
      }
      if (credFp !== exp.credFp) {
        return rej('credential_fingerprint_mismatch', 'identical_credential_fingerprint_across_sequence', `${role} credFp mismatch.`, { role })
      }
      if (bodyHash !== exp.bodyHash) return rej('request_body_mismatch', 'identical_request_body', `${role} bodyHash mismatch.`)
      if (egressIp !== exp.egressIp) return rej('egress_ip_mismatch', 'identical_broker_egress_ip', `${role} egressIp mismatch.`)
      if (headersKey !== exp.headersKey) {
        const diffHdr = diffNonXffHeaderName(baseline[0]!.requestHeaders, ex.requestHeaders) ?? 'unknown'
        return rej(
          ALT_IP_HEADERS.has(diffHdr) ? 'alt_ip_header_asymmetry' : 'request_headers_asymmetric',
          NEED_HDR, `${role} differs on "${diffHdr}".`, { role, header: diffHdr },
        )
      }
      if (limit !== exp.limit) return rej('limit_policy_mismatch', 'identical_ratelimit_limit_policy', `${role} limit mismatch.`)
    }
  }
  const baseSig = exp!

  // 1b. x-kovo-trace-id nonce invariant: all absent, all identical, or all pairwise distinct
  const presentTraceIds = traceIds.filter((v): v is string => v !== null)
  if (presentTraceIds.length > 0) {
    if (presentTraceIds.length !== all.length) {
      return rej('trace_id_partition', NEED_TRACE, `x-kovo-trace-id present on ${presentTraceIds.length}/${all.length}.`)
    }
    const exactUnique = new Set(presentTraceIds).size, lowerUnique = new Set(presentTraceIds.map(v => v.toLowerCase())).size
    if (exactUnique !== 1 && lowerUnique !== all.length) {
      return rej('trace_id_partition', NEED_TRACE, `x-kovo-trace-id partially reused (${exactUnique}/${all.length}).`)
    }
  }

  // 2. Monotonic timestamps & window bounds
  for (let i = 1; i < baseline.length; i += 1) {
    if (baseline[i]!.ts < baseline[i - 1]!.ts) return rej('non_monotonic_timestamps', 'monotonic_timestamps', `baseline[${i}] precedes [${i - 1}].`)
  }
  const firstBase = baseline[0]!, lastBase = baseline[baseline.length - 1]!
  if (spoofed.ts < lastBase.ts) return rej('spoof_before_baseline', 'spoof_after_baseline_last', 'spoofed precedes final baseline.')
  if (follow.ts < spoofed.ts) return rej('followup_before_spoof', 'followup_after_spoof', 'spoofedFollowUp precedes spoofed.')
  if (ctrl.ts < spoofed.ts) return rej('control_before_spoof', 'control_after_spoof', 'postSpoofControl precedes spoofed.')
  const spoofDeltaMs = spoofed.ts - lastBase.ts
  if (spoofDeltaMs > MAX_SPOOF_DELTA_MS) return rej('spoof_delay_exceeded', 'spoof_within_30000ms', `Spoof delay ${spoofDeltaMs}ms > ${MAX_SPOOF_DELTA_MS}ms.`)
  const totalSpanMs = Math.max(follow.ts, ctrl.ts) - firstBase.ts
  if (totalSpanMs > MAX_TOTAL_SPAN_MS) {
    return rej('sequence_window_exceeded', 'sequence_within_60000ms', `Span ${totalSpanMs}ms > ${MAX_TOTAL_SPAN_MS}ms.`)
  }

  // 3. Baseline consistent XFF + consistent positive decrement step
  let baseXff: ParsedXff | null = null
  const baseRem: number[] = []
  for (let i = 0; i < baseline.length; i += 1) {
    const ex = baseline[i]!
    if (!isValidBaselineStatus(ex.status)) {
      return rej('invalid_baseline_status', 'valid_baseline_status', `baseline[${i}] status ${String(ex.status ?? 'null')}.`)
    }
    const xff = parseXffHeader(ex.requestHeaders)
    if (!xff.valid) return rej('invalid_baseline_xff', 'valid_baseline_xff_ip', `baseline[${i}] malformed XFF.`)
    if (i === 0) baseXff = xff.parsed
    else if ((xff.parsed?.canonicalChain ?? null) !== (baseXff?.canonicalChain ?? null)) {
      return rej('inconsistent_baseline_xff', 'consistent_baseline_client_ip', `baseline[${i}] changed XFF.`)
    }
    const rem = extractRemaining(ex.responseHeaders)
    if (!rem.ok) return rej('missing_or_invalid_remaining', NEED_REM, `baseline[${i}] invalid remaining (${rem.reason}).`)
    baseRem.push(rem.value)
  }
  const step = baseRem[0]! - baseRem[1]!
  if (step <= 0) return rej('baseline_not_decrementing', 'strict_consistent_baseline_decrement', `Baseline did not decrement (${baseRem[0]}->${baseRem[1]}).`)
  for (let i = 2; i < baseRem.length; i += 1) {
    const prev = baseRem[i - 1]!, curr = baseRem[i]!
    if (!matchesStepOrDepleted(prev, curr, step, baseline[i]!.status)) {
      return rej('baseline_inconsistent_step', 'consistent_baseline_decrement_step', `baseline[${i}] (${prev}->${curr}) violates step ${step}.`)
    }
  }
  const firstRem = baseRem[0]!, lastRem = baseRem[baseRem.length - 1]!

  // 4. Spoofed + spoofedFollowUp: same valid distinct IPv4/IPv6 XFF, fresh reset, consistent decrement
  if (!isValidSpoofedStatus(spoofed.status)) return rej('invalid_spoofed_status', 'valid_spoofed_status', `Spoofed status ${String(spoofed.status ?? 'null')}.`)
  if (!isValidBaselineStatus(follow.status)) {
    return rej('invalid_followup_status', 'valid_followup_status', `FollowUp status ${String(follow.status ?? 'null')}.`)
  }
  const spoofXff = parseXffHeader(spoofed.requestHeaders), followXff = parseXffHeader(follow.requestHeaders)
  if (!spoofXff.present || !spoofXff.valid || !spoofXff.parsed) {
    return rej('missing_or_invalid_spoofed_xff', 'valid_spoofed_ipv4_or_ipv6_xff', 'Spoofed lacks valid IPv4/IPv6 XFF.')
  }
  if (!followXff.present || !followXff.valid || !followXff.parsed || followXff.parsed.canonicalChain !== spoofXff.parsed.canonicalChain) {
    return rej('followup_xff_mismatch', 'same_spoofed_xff_on_followup', 'spoofedFollowUp XFF differs from spoofed.')
  }
  if (baseXff !== null && (spoofXff.parsed.clientIp === baseXff.clientIp || spoofXff.parsed.canonicalChain === baseXff.canonicalChain)) {
    return rej('spoofed_ip_matches_baseline', 'distinct_spoofed_client_ip', `Spoofed XFF (${spoofXff.parsed.clientIp}) matches baseline.`)
  }
  if (baseXff === null && spoofXff.parsed.clientIp === baseSig.egressIp) {
    return rej('spoofed_ip_matches_egress_ip', 'distinct_spoofed_client_ip', `Spoofed XFF (${spoofXff.parsed.clientIp}) matches egressIp.`)
  }
  const spoofRem = extractRemaining(spoofed.responseHeaders), followRem = extractRemaining(follow.responseHeaders)
  if (!spoofRem.ok) return rej('missing_or_invalid_spoofed_remaining', NEED_REM, 'Spoofed invalid remaining.')
  if (!followRem.ok) return rej('missing_or_invalid_followup_remaining', NEED_REM, 'FollowUp invalid remaining.')
  if (spoofRem.value <= lastRem || spoofRem.value < firstRem) {
    return rej('quota_not_reset_to_fresh_bucket', 'spoofed_remaining_reset_to_baseline_initial', `Spoofed (${spoofRem.value}) <= ${lastRem}/${firstRem}.`)
  }
  if (!matchesStepOrDepleted(spoofRem.value, followRem.value, step, follow.status)) {
    return rej('spoof_followup_inconsistent_decrement', 'consistent_spoof_bucket_decrement', `FollowUp (${followRem.value}) violates step ${step}.`)
  }

  // 5. Earliest baseline expiry across ALL reset/Retry-After/structured headers with 1000ms skew margin
  const expiryCheck = earliestBaselineExpiryMs(baseline)
  if (!expiryCheck.ok) return rej('invalid_reset_header', 'valid_ratelimit_reset_header', `Invalid reset header (${expiryCheck.reason}).`)
  if (expiryCheck.earliestMs !== null && spoofed.ts >= expiryCheck.earliestMs - CLOCK_SKEW_MARGIN_MS) {
    return rej('ratelimit_window_rolled_over', 'no_natural_window_rollover', `Spoofed (${spoofed.ts}) near expiry (${expiryCheck.earliestMs}).`)
  }

  // 6. Mandatory post-spoof IP-A control must decrement by step (or stay 0 with 429)
  if (!isValidBaselineStatus(ctrl.status)) {
    return rej('invalid_control_status', 'valid_post_spoof_control_status', `Control status ${String(ctrl.status ?? 'null')}.`)
  }
  const ctrlXff = parseXffHeader(ctrl.requestHeaders)
  if (!ctrlXff.valid || (ctrlXff.parsed?.canonicalChain ?? null) !== (baseXff?.canonicalChain ?? null)) {
    return rej('control_xff_mismatch', 'post_spoof_control_same_baseline_ip', 'postSpoofControl XFF differs from baseline.')
  }
  const ctrlRem = extractRemaining(ctrl.responseHeaders)
  if (!ctrlRem.ok) return rej('missing_or_invalid_control_remaining', NEED_REM, 'Control invalid remaining.')
  if (!matchesStepOrDepleted(lastRem, ctrlRem.value, step, ctrl.status)) {
    return rej(
      ctrlRem.value > lastRem ? 'control_bucket_also_reset' : 'control_did_not_decrement',
      'baseline_bucket_strictly_decremented_or_429',
      `postSpoofControl (${ctrlRem.value}) violated step ${step} from ${lastRem}.`,
    )
  }

  return Object.freeze({
    confirmed: true, oracleId: 'xff_ratelimit_bypass',
    reason: `Confirmed XFF rate-limit bypass on ${baseSig.method} ${baseSig.origin}${baseSig.path}: `
      + `baseline ${baseRem.join('->')} (step ${step}), spoofed ${spoofXff.parsed.clientIp} `
      + `${spoofRem.value}->${followRem.value}, control ${ctrlRem.value}.`,
    rejectedBy: null, missingEvidence: Object.freeze([]),
    evidence: Object.freeze({
      origin: baseSig.origin, method: baseSig.method, normalizedPath: baseSig.path, limitPolicy: baseSig.limit, egressIp: baseSig.egressIp,
      baselineExchangeIds: Object.freeze(baseline.map(e => e.hostWitness.signedExchangeId)),
      spoofedExchangeId: spoofed.hostWitness.signedExchangeId,
      spoofedFollowUpExchangeId: follow.hostWitness.signedExchangeId,
      postSpoofControlExchangeId: ctrl.hostWitness.signedExchangeId,
      baselineClientIp: baseXff?.clientIp ?? null, spoofedClientIp: spoofXff.parsed.clientIp, step,
      baselineRemaining: Object.freeze(baseRem), spoofedRemaining: spoofRem.value,
      spoofedFollowUpRemaining: followRem.value, postSpoofControlRemaining: ctrlRem.value, spoofDeltaMs, totalSpanMs,
    }),
  })
}

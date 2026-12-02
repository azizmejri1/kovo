/**
 * Pure R3-05 confirmation-kernel oracle: Differential `X-Forwarded-For` `RateLimit-Remaining`
 * Bypass (`CC-BC`).
 *
 * Synchronous, deterministic, zero-I/O, fail-closed verdict producer. Confirms an IP-spoofing
 * rate-limit bypass ONLY when a branded host-verified exchange sequence on the EXACT SAME
 * `(origin, method, normalizedPath, requestBodyHash, egressIp, non-XFF/non-trace requestHeaders,
 * RateLimit/RateLimit-Limit/Policy)` within `<= 60_000ms` proves all of:
 *   1. All exchanges carry valid branded `HostVerifiedExchangeWitness`, distinct `signedExchangeId`,
 *      and valid epoch-ms timestamps (`>= 1_000_000_000_000`);
 *   2. `>= 3` baseline exchanges from the same client IP decrement by a consistent positive step
 *      (rejecting static headers and round-robin `9, 9, 8` multi-replica patterns);
 *   3. Two spoofed exchanges (`spoofed` and `spoofedFollowUp`) with the SAME valid IPv4/IPv6
 *      `X-Forwarded-For` strictly different from baseline: `spoofed` resets to a fresh bucket
 *      (`>= baseline[0]` and `> baseline[last]`) AND `spoofedFollowUp` decrements consistently
 *      (`spoofed - step`, falsifying multi-replica per-node counters);
 *   4. Mandatory `postSpoofControl` (baseline IP-A) stays on the depleted bucket (`baseline[last] - step`,
 *      or `0` with `429`), ruling out natural rollover and multi-replica noise;
 *   5. Earliest expiry across ALL baseline `RateLimit-Reset`, `X-RateLimit-Reset`, `Retry-After` (429),
 *      and structured `RateLimit: ...;t=/reset=` headers satisfies `spoofed.ts < expiry - 1000ms`.
 *
 * Defensive QA framing: falsifies static headers, window rollovers, multi-replica counters, and request asymmetry fail-closed.
 */
import {
  isHostVerifiedExchangeWitness,
  normalizeHttpOrigin,
  type HostVerifiedExchangeWitness,
  type ModernSaasOracleId,
  type ModernSaasOracleVerdict,
} from './sca-corroborated-cve.ts'

export { createHostVerifiedExchangeWitness, isHostVerifiedExchangeWitness } from './sca-corroborated-cve.ts'
export type { HostVerifiedExchangeWitness, ModernSaasOracleId, ModernSaasOracleVerdict } from './sca-corroborated-cve.ts'

export interface XffRateLimitExchange {
  readonly hostWitness: HostVerifiedExchangeWitness
  readonly signedExchangeId?: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly status: number | null
  readonly ts: number
  readonly actor: string
  readonly credentialFingerprint: string
  readonly requestBodyHash: string
  readonly egressIp: string
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
}

export interface XffRateLimitBypassInput {
  readonly baseline: readonly XffRateLimitExchange[]
  readonly spoofed: XffRateLimitExchange
  readonly spoofedFollowUp: XffRateLimitExchange
  readonly postSpoofControl: XffRateLimitExchange
}

interface ParsedXff { readonly canonicalChain: string; readonly clientIp: string }

const MAX_TOTAL_SPAN_MS = 60_000
const MAX_SPOOF_DELTA_MS = 30_000
const CLOCK_SKEW_MARGIN_MS = 1_000
const MIN_EPOCH_MS = 1_000_000_000_000
const MAX_EPOCH_MS = 9_999_999_999_999
const EPOCH_SECONDS_THRESHOLD = 1_000_000_000
const CONTROL_OR_SPACE_RE = /[\s\u0000-\u001f\u007f]/
const CREDENTIAL_FP_RE = /^[0-9a-f]{64}$/i
const PERCENT_TRAVERSAL_RE = /%(?:2e|2f|5c|3b)/i
const HTTP_METHOD_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i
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

function fail(rejectedBy: string, missingEvidence: readonly string[], reason: string, evidence: Record<string, unknown> = {}): ModernSaasOracleVerdict {
  return Object.freeze({ confirmed: false, oracleId: 'xff_ratelimit_bypass', reason, rejectedBy, missingEvidence: Object.freeze([...missingEvidence]), evidence: Object.freeze({ ...evidence }) })
}

function normalizePath(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed || !trimmed.startsWith('/') || trimmed.startsWith('//') || CONTROL_OR_SPACE_RE.test(trimmed)) return null
  if (trimmed.includes('\\') || PERCENT_TRAVERSAL_RE.test(trimmed)) return null
  const qIdx = trimmed.indexOf('?'), hIdx = trimmed.indexOf('#')
  const pathOnly = trimmed.slice(0, Math.min(qIdx >= 0 ? qIdx : trimmed.length, hIdx >= 0 ? hIdx : trimmed.length))
  const segs = pathOnly.split('/').slice(1)
  if (pathOnly.length > 1 && segs[segs.length - 1] === '') segs.pop()
  if (segs.some(s => s === '' || s === '.' || s === '..' || s.includes(';'))) return null
  return segs.length === 0 ? '/' : `/${segs.join('/')}`
}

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
  if (typeof raw !== 'string') return null
  const s = raw.trim()
  if (!s || CONTROL_OR_SPACE_RE.test(s) || s.includes('[') || s.includes(']') || s.includes('%') || s.includes('/')) return null
  const v4 = parseIpv4Bytes(s)
  if (v4) return `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}`
  if (!s.includes(':')) return null
  const halves = s.split('::')
  if (halves.length > 2) return null
  const parseHalf = (half: string, allowIpv4Tail: boolean): number[] | null => {
    if (!half) return []
    const groups = half.split(':'), out: number[] = []
    for (let i = 0; i < groups.length; i += 1) {
      const g = groups[i]!
      if (allowIpv4Tail && i === groups.length - 1 && g.includes('.')) {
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
  if (words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0xffff) {
    return `${(words[6]! >> 8) & 0xff}.${words[6]! & 0xff}.${(words[7]! >> 8) & 0xff}.${words[7]! & 0xff}`
  }
  return words.map(w => w.toString(16).padStart(4, '0')).join(':')
}

function canonicalNonXffHeaders(headers: Readonly<Record<string, string>> | null | undefined): string {
  if (!headers || typeof headers !== 'object') return ''
  const entries: Array<readonly [string, string]> = []
  for (const [k, v] of Object.entries(headers)) {
    const nk = k.trim().toLowerCase()
    if (!nk || IGNORED_COMPARISON_HEADERS.has(nk) || typeof v !== 'string') continue
    entries.push([nk, v.trim()])
  }
  entries.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
  return entries.map(([k, v]) => `${k}=${v}`).join('\u0000')
}

function diffNonXffHeaderName(a: Readonly<Record<string, string>> | null | undefined, b: Readonly<Record<string, string>> | null | undefined): string | null {
  const mapA = new Map<string, string>(), mapB = new Map<string, string>()
  for (const [k, v] of Object.entries(a ?? {})) { const nk = k.trim().toLowerCase(); if (nk && !IGNORED_COMPARISON_HEADERS.has(nk) && typeof v === 'string') mapA.set(nk, v.trim()) }
  for (const [k, v] of Object.entries(b ?? {})) { const nk = k.trim().toLowerCase(); if (nk && !IGNORED_COMPARISON_HEADERS.has(nk) && typeof v === 'string') mapB.set(nk, v.trim()) }
  for (const k of new Set([...mapA.keys(), ...mapB.keys()])) if (mapA.get(k) !== mapB.get(k)) return k
  return null
}

function getUniqueHeaderCI(
  headers: Readonly<Record<string, string>> | null | undefined,
  targetLower: string,
): { readonly ok: boolean; readonly value: string | null } {
  if (!headers || typeof headers !== 'object') return { ok: true, value: null }
  let found: string | null = null
  for (const [k, v] of Object.entries(headers)) {
    if (k.trim().toLowerCase() !== targetLower) continue
    if (typeof v !== 'string') return { ok: false, value: null }
    if (found !== null) return { ok: false, value: null }
    found = v
  }
  return { ok: true, value: found }
}

function parseXffHeader(headers: Readonly<Record<string, string>> | null | undefined): { readonly present: boolean; readonly valid: boolean; readonly parsed: ParsedXff | null } {
  const hdr = getUniqueHeaderCI(headers, 'x-forwarded-for')
  if (!hdr.ok) return { present: true, valid: false, parsed: null }
  const raw = hdr.value
  if (raw === null) return { present: false, valid: true, parsed: null }
  const trimmed = raw.trim()
  if (!trimmed) return { present: true, valid: false, parsed: null }
  const parts = trimmed.split(',').map(p => p.trim())
  if (parts.some(p => !p)) return { present: true, valid: false, parsed: null }
  const canonical: string[] = []
  for (const part of parts) {
    const ip = canonicalizeIp(part)
    if (!ip) return { present: true, valid: false, parsed: null }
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

interface ParsedStructuredRateLimit {
  readonly ok: boolean
  readonly policyName: string | null
  readonly limit: number | null
  readonly remaining: number | null
  readonly reset: number | null
  readonly reason?: string
}

interface ParsedStructuredRateLimitPolicy {
  readonly ok: boolean
  readonly policyName: string | null
  readonly quota: number | null
  readonly window: number | null
  readonly reason?: string
}

function splitOutsideQuotes(raw: string, delimiter: ',' | ';'): string[] | null {
  const parts: string[] = []
  let inQuotes = false
  let escaped = false
  let start = 0
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!
    if (inQuotes) {
      if (escaped) {
        if (ch !== '"' && ch !== '\\') return null
        escaped = false
      } else if (ch === '\\') {
        escaped = true
      } else if (ch === '"') {
        inQuotes = false
      }
    } else if (ch === '"') {
      inQuotes = true
    } else if (ch === delimiter) {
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
      out += next
      i += 2
    } else if (ch === '"') {
      return null
    } else {
      const code = raw.charCodeAt(i)
      if (code < 0x20 || code > 0x7e) return null
      out += ch
      i += 1
    }
  }
  return out.length > 0 ? out : null
}

function parseParamSegment(seg: string): { readonly key: string; readonly value: string | null } | null {
  const eqIdx = seg.indexOf('=')
  if (eqIdx === -1) {
    const key = seg.trim().toLowerCase()
    return STRUCTURED_PARAM_KEY_RE.test(key) ? { key, value: null } : null
  }
  const key = seg.slice(0, eqIdx).trim().toLowerCase()
  const value = seg.slice(eqIdx + 1).trim()
  if (!STRUCTURED_PARAM_KEY_RE.test(key) || !value) return null
  return { key, value }
}

function parseStructuredRateLimit(raw: string): ParsedStructuredRateLimit {
  const bad = (reason: string): ParsedStructuredRateLimit => ({ ok: false, policyName: null, limit: null, remaining: null, reset: null, reason })
  if (raw.length > STRUCTURED_HEADER_CHAR_BOUND) return bad('ratelimit_header_too_long')
  if (HEADER_CTL_RE.test(raw)) return bad('invalid_ratelimit_header')
  const trimmed = raw.trim()
  if (!trimmed) return bad('empty_ratelimit_header')
  const commaParts = splitOutsideQuotes(trimmed, ',')
  if (!commaParts) return bad('invalid_ratelimit_header')

  let limit: number | null = null
  let remaining: number | null = null
  let reset: number | null = null
  const seenKeys = new Set<string>()
  const applyParam = (key: string, value: string | null): string | null => {
    if (seenKeys.has(key)) return 'duplicate_ratelimit_param'
    seenKeys.add(key)
    if (key === 'limit') {
      if (value === null) return 'invalid_ratelimit_limit'
      const n = parseNonNegInt(value)
      if (n === null) return 'invalid_ratelimit_limit'
      limit = n
    } else if (key === 'remaining' || key === 'r') {
      if (remaining !== null) return 'duplicate_ratelimit_remaining'
      if (value === null) return 'invalid_ratelimit_remaining'
      const n = parseNonNegInt(value)
      if (n === null) return 'invalid_ratelimit_remaining'
      remaining = n
    } else if (key === 'reset' || key === 't') {
      if (reset !== null) return 'duplicate_ratelimit_reset'
      if (value === null) return 'invalid_ratelimit_reset'
      const n = parseNonNegInt(value)
      if (n === null) return 'invalid_ratelimit_reset'
      reset = n
    }
    return null
  }

  if (trimmed.startsWith('"')) {
    if (commaParts.length !== 1) return bad('multi_policy_ratelimit_ambiguous')
    const segs = splitOutsideQuotes(commaParts[0]!, ';')
    if (!segs || segs.length < 2 || segs.some(s => !s)) return bad('invalid_ratelimit_header')
    const policyName = parseSfString(segs[0]!)
    if (!policyName) return bad('invalid_ratelimit_policy_name')
    for (let i = 1; i < segs.length; i += 1) {
      const param = parseParamSegment(segs[i]!)
      if (!param) return bad('invalid_ratelimit_header')
      const err = applyParam(param.key, param.value)
      if (err) return bad(err)
    }
    if (remaining === null && reset === null && limit === null) return bad('empty_ratelimit_params')
    return { ok: true, policyName, limit, remaining, reset }
  }

  if (commaParts.some(p => !p)) return bad('invalid_ratelimit_header')
  const allowSemicolonMembers = commaParts.length === 1
  for (const member of commaParts) {
    const segs = splitOutsideQuotes(member, ';')
    if (!segs || segs.length === 0 || segs.some(s => !s)) return bad('invalid_ratelimit_header')
    const head = parseParamSegment(segs[0]!)
    if (!head || head.value === null) return bad('invalid_ratelimit_header')
    const headIsKnown = STRUCTURED_RL_KNOWN_KEYS.has(head.key)
    const headErr = applyParam(head.key, head.value)
    if (headErr) return bad(headErr)
    for (let i = 1; i < segs.length; i += 1) {
      const sub = parseParamSegment(segs[i]!)
      if (!sub) return bad('invalid_ratelimit_header')
      if (STRUCTURED_RL_KNOWN_KEYS.has(sub.key)) {
        if (!allowSemicolonMembers || !headIsKnown) return bad('ambiguous_ratelimit_subparam')
        const subErr = applyParam(sub.key, sub.value)
        if (subErr) return bad(subErr)
      }
    }
  }
  if (remaining === null && reset === null && limit === null) return bad('empty_ratelimit_params')
  return { ok: true, policyName: null, limit, remaining, reset }
}

function parseStructuredRateLimitPolicy(raw: string): ParsedStructuredRateLimitPolicy {
  const bad = (reason: string): ParsedStructuredRateLimitPolicy => ({ ok: false, policyName: null, quota: null, window: null, reason })
  if (raw.length > STRUCTURED_HEADER_CHAR_BOUND) return bad('ratelimit_policy_too_long')
  if (HEADER_CTL_RE.test(raw)) return bad('invalid_ratelimit_policy_header')
  const trimmed = raw.trim()
  if (!trimmed) return bad('empty_ratelimit_policy_header')
  const commaParts = splitOutsideQuotes(trimmed, ',')
  if (!commaParts || commaParts.length !== 1) return bad('multi_policy_ratelimit_policy_ambiguous')
  const segs = splitOutsideQuotes(commaParts[0]!, ';')
  if (!segs || segs.length === 0 || segs.some(s => !s)) return bad('invalid_ratelimit_policy_header')

  let policyName: string | null = null
  let quota: number | null = null
  let window: number | null = null
  let paramStart = 1
  const head = segs[0]!
  if (head.startsWith('"')) {
    policyName = parseSfString(head)
    if (!policyName) return bad('invalid_ratelimit_policy_name')
  } else if (NON_NEG_INT_RE.test(head)) {
    quota = parseNonNegInt(head)
    if (quota === null) return bad('invalid_ratelimit_policy_quota')
  } else if (head.includes('=')) {
    paramStart = 0
  } else {
    return bad('invalid_ratelimit_policy_header')
  }

  const seenKeys = new Set<string>()
  for (let i = paramStart; i < segs.length; i += 1) {
    const param = parseParamSegment(segs[i]!)
    if (!param) return bad('invalid_ratelimit_policy_header')
    if (seenKeys.has(param.key)) return bad('duplicate_ratelimit_policy_param')
    seenKeys.add(param.key)
    if (param.key === 'q') {
      if (param.value === null) return bad('invalid_ratelimit_policy_quota')
      const n = parseNonNegInt(param.value)
      if (n === null) return bad('invalid_ratelimit_policy_quota')
      if (quota !== null && quota !== n) return bad('conflicting_ratelimit_policy_quota')
      quota = n
    } else if (param.key === 'w') {
      if (param.value === null) return bad('invalid_ratelimit_policy_window')
      const n = parseNonNegInt(param.value)
      if (n === null) return bad('invalid_ratelimit_policy_window')
      window = n
    }
  }
  if (quota === null) return bad('missing_ratelimit_policy_quota')
  return { ok: true, policyName, quota, window }
}

function extractRemaining(headers: Readonly<Record<string, string>> | null | undefined): { readonly ok: boolean; readonly value: number | null; readonly reason?: string } {
  const stdHdr = getUniqueHeaderCI(headers, 'ratelimit-remaining')
  const xHdr = getUniqueHeaderCI(headers, 'x-ratelimit-remaining')
  const structHdr = getUniqueHeaderCI(headers, 'ratelimit')
  if (!stdHdr.ok) return { ok: false, value: null, reason: 'duplicate_ratelimit_remaining_header' }
  if (!xHdr.ok) return { ok: false, value: null, reason: 'duplicate_x_ratelimit_remaining_header' }
  if (!structHdr.ok) return { ok: false, value: null, reason: 'duplicate_ratelimit_header' }
  const stdRaw = stdHdr.value
  const xRaw = xHdr.value
  const structRaw = structHdr.value
  if (stdRaw === null && xRaw === null && structRaw === null) return { ok: false, value: null, reason: 'missing' }
  const stdVal = stdRaw !== null ? parseNonNegInt(stdRaw) : null
  const xVal = xRaw !== null ? parseNonNegInt(xRaw) : null
  if (stdRaw !== null && stdVal === null) return { ok: false, value: null, reason: 'invalid_ratelimit_remaining' }
  if (xRaw !== null && xVal === null) return { ok: false, value: null, reason: 'invalid_x_ratelimit_remaining' }
  let structVal: number | null = null
  if (structRaw !== null) {
    const parsed = parseStructuredRateLimit(structRaw)
    if (!parsed.ok) return { ok: false, value: null, reason: parsed.reason ?? 'invalid_ratelimit_header' }
    structVal = parsed.remaining
  }
  const present = [stdVal, xVal, structVal].filter((v): v is number => v !== null)
  if (present.length === 0) return { ok: false, value: null, reason: 'missing' }
  if (new Set(present).size > 1) return { ok: false, value: null, reason: 'conflicting_remaining_headers' }
  return { ok: true, value: present[0]! }
}

function extractLimitPolicy(headers: Readonly<Record<string, string>> | null | undefined): string | null {
  const stdHdr = getUniqueHeaderCI(headers, 'ratelimit-limit')
  const xHdr = getUniqueHeaderCI(headers, 'x-ratelimit-limit')
  const structHdr = getUniqueHeaderCI(headers, 'ratelimit')
  const polHdr = getUniqueHeaderCI(headers, 'ratelimit-policy')
  if (!stdHdr.ok || !xHdr.ok || !structHdr.ok || !polHdr.ok) return null
  const std = stdHdr.value
  const x = xHdr.value
  const structRaw = structHdr.value
  const pol = polHdr.value
  const quotas: number[] = []
  for (const raw of [std, x]) {
    if (raw === null) continue
    const n = parseNonNegInt(raw)
    if (n === null) return null
    quotas.push(n)
  }
  let rlPolicyName: string | null = null
  if (structRaw !== null) {
    const parsed = parseStructuredRateLimit(structRaw)
    if (!parsed.ok) return null
    if (parsed.limit !== null) quotas.push(parsed.limit)
    rlPolicyName = parsed.policyName
  }
  let polPolicyName: string | null = null
  let polWindow: number | null = null
  if (pol !== null) {
    const parsedPol = parseStructuredRateLimitPolicy(pol)
    if (!parsedPol.ok || parsedPol.quota === null) return null
    quotas.push(parsedPol.quota)
    polPolicyName = parsedPol.policyName
    polWindow = parsedPol.window
  }
  if (quotas.length === 0) return null
  if (new Set(quotas).size > 1) return null
  if (rlPolicyName !== null && polPolicyName !== null && rlPolicyName !== polPolicyName) return null
  const effectivePolicyName = polPolicyName ?? rlPolicyName
  const parts = [String(quotas[0]!)]
  if (effectivePolicyName !== null) parts.push(`policy=${JSON.stringify(effectivePolicyName)}`)
  if (polWindow !== null) parts.push(`w=${polWindow}`)
  return parts.join(';')
}

function earliestBaselineExpiryMs(baseline: readonly XffRateLimitExchange[]): { readonly ok: boolean; readonly earliestMs: number | null; readonly reason?: string } {
  let earliest: number | null = null
  const consider = (ms: number): void => { if (earliest === null || ms < earliest) earliest = ms }
  for (const ex of baseline) {
    for (const name of ['ratelimit-reset', 'x-ratelimit-reset'] as const) {
      const hdr = getUniqueHeaderCI(ex.responseHeaders, name)
      if (!hdr.ok) return { ok: false, earliestMs: null, reason: `duplicate_${name}` }
      const raw = hdr.value
      if (raw === null) continue
      const val = parseNonNegInt(raw)
      if (val === null) return { ok: false, earliestMs: null, reason: `invalid_${name}` }
      consider(val >= MIN_EPOCH_MS ? val : val >= EPOCH_SECONDS_THRESHOLD ? val * 1000 : ex.ts + val * 1000)
    }
    const structuredHdr = getUniqueHeaderCI(ex.responseHeaders, 'ratelimit')
    if (!structuredHdr.ok) return { ok: false, earliestMs: null, reason: 'duplicate_ratelimit_header' }
    const structured = structuredHdr.value
    if (structured !== null) {
      const parsed = parseStructuredRateLimit(structured)
      if (!parsed.ok) return { ok: false, earliestMs: null, reason: parsed.reason ?? 'invalid_ratelimit_header' }
      if (parsed.reset !== null) {
        const expiryMs = ex.ts + parsed.reset * 1000
        if (!Number.isSafeInteger(expiryMs)) return { ok: false, earliestMs: null, reason: 'invalid_ratelimit_reset' }
        consider(expiryMs)
      }
    }
    if (ex.status === 429) {
      const retryHdr = getUniqueHeaderCI(ex.responseHeaders, 'retry-after')
      if (!retryHdr.ok) return { ok: false, earliestMs: null, reason: 'duplicate_retry_after' }
      const retryRaw = retryHdr.value
      if (retryRaw !== null) {
        const delta = parseNonNegInt(retryRaw)
        if (delta !== null) consider(ex.ts + delta * 1000)
        else {
          const parsedDate = Date.parse(retryRaw.trim())
          if (!Number.isFinite(parsedDate)) return { ok: false, earliestMs: null, reason: 'invalid_retry_after' }
          consider(parsedDate)
        }
      }
    }
  }
  return { ok: true, earliestMs: earliest }
}

const isValidBaselineStatus = (s: number | null): boolean => typeof s === 'number' && Number.isInteger(s) && s >= 100 && s < 500 && s !== 404 && s !== 410
const isValidSpoofedStatus = (s: number | null): boolean => typeof s === 'number' && Number.isInteger(s) && s >= 200 && s < 500 && s !== 404 && s !== 410 && s !== 429

export function evaluateXffRateLimitBypass(input: XffRateLimitBypassInput): ModernSaasOracleVerdict {
  if (!input || typeof input !== 'object' || !Array.isArray(input.baseline) || !input.spoofed) {
    return fail('xff_malformed_input', ['baseline', 'spoofed', 'spoofedFollowUp', 'postSpoofControl'], 'XFF rate-limit bypass oracle requires baseline (>= 3), spoofed, spoofedFollowUp, and postSpoofControl exchanges.')
  }
  if (!input.postSpoofControl) return fail('xff_missing_post_spoof_control', ['mandatory_post_spoof_control'], 'Mandatory postSpoofControl exchange (baseline IP-A) is required to falsify window rollover.')
  if (!input.spoofedFollowUp) return fail('xff_missing_spoof_followup', ['mandatory_second_spoof_exchange'], 'Mandatory spoofedFollowUp exchange (same spoofed IP) is required to falsify multi-replica per-node counters.')
  if (input.baseline.length < 3) return fail('xff_insufficient_baseline', ['at_least_three_baseline_exchanges'], `Baseline sequence requires at least 3 exchanges; received ${input.baseline.length}.`)

  const { baseline, spoofed, spoofedFollowUp, postSpoofControl } = input
  const all: Array<{ readonly role: string; readonly ex: XffRateLimitExchange }> = [
    ...baseline.map((ex, idx) => ({ role: `baseline[${idx}]`, ex })),
    { role: 'spoofed', ex: spoofed },
    { role: 'spoofedFollowUp', ex: spoofedFollowUp },
    { role: 'postSpoofControl', ex: postSpoofControl },
  ]

  // 1. Custody, distinct IDs, epoch-ms timestamps, identical target/actor/credential/body/egressIp/non-XFF headers/policy
  const seenIds = new Set<string>()
  const traceIds: Array<string | null> = []
  let expectedOrigin: string | null = null, expectedMethod: string | null = null, expectedPath: string | null = null
  let expectedActor: string | null = null, expectedCredFp: string | null = null
  let expectedBodyHash: string | null = null, expectedEgressIp: string | null = null, expectedHeadersKey: string | null = null, expectedLimit: string | null = null

  for (const { role, ex } of all) {
    if (!ex || typeof ex !== 'object') return fail('xff_malformed_exchange', ['valid_exchange_record'], `Exchange ${role} is missing or malformed.`)
    if (!isHostVerifiedExchangeWitness(ex.hostWitness)) return fail('xff_unverified_exchange', ['branded_host_verified_witness'], `Exchange ${role} requires a valid branded HostVerifiedExchangeWitness.`, { role })
    const id = ex.hostWitness.signedExchangeId
    if (ex.signedExchangeId !== undefined && (typeof ex.signedExchangeId !== 'string' || ex.signedExchangeId.trim() !== id)) return fail('xff_unverified_exchange', ['matching_signed_exchange_id'], `Exchange ${role} signedExchangeId disagrees with branded witness.`)
    if (seenIds.has(id)) return fail('xff_duplicate_exchange_id', ['distinct_signed_exchange_ids'], `Duplicate signedExchangeId "${id}" detected in ${role}.`, { role })
    seenIds.add(id)
    if (typeof ex.ts !== 'number' || !Number.isInteger(ex.ts) || ex.ts < MIN_EPOCH_MS || ex.ts > MAX_EPOCH_MS) return fail('xff_invalid_timestamp', ['valid_epoch_ms_timestamp'], `Exchange ${role} requires an integer epoch-ms timestamp.`, { role })
    const origin = normalizeHttpOrigin(ex.origin)
    if (!origin) return fail('xff_invalid_origin', ['valid_http_or_https_origin'], `Exchange ${role} carries an invalid origin.`)
    const method = typeof ex.method === 'string' ? ex.method.trim().toUpperCase() : ''
    if (!method || !HTTP_METHOD_RE.test(method)) return fail('xff_invalid_method', ['valid_http_method'], `Exchange ${role} carries an invalid HTTP method.`)
    const normPath = normalizePath(ex.path)
    if (!normPath) return fail('xff_invalid_path', ['valid_normalized_path'], `Exchange ${role} carries an invalid path.`)
    const actor = typeof ex.actor === 'string' ? ex.actor.trim().toLowerCase() : ''
    if (!actor || CONTROL_OR_SPACE_RE.test(actor)) return fail('xff_actor_mismatch', ['host_attested_actor'], `Exchange ${role} requires a non-empty host-attested actor identity.`, { role })
    const credFp = typeof ex.credentialFingerprint === 'string' ? ex.credentialFingerprint.trim().toLowerCase() : ''
    if (!CREDENTIAL_FP_RE.test(credFp)) return fail('xff_credential_fingerprint_mismatch', ['host_attested_credential_fingerprint'], `Exchange ${role} requires a valid 64-hex SHA-256 host credentialFingerprint.`, { role })
    const bodyHash = typeof ex.requestBodyHash === 'string' ? ex.requestBodyHash.trim().toLowerCase() : ''
    if (!bodyHash || CONTROL_OR_SPACE_RE.test(bodyHash)) return fail('xff_missing_request_body_hash', ['request_body_hash'], `Exchange ${role} requires a non-empty requestBodyHash.`)
    const egressIp = canonicalizeIp(ex.egressIp)
    if (!egressIp) return fail('xff_invalid_egress_ip', ['broker_attested_egress_ip'], `Exchange ${role} requires a valid broker-attested egressIp.`)
    const limit = extractLimitPolicy(ex.responseHeaders)
    if (!limit) return fail('xff_missing_or_invalid_limit_policy', ['consistent_ratelimit_limit_policy'], `Exchange ${role} requires a valid RateLimit / RateLimit-Limit / X-RateLimit-Limit / RateLimit-Policy header.`)
    const traceHdr = getUniqueHeaderCI(ex.requestHeaders, 'x-kovo-trace-id')
    if (!traceHdr.ok) return fail('xff_trace_id_partition', ['consistent_or_per_request_trace_id'], `Exchange ${role} carries duplicate case-variant x-kovo-trace-id headers.`, { role })
    if (traceHdr.value !== null) {
      const trimmedTrace = traceHdr.value.trim()
      if (!trimmedTrace || HEADER_CTL_RE.test(trimmedTrace)) return fail('xff_trace_id_partition', ['consistent_or_per_request_trace_id'], `Exchange ${role} carries an empty or malformed x-kovo-trace-id header.`, { role })
      traceIds.push(trimmedTrace)
    } else {
      traceIds.push(null)
    }
    const headersKey = canonicalNonXffHeaders(ex.requestHeaders)

    if (expectedOrigin === null) {
      expectedOrigin = origin; expectedMethod = method; expectedPath = normPath; expectedActor = actor; expectedCredFp = credFp; expectedBodyHash = bodyHash; expectedEgressIp = egressIp; expectedHeadersKey = headersKey; expectedLimit = limit
    } else {
      if (origin !== expectedOrigin || method !== expectedMethod || normPath !== expectedPath) return fail('xff_target_mismatch', ['identical_origin_method_path'], `Exchange ${role} does not match baseline target (${expectedMethod} ${expectedOrigin}${expectedPath}).`)
      if (actor !== expectedActor) return fail('xff_actor_mismatch', ['identical_actor_across_sequence'], `Exchange ${role} actor (${actor}) differs from baseline (${expectedActor}); bucket isolation may be per-user keyed.`, { role, actor, expectedActor })
      if (credFp !== expectedCredFp) return fail('xff_credential_fingerprint_mismatch', ['identical_credential_fingerprint_across_sequence'], `Exchange ${role} wire credentialFingerprint differs from baseline; bucket isolation may be per-credential/session keyed.`, { role })
      if (bodyHash !== expectedBodyHash) return fail('xff_request_body_mismatch', ['identical_request_body'], `Exchange ${role} requestBodyHash differs from baseline; bucket isolation may be body-keyed (e.g. username).`)
      if (egressIp !== expectedEgressIp) return fail('xff_egress_ip_mismatch', ['identical_broker_egress_ip'], `Exchange ${role} egressIp (${egressIp}) differs from baseline (${expectedEgressIp}).`)
      if (headersKey !== expectedHeadersKey) {
        const diffHdr = diffNonXffHeaderName(baseline[0]!.requestHeaders, ex.requestHeaders) ?? 'unknown'
        return fail(ALT_IP_HEADERS.has(diffHdr) ? 'xff_alt_ip_header_asymmetry' : 'xff_request_headers_asymmetric', ['identical_non_xff_request_headers'], `Exchange ${role} differs from baseline on non-XFF request header "${diffHdr}".`, { role, header: diffHdr })
      }
      if (limit !== expectedLimit) return fail('xff_limit_policy_mismatch', ['identical_ratelimit_limit_policy'], `Exchange ${role} RateLimit-Limit/Policy (${limit}) differs from baseline (${expectedLimit}).`)
    }
  }

  // 1b. Per-request x-kovo-trace-id nonce invariant: all absent, all identical, or all pairwise distinct
  const presentTraceIds = traceIds.filter((v): v is string => v !== null)
  if (presentTraceIds.length > 0) {
    if (presentTraceIds.length !== all.length) {
      return fail(
        'xff_trace_id_partition',
        ['consistent_or_per_request_trace_id'],
        `x-kovo-trace-id presence mismatch across sequence (${presentTraceIds.length}/${all.length} exchanges carried x-kovo-trace-id).`,
      )
    }
    const exactUnique = new Set(presentTraceIds).size
    const lowerUnique = new Set(presentTraceIds.map(v => v.toLowerCase())).size
    if (exactUnique !== 1 && lowerUnique !== all.length) {
      return fail(
        'xff_trace_id_partition',
        ['consistent_or_per_request_trace_id'],
        `x-kovo-trace-id values are partially reused across exchanges (${exactUnique} distinct values across ${all.length} exchanges); bucket isolation may be trace-ID keyed.`,
      )
    }
  }

  // 2. Monotonic timestamps & window bounds
  for (let i = 1; i < baseline.length; i += 1) if (baseline[i]!.ts < baseline[i - 1]!.ts) return fail('xff_non_monotonic_timestamps', ['monotonic_timestamps'], `Baseline timestamp at index ${i} precedes index ${i - 1}.`)
  const firstBaseline = baseline[0]!, lastBaseline = baseline[baseline.length - 1]!
  if (spoofed.ts < lastBaseline.ts) return fail('xff_spoof_before_baseline', ['spoof_after_baseline_last'], 'Spoofed exchange timestamp precedes final baseline.')
  if (spoofedFollowUp.ts < spoofed.ts) return fail('xff_followup_before_spoof', ['followup_after_spoof'], 'spoofedFollowUp timestamp precedes spoofed exchange.')
  if (postSpoofControl.ts < spoofed.ts) return fail('xff_control_before_spoof', ['control_after_spoof'], 'postSpoofControl timestamp precedes spoofed exchange.')
  const spoofDeltaMs = spoofed.ts - lastBaseline.ts
  if (spoofDeltaMs > MAX_SPOOF_DELTA_MS) return fail('xff_spoof_delay_exceeded', ['spoof_within_30000ms'], `Spoofed exchange occurred ${spoofDeltaMs}ms after final baseline (max ${MAX_SPOOF_DELTA_MS}ms).`)
  const totalSpanMs = Math.max(spoofedFollowUp.ts, postSpoofControl.ts) - firstBaseline.ts
  if (totalSpanMs > MAX_TOTAL_SPAN_MS) return fail('xff_sequence_window_exceeded', ['sequence_within_60000ms'], `Total sequence spanned ${totalSpanMs}ms (max ${MAX_TOTAL_SPAN_MS}ms).`)

  // 3. Baseline consistent XFF + consistent positive decrement step (falsifies static & 9,9,8 round-robin)
  let baselineXff: ParsedXff | null = null
  const baselineRemaining: number[] = []
  for (let i = 0; i < baseline.length; i += 1) {
    const ex = baseline[i]!
    if (!isValidBaselineStatus(ex.status)) return fail('xff_invalid_baseline_status', ['valid_baseline_status'], `Baseline exchange [${i}] returned invalid status ${String(ex.status ?? 'null')}.`)
    const xff = parseXffHeader(ex.requestHeaders)
    if (!xff.valid) return fail('xff_invalid_baseline_xff', ['valid_baseline_xff_ip'], `Baseline exchange [${i}] carries a malformed X-Forwarded-For header.`)
    if (i === 0) baselineXff = xff.parsed
    else if ((xff.parsed?.canonicalChain ?? null) !== (baselineXff?.canonicalChain ?? null)) return fail('xff_inconsistent_baseline_xff', ['consistent_baseline_client_ip'], `Baseline exchange [${i}] changed X-Forwarded-For mid-baseline.`)
    const rem = extractRemaining(ex.responseHeaders)
    if (!rem.ok || rem.value === null) return fail('xff_missing_or_invalid_remaining', ['valid_numeric_ratelimit_remaining'], `Baseline exchange [${i}] lacks a valid RateLimit-Remaining header (${rem.reason ?? 'invalid'}).`)
    baselineRemaining.push(rem.value)
  }
  const step = baselineRemaining[0]! - baselineRemaining[1]!
  if (step <= 0) return fail('xff_baseline_not_decrementing', ['strict_consistent_baseline_decrement'], `Baseline did not strictly decrement from index 0 to 1 (${baselineRemaining[0]} -> ${baselineRemaining[1]}).`)
  for (let i = 2; i < baselineRemaining.length; i += 1) {
    const prev = baselineRemaining[i - 1]!, curr = baselineRemaining[i]!
    const depletedOk = prev <= step && curr === 0 && baseline[i]!.status === 429
    if (prev - curr !== step && !depletedOk) {
      return fail('xff_baseline_inconsistent_step', ['consistent_baseline_decrement_step'], `Baseline decrement at index ${i} (${prev} -> ${curr}) violates consistent step ${step} (multi-replica or unstable bucket).`)
    }
  }
  const firstRemaining = baselineRemaining[0]!, lastRemaining = baselineRemaining[baselineRemaining.length - 1]!

  // 4. Spoofed + spoofedFollowUp: same valid distinct IPv4/IPv6 XFF, fresh reset, then consistent decrement
  if (!isValidSpoofedStatus(spoofed.status)) return fail('xff_invalid_spoofed_status', ['valid_spoofed_status'], `Spoofed exchange returned invalid status ${String(spoofed.status ?? 'null')}.`)
  if (!isValidBaselineStatus(spoofedFollowUp.status)) return fail('xff_invalid_followup_status', ['valid_followup_status'], `spoofedFollowUp returned invalid status ${String(spoofedFollowUp.status ?? 'null')}.`)
  const spoofedXff = parseXffHeader(spoofed.requestHeaders), followXff = parseXffHeader(spoofedFollowUp.requestHeaders)
  if (!spoofedXff.present || !spoofedXff.valid || !spoofedXff.parsed) return fail('xff_missing_or_invalid_spoofed_xff', ['valid_spoofed_ipv4_or_ipv6_xff'], 'Spoofed exchange must carry a valid IPv4 or IPv6 X-Forwarded-For header.')
  if (!followXff.present || !followXff.valid || !followXff.parsed || followXff.parsed.canonicalChain !== spoofedXff.parsed.canonicalChain) {
    return fail('xff_followup_xff_mismatch', ['same_spoofed_xff_on_followup'], 'spoofedFollowUp must carry the exact same canonical X-Forwarded-For as spoofed.')
  }
  if (baselineXff !== null && (spoofedXff.parsed.clientIp === baselineXff.clientIp || spoofedXff.parsed.canonicalChain === baselineXff.canonicalChain)) {
    return fail('xff_spoofed_ip_matches_baseline', ['distinct_spoofed_client_ip'], `Spoofed X-Forwarded-For (${spoofedXff.parsed.clientIp}) matches baseline client IP.`)
  }
  if (baselineXff === null && spoofedXff.parsed.clientIp === expectedEgressIp) {
    return fail('xff_spoofed_ip_matches_egress_ip', ['distinct_spoofed_client_ip'], `Spoofed X-Forwarded-For (${spoofedXff.parsed.clientIp}) matches broker egressIp (${expectedEgressIp}) while baseline had no XFF header.`)
  }
  const spoofedRem = extractRemaining(spoofed.responseHeaders), followRem = extractRemaining(spoofedFollowUp.responseHeaders)
  if (!spoofedRem.ok || spoofedRem.value === null) return fail('xff_missing_or_invalid_spoofed_remaining', ['valid_numeric_ratelimit_remaining'], 'Spoofed exchange lacks a valid RateLimit-Remaining header.')
  if (!followRem.ok || followRem.value === null) return fail('xff_missing_or_invalid_followup_remaining', ['valid_numeric_ratelimit_remaining'], 'spoofedFollowUp lacks a valid RateLimit-Remaining header.')
  if (spoofedRem.value <= lastRemaining || spoofedRem.value < firstRemaining) {
    return fail('xff_quota_not_reset_to_fresh_bucket', ['spoofed_remaining_reset_to_baseline_initial'], `Spoofed remaining (${spoofedRem.value}) did not reset strictly above baseline final (${lastRemaining}) and >= initial (${firstRemaining}).`)
  }
  const followDepletedOk = spoofedRem.value <= step && followRem.value === 0 && spoofedFollowUp.status === 429
  if (spoofedRem.value - followRem.value !== step && !followDepletedOk) {
    return fail('xff_spoof_followup_inconsistent_decrement', ['consistent_spoof_bucket_decrement'], `spoofedFollowUp remaining (${followRem.value}) did not decrement by step ${step} from spoofed (${spoofedRem.value}), falsifying single-bucket XFF isolation.`)
  }

  // 5. Earliest baseline expiry across ALL reset/Retry-After/structured headers with 1000ms skew margin
  const expiryCheck = earliestBaselineExpiryMs(baseline)
  if (!expiryCheck.ok) return fail('xff_invalid_reset_header', ['valid_ratelimit_reset_header'], `Baseline reset/Retry-After header could not be parsed strictly (${expiryCheck.reason ?? 'invalid'}).`)
  if (expiryCheck.earliestMs !== null && spoofed.ts >= expiryCheck.earliestMs - CLOCK_SKEW_MARGIN_MS) {
    return fail('xff_ratelimit_window_rolled_over', ['no_natural_window_rollover'], `Spoofed probe (${spoofed.ts}) fell within ${CLOCK_SKEW_MARGIN_MS}ms skew margin of earliest baseline window expiry (${expiryCheck.earliestMs}).`)
  }

  // 6. Mandatory post-spoof IP-A control must decrement by step (or stay 0 with 429)
  if (!isValidBaselineStatus(postSpoofControl.status)) return fail('xff_invalid_control_status', ['valid_post_spoof_control_status'], `postSpoofControl returned invalid status ${String(postSpoofControl.status ?? 'null')}.`)
  const ctrlXff = parseXffHeader(postSpoofControl.requestHeaders)
  if (!ctrlXff.valid || (ctrlXff.parsed?.canonicalChain ?? null) !== (baselineXff?.canonicalChain ?? null)) {
    return fail('xff_control_xff_mismatch', ['post_spoof_control_same_baseline_ip'], 'postSpoofControl must use the exact same X-Forwarded-For as baseline.')
  }
  const ctrlRem = extractRemaining(postSpoofControl.responseHeaders)
  if (!ctrlRem.ok || ctrlRem.value === null) return fail('xff_missing_or_invalid_control_remaining', ['valid_numeric_ratelimit_remaining'], 'postSpoofControl lacks a valid RateLimit-Remaining header.')
  const ctrlDepletedOk = lastRemaining <= step && ctrlRem.value === 0 && postSpoofControl.status === 429
  if (lastRemaining - ctrlRem.value !== step && !ctrlDepletedOk) {
    return fail(
      ctrlRem.value > lastRemaining ? 'xff_control_bucket_also_reset' : 'xff_control_did_not_decrement',
      ['baseline_bucket_strictly_decremented_or_429'],
      `postSpoofControl remaining (${ctrlRem.value}) did not decrement by step ${step} from baseline final (${lastRemaining}), falsifying XFF isolation.`,
    )
  }

  return Object.freeze({
    confirmed: true,
    oracleId: 'xff_ratelimit_bypass',
    reason: `Confirmed X-Forwarded-For rate-limit bypass on ${expectedMethod} ${expectedOrigin}${expectedPath}: baseline ${baselineRemaining.join('->')} (step ${step}), spoofed ${spoofedXff.parsed.clientIp} ${spoofedRem.value}->${followRem.value}, control ${ctrlRem.value}.`,
    rejectedBy: null,
    missingEvidence: Object.freeze([]),
    evidence: Object.freeze({
      origin: expectedOrigin, method: expectedMethod, normalizedPath: expectedPath, limitPolicy: expectedLimit, egressIp: expectedEgressIp,
      baselineExchangeIds: Object.freeze(baseline.map(e => e.hostWitness.signedExchangeId)), spoofedExchangeId: spoofed.hostWitness.signedExchangeId,
      spoofedFollowUpExchangeId: spoofedFollowUp.hostWitness.signedExchangeId, postSpoofControlExchangeId: postSpoofControl.hostWitness.signedExchangeId,
      baselineClientIp: baselineXff?.clientIp ?? null, spoofedClientIp: spoofedXff.parsed.clientIp, step,
      baselineRemaining: Object.freeze(baselineRemaining), spoofedRemaining: spoofedRem.value, spoofedFollowUpRemaining: followRem.value,
      postSpoofControlRemaining: ctrlRem.value, spoofDeltaMs, totalSpanMs,
    }),
  })
}

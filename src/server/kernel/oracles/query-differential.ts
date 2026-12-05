/**
 * C13-S1 `query-differential` oracle (pure, sync, fail-closed) for `sqli_boolean` / `sqli_error` / `nosqli`:
 * baseline plus TWO true/false pairs show `true ≈ baseline`, `true ≠ false` on non-volatile structure. Volatile
 * leaves go by value shape or repeat noise floor, never field-name word lists.
 */
import {
  foldOutcome,
  outcomeIsOk,
  type OutcomeExchange,
  type TypedOutcome,
} from '../support/typed-outcome.ts'

export type QueryDiffVulnClass = 'sqli_boolean' | 'sqli_error' | 'nosqli'

export interface QueryDiffExchange extends OutcomeExchange {
  readonly exchangeId: string
  readonly method: string
  readonly pathAndQuery: string
}

export interface QueryDiffPair {
  readonly trueStep: QueryDiffExchange
  readonly falseStep: QueryDiffExchange
}

export interface QueryDiffInput {
  readonly vulnClass: QueryDiffVulnClass
  readonly baseline: QueryDiffExchange
  readonly pair1: QueryDiffPair
  readonly pair2: QueryDiffPair
}

/** Reason code (machine contract) -> fixed human-facing reason. */
const REASONS = {
  confirmed: 'baseline ≈ true ≠ false on non-volatile structure across two independent pairs',
  malformed_input:
    'vulnClass, baseline, two pairs and exchange id/method/pathAndQuery are required',
  input_over_cap: 'response exceeds node/depth/byte cap',
  duplicate_exchange: 'baseline and all four arms must be distinct exchanges',
  route_mismatch: 'all arms must share method and path',
  same_request_arms: 'true and false arms sent identical requests',
  true_arm_replays_baseline: 'true arm replays the baseline request (no injected predicate)',
  baseline_error: 'baseline outcome is error / non-2xx / error envelope',
  identical_error_envelopes: 'both arms return the same error envelope',
  true_not_baseline_equivalent: 'true arm is not structurally equivalent to the baseline',
  identical_true_false: 'true and false arms returned identical responses',
  volatile_only_divergence: 'true/false arms differ only in volatile fields',
  non_repeatable_pair: 'only one of two independent pairs diverges',
  false_arm_unstable: 'false arms disagree structurally across pairs',
  false_arm_error: 'boolean-class false arm is a server error / throttle, not a predicate flip',
  false_arm_not_error: 'error-class false arm does not surface an error outcome',
} as const

export type QueryDiffReasonCode = keyof typeof REASONS

export interface QueryDiffVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'query_differential'
  readonly vulnClass: QueryDiffVulnClass | null
  readonly reasonCode: QueryDiffReasonCode
  readonly rejectedBy: QueryDiffReasonCode | null
  readonly reason: string
  /** Offending exchange on reject; pair-2 false step on confirm. */
  readonly witnessExchangeId: string | null
}

/** Non-volatile response fingerprint. `leaves`: concrete path -> typed scalar. */
interface Fingerprint {
  readonly kind: string
  readonly status: number | null
  readonly shape: string
  readonly counts: string
  readonly leaves: ReadonlyMap<string, string>
}

const VULN_CLASSES: ReadonlySet<string> = new Set(['sqli_boolean', 'sqli_error', 'nosqli'])
const MAX_BODY_CHARS = 4 * 1024 * 1024
const MAX_NODES = 20_000
const MAX_DEPTH = 32
const EPOCH_S: readonly [number, number] = [1_000_000_000, 9_999_999_999]
const EPOCH_MS: readonly [number, number] = [1_000_000_000_000, 9_999_999_999_999]
const MIN_ID_CHARS = 16
const MIN_DIGIT_RUN = 9
const HEX = '0123456789abcdefABCDEF'

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0
const isDigit = (ch: string | undefined): boolean => ch !== undefined && ch >= '0' && ch <= '9'
const isAlnum = (ch: string): boolean =>
  isDigit(ch) || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
const inRange = (n: number, [lo, hi]: readonly [number, number]): boolean => n >= lo && n <= hi
const isEpoch = (n: number): boolean =>
  Number.isInteger(n) && (inRange(n, EPOCH_S) || inRange(n, EPOCH_MS))

function verdict(
  reasonCode: QueryDiffReasonCode,
  witnessExchangeId: string | null,
  vulnClass: QueryDiffVulnClass | null = null,
): QueryDiffVerdict {
  const confirmed = reasonCode === 'confirmed'
  const rejectedBy = confirmed ? null : reasonCode
  const reason: string = REASONS[reasonCode]
  const oracleId = 'query_differential' as const
  return Object.freeze({
    confirmed,
    oracleId,
    vulnClass,
    reasonCode,
    rejectedBy,
    reason,
    witnessExchangeId,
  })
}

/** `d` = digit, any other template char must match literally. */
function matchesTemplate(s: string, at: number, tpl: string): boolean {
  if (at + tpl.length > s.length) return false
  for (let i = 0; i < tpl.length; i++) {
    const t = tpl[i]!
    if (t === 'd' ? !isDigit(s[at + i]) : s[at + i] !== t) return false
  }
  return true
}

const CLOCK_TEMPLATES: readonly string[] = ['dddd-dd-dd', 'dd:dd:dd', 'dd:dd']
const CLOCK_TAIL = '0123456789:.-+Z'

/** End of a clock span at `i` (date [sep time] + fractional / zone tail), or `-1`. */
function clockSpanEnd(s: string, i: number): number {
  if (!isDigit(s[i]) || isDigit(s[i - 1])) return -1
  const tpl = CLOCK_TEMPLATES.find(t => matchesTemplate(s, i, t))
  if (!tpl) return -1
  let j = i + tpl.length
  if ((s[j] === 'T' || s[j] === ' ') && matchesTemplate(s, j + 1, 'dd:dd')) j += 1
  while (j < s.length && CLOCK_TAIL.includes(s[j]!)) j++
  return j
}

/** Blank clock-shaped spans so they never fingerprint. */
function blankClocks(s: string): string {
  let out = ''
  for (let i = 0; i < s.length;) {
    const end = clockSpanEnd(s, i)
    out += end < 0 ? s[i] : ' '
    i = end < 0 ? i + 1 : end
  }
  return out
}

/** Id / clock-shaped token: long digit, hex, or mixed digit+letter run. */
function volatileToken(tok: string): boolean {
  const digits = [...tok].filter(isDigit).length
  if (digits === tok.length) return tok.length >= MIN_DIGIT_RUN || isEpoch(Number(tok))
  const hex = [...tok].every(ch => HEX.includes(ch))
  return (hex && digits > 0 && tok.length >= 8) || (digits > 0 && tok.length >= MIN_ID_CHARS)
}

/** Volatile scalar by value shape. UUIDs split into hex segments, so test segment-wise. */
function volatileScalar(v: unknown): boolean {
  if (typeof v === 'number') return isEpoch(v)
  if (typeof v !== 'string' || v.length === 0) return false
  if (blankClocks(v).trim().length === 0) return true
  const toks = tokens(v)
  if (toks.length === 0) return false
  // Segmented hex ids (UUIDs) are judged on their joined digits; mixed prose never joins.
  const allHex = toks.every(t => [...t].every(ch => HEX.includes(ch)))
  return toks.every(volatileToken) || (allHex && volatileToken(toks.join('')))
}

function tokens(s: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of s) {
    if (isAlnum(ch)) cur += ch
    else if (cur) {
      out.push(cur)
      cur = ''
    }
  }
  if (cur) out.push(cur)
  return out
}

function parseBody(ex: QueryDiffExchange): unknown {
  if (ex.responseJson !== undefined) return ex.responseJson
  const body = typeof ex.responseBody === 'string' ? ex.responseBody.trim() : ''
  if (!body.startsWith('{') && !body.startsWith('[')) return undefined
  try {
    return JSON.parse(body) as unknown
  } catch {
    return undefined
  }
}

const scalarTag = (v: unknown): string => (v === null ? 'null' : typeof v)

/** Build the fingerprint; `null` when the body blows the node / depth / byte caps. */
function fingerprint(ex: QueryDiffExchange, outcome: TypedOutcome): Fingerprint | null {
  const shape: string[] = []
  const counts: string[] = []
  const leaves = new Map<string, string>()
  const json = parseBody(ex)
  if (json === undefined) {
    const body = typeof ex.responseBody === 'string' ? ex.responseBody : ''
    if (body.length > MAX_BODY_CHARS) return null
    const bag = new Map<string, number>()
    for (const t of tokens(blankClocks(body)))
      if (!volatileToken(t)) bag.set(t, (bag.get(t) ?? 0) + 1)
    if (bag.size > MAX_NODES) return null
    for (const [t, n] of bag) leaves.set(`#${t}`, String(n))
  } else {
    let nodes = 0
    const walk = (v: unknown, path: string, shapePath: string, depth: number): boolean => {
      if (++nodes > MAX_NODES || depth > MAX_DEPTH) return false
      if (Array.isArray(v)) {
        shape.push(`${shapePath}:array`)
        counts.push(`${path}=${v.length}`)
        return v.every((x, i) => walk(x, `${path}[${i}]`, `${shapePath}[]`, depth + 1))
      }
      if (v !== null && typeof v === 'object') {
        shape.push(`${shapePath}:object`)
        const keys = Object.keys(v).sort()
        return keys.every(k =>
          walk((v as Record<string, unknown>)[k], `${path}.${k}`, `${shapePath}.${k}`, depth + 1),
        )
      }
      shape.push(`${shapePath}:${scalarTag(v)}`)
      if (!volatileScalar(v)) leaves.set(path, `${scalarTag(v)}:${String(v)}`)
      return true
    }
    if (!walk(json, '$', '$', 0)) return null
  }
  return {
    kind: outcome.kind,
    status: outcome.status,
    shape: [...new Set(shape)].sort().join('\n'),
    counts: counts.sort().join('\n'),
    leaves,
  }
}

/** Leaf paths differing (or one-sided) between two same-polarity repeats. */
function noiseFloor(a: Fingerprint, b: Fingerprint, into: Set<string>): void {
  for (const [k, v] of a.leaves) if (b.leaves.get(k) !== v) into.add(k)
  for (const k of b.leaves.keys()) if (!a.leaves.has(k)) into.add(k)
}

function equivalent(a: Fingerprint, b: Fingerprint, mask: ReadonlySet<string>): boolean {
  if (a.kind !== b.kind || a.status !== b.status || a.shape !== b.shape || a.counts !== b.counts)
    return false
  for (const [k, v] of a.leaves) if (!mask.has(k) && b.leaves.get(k) !== v) return false
  for (const k of b.leaves.keys()) if (!mask.has(k) && !a.leaves.has(k)) return false
  return true
}

/** Serialized view; unserializable -> per-arm unique sentinel. */
function safeJson(v: unknown, id: string): string {
  try {
    return JSON.stringify(v ?? null) ?? 'null'
  } catch {
    return `\u0000unserializable:${id}`
  }
}

const rawBody = (ex: QueryDiffExchange): string =>
  typeof ex.responseBody === 'string' ? ex.responseBody : safeJson(ex.responseJson, ex.exchangeId)

const headerMap = (ex: QueryDiffExchange): Map<string, string> => {
  const h = ex.requestHeaders && typeof ex.requestHeaders === 'object' ? ex.requestHeaders : {}
  return new Map(
    Object.entries(h).map(([k, v]) => [k.trim().toLowerCase(), String(v ?? '').trim()]),
  )
}

/** Predicate headers: flip true/false in a pair AND repeat a value (never nonces / rotated cookies). */
function carrierHeaders(
  all: readonly QueryDiffExchange[],
  pairs: readonly QueryDiffPair[],
): string[] {
  const hm = new Map(all.map(e => [e, headerMap(e)] as const))
  return [...new Set(all.flatMap(e => [...hm.get(e)!.keys()]))].sort().filter(k => {
    const v = (e: QueryDiffExchange): string | null => hm.get(e)!.get(k) ?? null
    const vals = all.map(v).filter(x => x !== null)
    return pairs.some(p => v(p.trueStep) !== v(p.falseStep)) && new Set(vals).size < vals.length
  })
}

const requestKey = (ex: QueryDiffExchange, hdrs: readonly string[]): string => {
  const h = hdrs.map(k => headerMap(ex).get(k) ?? null)
  const m = ex.method.trim().toUpperCase()
  return `${m} ${ex.pathAndQuery}\n${ex.requestBody ?? ''}\n${safeJson([ex.requestJson, h], ex.exchangeId)}`
}

const routeKey = (ex: QueryDiffExchange): string => {
  const q = ex.pathAndQuery.indexOf('?')
  return `${ex.method.trim().toUpperCase()} ${q >= 0 ? ex.pathAndQuery.slice(0, q) : ex.pathAndQuery}`
}

function wellFormed(ex: unknown): ex is QueryDiffExchange {
  if (!ex || typeof ex !== 'object') return false
  const e = ex as QueryDiffExchange
  return nonEmpty(e.exchangeId) && nonEmpty(e.method) && nonEmpty(e.pathAndQuery)
}

/** Evaluate the `query_differential` custody differential (first defect wins). */
export function evaluateQueryDifferentialOracle(input: QueryDiffInput): QueryDiffVerdict {
  if (!input || typeof input !== 'object') return verdict('malformed_input', null)
  const vc = VULN_CLASSES.has(input.vulnClass) ? input.vulnClass : null
  const { baseline: base, pair1: p1, pair2: p2 } = input
  if (!vc || !p1 || !p2) return verdict('malformed_input', null)
  const no = (code: QueryDiffReasonCode, ex: QueryDiffExchange): QueryDiffVerdict =>
    verdict(code, ex.exchangeId, vc)
  const all = [base, p1.trueStep, p1.falseStep, p2.trueStep, p2.falseStep]
  if (!all.every(wellFormed)) return verdict('malformed_input', null, vc)
  if (new Set(all.map(e => e.exchangeId)).size !== all.length)
    return no('duplicate_exchange', p2.trueStep)
  const off = all.find(e => routeKey(e) !== routeKey(base))
  if (off) return no('route_mismatch', off)
  const pairs = [p1, p2]
  const hdrs = carrierHeaders(all, pairs)
  const key = (e: QueryDiffExchange): string => requestKey(e, hdrs)
  const sameReq = pairs.find(p => key(p.trueStep) === key(p.falseStep))
  if (sameReq) return no('same_request_arms', sameReq.falseStep)
  const replay = pairs.find(p => key(p.trueStep) === key(base))
  if (replay) return no('true_arm_replays_baseline', replay.trueStep)
  const outcomes = new Map(all.map(e => [e.exchangeId, foldOutcome(e)] as const))
  const oc = (e: QueryDiffExchange): TypedOutcome => outcomes.get(e.exchangeId)!
  const fps = new Map<string, Fingerprint>()
  for (const e of all) {
    const f = fingerprint(e, oc(e))
    if (!f) return no('input_over_cap', e)
    fps.set(e.exchangeId, f)
  }
  const fp = (e: QueryDiffExchange): Fingerprint => fps.get(e.exchangeId)!
  const ok = (e: QueryDiffExchange): boolean => outcomeIsOk(oc(e))
  const bothErr = pairs.find(
    ({ trueStep: t, falseStep: f }) => !ok(t) && !ok(f) && equivalent(fp(t), fp(f), new Set()),
  )
  if (bothErr) return no('identical_error_envelopes', bothErr.falseStep)
  if (!ok(base)) return no('baseline_error', base)
  const mask = new Set<string>()
  noiseFloor(fp(p1.trueStep), fp(p2.trueStep), mask)
  noiseFloor(fp(p1.falseStep), fp(p2.falseStep), mask)
  const diverges: boolean[] = []
  for (const { trueStep: t, falseStep: f } of pairs) {
    if (!ok(t) || !equivalent(fp(t), fp(base), mask)) return no('true_not_baseline_equivalent', t)
    if (rawBody(t) === rawBody(f) && oc(t).status === oc(f).status)
      return no('identical_true_false', f)
    diverges.push(!equivalent(fp(t), fp(f), mask))
  }
  if (!diverges[0] && !diverges[1]) return no('volatile_only_divergence', p1.falseStep)
  if (!diverges[0] || !diverges[1])
    return no('non_repeatable_pair', (diverges[0] ? p2 : p1).falseStep)
  if (!equivalent(fp(p1.falseStep), fp(p2.falseStep), mask))
    return no('false_arm_unstable', p2.falseStep)
  const falseKind = oc(p1.falseStep).kind
  if (vc === 'sqli_error' && falseKind !== 'error') return no('false_arm_not_error', p1.falseStep)
  if (vc !== 'sqli_error' && (falseKind === 'error' || falseKind === 'throttled'))
    return no('false_arm_error', p1.falseStep)
  return verdict('confirmed', p2.falseStep.exchangeId, vc)
}

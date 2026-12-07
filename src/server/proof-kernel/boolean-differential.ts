/** Proof Kernel — Boolean-Pair Binding & Differential Verification (`R3-17`). */
import { createHash } from 'node:crypto'
import { flattenJson, isBooleanDifferentialEchoOnly } from './reflection.ts'
import { jsonParamHits, maskJsonLeaf, parseIndexedJsonPath, type JsonPathSegment } from './json-leaf-path.ts'
import type { ImpactAssessment, ImpactStep } from '../oracle-invariants.ts'
import type {
  BooleanPairArm, BooleanPairStyle, HostMintedBooleanPairChallenge,
  HostMintedOracle, ReceiptTranscriptEntry,
} from '../proof-receipt.ts'

export interface HostBooleanPairBinding { challengeId?: string; baseValue: string; trueValue: string; falseValue: string }
export interface BooleanDifferentialArm {
  status: number | null; method?: string; origin?: string | null; persona?: string | null
  authDigest?: string | null; pathAndQuery?: string; requestJson?: unknown; requestBody?: string
  requestHeaders?: Record<string, string> | null; json?: unknown; body?: string
}
export interface BooleanDifferentialRound {
  baseline?: BooleanDifferentialArm; control: BooleanDifferentialArm; probe: BooleanDifferentialArm
  hostPair?: HostBooleanPairBinding | null
}
export interface BooleanDifferentialAssessment extends ImpactAssessment {
  evidence: {
    rounds: number; stable: boolean; controlStable: boolean; probeStable: boolean
    requestShapeMismatch: boolean; serverErrors: boolean; echoedOnly: boolean
    predicateContrast: boolean; changedPaths: string[]; echoPaths: string[]
    hasBaseline?: boolean; baselineStable?: boolean; trueMatchesBaseline?: boolean
    baseBindingMismatch?: boolean; statusClassMismatch?: boolean
  }
}
export interface ParsedBooleanPredicate {
  baseValue: string; predicateClause: string; predicatePrefix: string; skeleton: string
  quoteDelimiter: '' | "'" | '"'; combinator: 'AND' | 'OR' | '&&' | '||' | ''
  comparisonKind: 'numeric' | 'string' | 'unclosed_string' | 'literal'; operator: string
  arithmeticOp: '+' | '-' | null; negated: boolean; operands: readonly string[]; rawLength: number
  operandCharClass: string; clauseCharClass: string; leadingOperand: string | null; truth: boolean
}
export type CanonicalPredicateSkeleton = ParsedBooleanPredicate
export interface BooleanTriangleBindingResult {
  ok: boolean; param: string | null; baseValue: string | null; trueArm: 'armA' | 'armB' | null
  code: 'ok' | 'param' | 'shape' | 'predicate' | 'base_binding' | 'skeleton'; reason: string
  pathSegmentIndex: number | null; skeleton?: string | null; trueArmLength?: number; falseArmLength?: number
}
export interface HostMintedBooleanPairLike {
  readonly baseValue: string; readonly trueValue: string; readonly falseValue: string; readonly style?: BooleanPairStyle
}
export interface StampedBooleanPairRoundInput {
  baseline?: ReceiptTranscriptEntry; armA: ReceiptTranscriptEntry; armB: ReceiptTranscriptEntry
  param: string; requireBaseline: boolean; requireArmATrue?: boolean; oracle: HostMintedOracle
  targetOrigin: string; runId?: string
  extractParam: (entry: ReceiptTranscriptEntry, param: string) => string | null
  normalizeOrigin: (origin: string) => string; exactPathnameOf: (pathAndQuery: string) => string
}

export const BOOLEAN_VOLATILE_HEADERS: ReadonlySet<string> = new Set([
  'authorization', 'cookie', 'proxy-authorization', 'x-request-id', 'x-correlation-id',
  'x-trace-id', 'traceparent', 'tracestate', 'date', 'set-cookie',
])
const AUTH_HDRS: ReadonlySet<string> = new Set(['authorization', 'cookie', 'proxy-authorization', 'x-api-key'])
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const MAX_PREDICATE_INPUT_LEN = 4096
const NUM_PRED_RE = /(\bNOT\s+)?(\(\s*)?(\d{1,12})(\s*)(==|=|!=|<>)(\s*)(\d{1,12})(?:(\s*)([+-])(\s*)(\d{1,12}))?\s*$/i
const STR_PRED_RE = /(\bNOT\s+)?(\(\s*)?(['"])([^'"]{0,64})\3(\s*)(==|=|!=|<>)(\s*)(['"])([^'"]{0,64})\8\s*$/i
const UNCLOSED_STR_RE = /(\bNOT\s+)?(\(\s*)?(['"])([^'"]{0,64})\3(\s*)(==|=|!=|<>)(\s*)\3([^'"]{0,64})$/i
const LIT_PRED_RE = /(\bNOT\s+)?(\(\s*)?(TRUE|FALSE)\s*$/i
const INLINE_CMT_RE = /\/\*[^*]{0,128}\*\/\s*$/
const STANDALONE_EMPTY_BASE_PRED_RE = /^\s*(?:['")]*\s*(?:AND|OR|&&|\|\|)\s*)?(?:NOT\s+)?\(?\s*(?:\d+\s*(?:==|=|!=|<>)\s*\d+(?:\s*[+-]\s*\d+)?|['"][^'"]*['"]\s*(?:==|=|!=|<>)\s*['"][^'"]*['"]?|(?:TRUE|FALSE))\s*\)?\s*(?:--[^\r\n]*|#[^\r\n]*|\/\*[\s\S]*?\*\/)?\s*$/i
const XML_TAG_RE = /^[a-z_][\w:.-]*$/
const INJ = '{{injected}}'
const BODY_CAP = 65536

const leafOf = (p: string) => p.split('.').pop() ?? p
const asciiLower = (s: string) => s.replace(/[A-Z]/g, c => c.toLowerCase())
const trimR = (s: string) => s.replace(/[ \t\r\n]+$/, '')
const triDiff = (a: unknown, b: unknown, c: unknown) => a !== b || a !== c || b !== c
const allEq = (xs: readonly string[]) => new Set(xs).size === 1
const parseUrl = (pq?: string) => { if (!pq) return null; try { return new URL(pq, 'http://kovo.invalid') } catch { return null } }
const parseForm = (t: string) => { try { return new URLSearchParams(t) } catch { return null } }
const sortedParams = (sp: URLSearchParams) => [...sp.entries()].map(([k, v]) => `${k}=${v}`).sort().join('&')
const rawBodyOf = (a: BooleanDifferentialArm) =>
  typeof a.requestBody === 'string' && a.requestBody ? a.requestBody
    : typeof a.requestJson === 'string' && a.requestJson ? a.requestJson : undefined
const pairDir = (hp: HostMintedBooleanPairLike, a: string, b: string) =>
  a === hp.trueValue && b === hp.falseValue ? 'true' : a === hp.falseValue && b === hp.trueValue ? 'false' : null

export function sortedCharMultiset(value: string): string { return [...value].sort().join('') }
export function hasEqualLengthAndCharMultiset(a: string, b: string): boolean {
  return a.length === b.length && a !== b && sortedCharMultiset(a) === sortedCharMultiset(b)
}
export function stepToBooleanArm(s: ImpactStep): BooleanDifferentialArm {
  const arm: BooleanDifferentialArm = {
    status: s.status, method: s.method, persona: s.actor.handle ?? null,
    pathAndQuery: s.pathAndQuery ?? s.route, requestHeaders: s.requestHeaders ?? null,
  }
  for (const k of ['requestJson', 'requestBody', 'json', 'body'] as const) if (s[k] !== undefined) arm[k] = s[k] as never
  return arm
}

function charClassSig(text: string): string {
  let lo = '', hi = '', dg = '', na = ''
  const sym: string[] = []
  for (let i = 0; i < text.length; i += 1) {
    const c = text.charCodeAt(i)
    if (c >= 97 && c <= 122) lo = 'L'
    else if (c >= 65 && c <= 90) hi = 'U'
    else if (c >= 48 && c <= 57) dg = 'D'
    else { if (c > 127) na = 'N'; sym.push(text[i]!) }
  }
  return `${lo}${hi}${dg}${na}|${sym.sort().join('')}`
}

function stripTrailingSeps(text: string) {
  let rest = text, stripped = false
  for (let i = 0; i < 4; i += 1) {
    const t = trimR(rest)
    if (t.length !== rest.length) { rest = t; stripped = true }
    const m = INLINE_CMT_RE.exec(rest)
    if (m) { rest = rest.slice(0, m.index); stripped = true; continue }
    break
  }
  return { rest, stripped }
}

interface TrailingCmp {
  idx: number; truth: boolean; lit: boolean; lead: string | null; neg: boolean
  kind: ParsedBooleanPredicate['comparisonKind']; op: string; arith: '+' | '-' | null
  ops: string[]; pre: string; skel: string
}

function matchTrailingComparison(expr: string): TrailingCmp | null {
  const cmp = (op: string, eq: boolean) => (op === '!=' || op === '<>' ? !eq : eq)
  const mk = (
    m: RegExpExecArray, raw: boolean, kind: TrailingCmp['kind'], op: string, ops: string[], skel: string,
    lead: string | null = null, arith: '+' | '-' | null = null, lit = false,
  ): TrailingCmp => ({
    idx: m.index, truth: Boolean(m[1]) ? !raw : raw, lit, lead, neg: Boolean(m[1]),
    kind, op, arith, ops, pre: `${m[1] ?? ''}${m[2] ?? ''}`, skel,
  })
  const nm = NUM_PRED_RE.exec(expr)
  if (nm) {
    const [, , , l, w1 = '', op, w2 = '', r, w3 = '', a, w4 = '', d] = nm
    const ar = (a as '+' | '-' | undefined) ?? null
    const rv = Number(r) + (ar && d ? (ar === '-' ? -Number(d) : Number(d)) : 0)
    const sk = ar && d ? `<NUM>${w1}${op}${w2}<NUM>${w3}${ar}${w4}<NUM>` : `<NUM>${w1}${op}${w2}<NUM>`
    return mk(nm, cmp(op!, Number(l) === rv), 'numeric', op!, d ? [l!, r!, d] : [l!, r!], sk, l!, ar)
  }
  const sm = STR_PRED_RE.exec(expr), um = sm ? null : UNCLOSED_STR_RE.exec(expr), m = sm ?? um
  if (m) {
    const [, , , q1, l, w1 = '', op, w2 = ''] = m
    const r = sm ? m[9]! : m[8]!, skR = sm ? `${m[8]}<STR>${m[8]}` : `${q1}<STR>`
    return mk(m, cmp(op!, l === r), sm ? 'string' : 'unclosed_string', op!, [l!, r], `${q1}<STR>${q1}${w1}${op}${w2}${skR}`)
  }
  const lm = LIT_PRED_RE.exec(expr)
  return lm ? mk(lm, lm[3]!.toLowerCase() === 'true', 'literal', '', [lm[3]!], '<BOOL>', null, null, true) : null
}

function parseBooleanPredicateCore(
  text: string, allowCompound: boolean, allowStandalone = false, fullRaw?: string,
): ParsedBooleanPredicate | null {
  if (!text || text.length > MAX_PREDICATE_INPUT_LEN) return null
  let expr = trimR(trimR(text).replace(/;$/, ''))
  for (let i = 0; i < 3 && expr.endsWith(')'); i += 1) expr = trimR(expr.slice(0, -1))
  const m = matchTrailingComparison(expr)
  if (!m) return null
  const prefix = expr.slice(0, m.idx), raw = fullRaw ?? text, tail = raw.slice(expr.length)
  let base = '', clause = raw, pre = m.pre, quote: '' | "'" | '"' = ''
  let comb: ParsedBooleanPredicate['combinator'] = '', lead: string | null = m.lead
  if (!prefix.trim()) {
    if (!allowStandalone || m.lit || prefix.length > 0) return null
  } else {
    const ac = stripTrailingSeps(prefix), cm = /(AND|OR|&&|\|\|)$/i.exec(ac.rest)
    if (!cm) return null
    comb = cm[1]!.toUpperCase() as 'AND' | 'OR' | '&&' | '||'
    const isWord = comb === 'AND' || comb === 'OR'
    if (isWord && !ac.stripped && !expr.slice(m.idx).startsWith('(')) return null
    const bc = stripTrailingSeps(ac.rest.slice(0, cm.index))
    let b = bc.rest, hadParen = false
    for (let i = 0; i < 2 && b.endsWith(')'); i += 1) { b = b.slice(0, -1); hadParen = true }
    if (b.endsWith("'") || b.endsWith('"')) { quote = b.slice(-1) as "'" | '"'; b = b.slice(0, -1) }
    if (!b.length || (isWord && !bc.stripped && !hadParen && !quote)) return null
    if (allowCompound && parseBooleanPredicateCore(b, false, true)) return null
    base = b; clause = raw.slice(b.length); pre = `${expr.slice(b.length, m.idx)}${m.pre}`; lead = null
  }
  return {
    baseValue: base, predicateClause: clause, predicatePrefix: pre, skeleton: `${pre}${m.skel}${tail}`,
    quoteDelimiter: quote, combinator: comb, comparisonKind: m.kind, operator: m.op, arithmeticOp: m.arith,
    negated: m.neg, operands: m.ops, rawLength: raw.length,
    operandCharClass: charClassSig(m.ops.join('')), clauseCharClass: charClassSig(clause), leadingOperand: lead, truth: m.truth,
  }
}

export function parseBooleanPredicate(raw: string | null): ParsedBooleanPredicate | null {
  if (!raw || raw.length > MAX_PREDICATE_INPUT_LEN) return null
  const tryAt = (end: number) => parseBooleanPredicateCore(raw.slice(0, end), true, false, raw)
  const d = tryAt(raw.length); if (d) return d
  const bc = INLINE_CMT_RE.exec(raw); if (bc) { const p = tryAt(bc.index); if (p) return p }
  for (const mk of ['--', '#'] as const) {
    for (let i = 0, from = raw.length; i < 4; i += 1) {
      const idx = raw.lastIndexOf(mk, from - 1); if (idx < 0) break
      const p = tryAt(idx); if (p) return p; from = idx
    }
  }
  return null
}

export function canonicalPredicateSkeleton(raw: string | null): CanonicalPredicateSkeleton | null { return parseBooleanPredicate(raw) }
export function decodedText(value: string): string { try { return decodeURIComponent(value) } catch { return value } }
export function parseStandaloneBooleanPredicate(raw: string): ParsedBooleanPredicate | null { return parseBooleanPredicateCore(raw, true, true, raw) }
export function stripBooleanPredicateSuffix(raw: string) {
  const p = canonicalPredicateSkeleton(raw)
  return p ? { baseValue: p.baseValue, predicateTruth: p.truth, predicateText: p.predicateClause, skeleton: p.skeleton }
    : { baseValue: raw, predicateTruth: null, predicateText: null, skeleton: null }
}

export function verifyBooleanArmBaseParityCore(input: {
  controlValue: string; variantValue: string; baselineValue?: string; hostPair?: HostMintedBooleanPairLike
}): { ok: true; sharedBase: string | null; controlTruth: boolean | null; variantTruth: boolean | null } | { ok: false; reason: string } {
  const { controlValue: cv, variantValue: vv, baselineValue: bv, hostPair: hp } = input
  const bad = (reason: string) => ({ ok: false as const, reason })
  const ok = (sharedBase: string | null, controlTruth: boolean | null, variantTruth: boolean | null) =>
    ({ ok: true as const, sharedBase, controlTruth, variantTruth })
  if (hp) {
    if (!hp.baseValue.trim()) return bad('host-minted pair has empty base')
    if (!hasEqualLengthAndCharMultiset(hp.trueValue, hp.falseValue)) return bad('host-minted pair violates length/multiset invariants')
    if (bv !== undefined && bv !== hp.baseValue) return bad('baseline != host-minted base')
    const d = pairDir(hp, cv, vv)
    return d ? ok(hp.baseValue, d === 'true', d === 'false') : bad('arms do not match host-minted pair')
  }
  if (bv !== undefined && (stripBooleanPredicateSuffix(bv).predicateTruth !== null || STANDALONE_EMPTY_BASE_PRED_RE.test(bv))) {
    return bad('baseline must be non-predicate')
  }
  const ctl = stripBooleanPredicateSuffix(cv), vr = stripBooleanPredicateSuffix(vv)
  if ((ctl.predicateTruth === null && STANDALONE_EMPTY_BASE_PRED_RE.test(cv))
    || (vr.predicateTruth === null && STANDALONE_EMPTY_BASE_PRED_RE.test(vv))) {
    return bad('empty-base/standalone predicates forbidden')
  }
  if (ctl.predicateTruth !== null && vr.predicateTruth !== null) {
    if (ctl.predicateTruth === vr.predicateTruth) return bad('arms must carry opposite boolean predicates')
    if (ctl.baseValue !== vr.baseValue || (bv !== undefined && bv !== ctl.baseValue)) return bad('mismatched boolean arm base values')
    if (ctl.skeleton !== vr.skeleton) return bad('arms must share canonical predicate skeleton')
    if (!hasEqualLengthAndCharMultiset(cv, vv)) return bad('arms must have identical byte length and character multiset')
    return ok(ctl.baseValue, ctl.predicateTruth, vr.predicateTruth)
  }
  if (ctl.predicateTruth !== null || vr.predicateTruth !== null) {
    const p = ctl.predicateTruth !== null ? ctl : vr, benign = ctl.predicateTruth !== null ? vv : cv
    if (p.baseValue !== benign || (bv !== undefined && bv !== benign)) return bad('predicate base != benign/baseline')
    return ok(benign, ctl.predicateTruth, vr.predicateTruth)
  }
  return ok(bv ?? null, null, null)
}

function bodySignature(arm: BooleanDifferentialArm, param?: string | null): Map<string, string> {
  const sig = new Map<string, string>()
  const leaf = (v: string) => !v ? 'empty' : UUID_RE.test(v) ? 'uuid'
    : /^-?\d+$/.test(v) ? (Number(v) === 0 ? 'num:zero' : Number(v) === 1 ? 'num:one' : Number(v) > 0 ? 'num:many' : 'num:negative')
      : /^(?:true|false)$/i.test(v) ? `bool:${v.toLowerCase()}`
        : param && v.toLowerCase().includes(param.toLowerCase()) ? 'predicate'
          : /^[A-Za-z0-9_+/=-]{16,}$/.test(v) ? 'token' : v.length <= 32 ? 'short' : 'long'
  if (arm.json !== undefined) {
    const walk = (n: unknown, p: string, d: number): void => {
      if (d > 6 || sig.size >= 256) return
      const k = p || '$'
      if (n == null) { sig.set(k, 'null'); return }
      if (Array.isArray(n)) {
        sig.set(`${k}[]`, !n.length ? 'len:0' : n.length === 1 ? 'len:1' : n.length <= 3 ? 'len:few' : 'len:many')
        for (let i = 0; i < Math.min(n.length, 8); i += 1) walk(n[i], `${k}[${i}]`, d + 1)
        return
      }
      if (typeof n === 'object') {
        for (const [ck, v] of Object.entries(n as Record<string, unknown>).slice(0, 64)) walk(v, p ? `${p}.${ck}` : ck, d + 1)
        return
      }
      sig.set(k, leaf(String(n)))
    }
    walk(arm.json, '', 0); if (!sig.size) sig.set('$', 'empty')
  } else {
    const t = String(arm.body ?? ''), ln = t.split('\n').length, tg = (t.match(/<\s*[A-Za-z][^>]*>/g) ?? []).length
    sig.set('body.length', !t ? 'len:0' : t.length < 64 ? 'len:small' : t.length < 1024 ? 'len:medium' : 'len:large')
    sig.set('body.lines', ln <= 1 ? 'len:1' : ln <= 8 ? 'len:few' : 'len:many')
    sig.set('body.tags', !tg ? 'tags:0' : tg <= 2 ? 'tags:few' : tg <= 8 ? 'tags:many' : 'tags:lots')
  }
  sig.set('$status', arm.status === null ? 'none' : `${Math.floor(arm.status / 100)}xx`)
  return sig
}

function findXmlTagRange(lo: string, tag: string, from = 0, selfClosing = false): readonly [number, number, number, boolean] | 'bad' | null {
  const op = `<${tag.toLowerCase()}`, cl = `</${tag.toLowerCase()}>`
  for (let pos = from; pos < lo.length;) {
    const st = lo.indexOf(op, pos); if (st < 0) return null
    const ch = lo[st + op.length]; if (!ch || !'> \t\n\r/'.includes(ch)) { pos = st + op.length; continue }
    const oe = lo.indexOf('>', st + op.length); if (oe < 0) return 'bad'
    if (lo[oe - 1] === '/') { if (selfClosing) return [oe + 1, oe + 1, oe + 1, true]; pos = oe + 1; continue }
    const cs = lo.indexOf(cl, oe + 1)
    return cs < 0 ? 'bad' : [oe + 1, cs, cs + cl.length, false]
  }
  return null
}

function extractXmlTagValue(body: string, param: string): string | null | undefined {
  const tag = leafOf(param).trim().toLowerCase()
  if (!tag || !XML_TAG_RE.test(tag)) return undefined
  const lo = asciiLower(body)
  if (lo.includes('<!')) return null
  let pos = 0, hit: string | undefined
  if (lo.startsWith('<?')) {
    const dc = lo.indexOf('?>', 5)
    if (!lo.startsWith('<?xml') || !' \t\n\r?'.includes(lo[5] ?? '') || dc < 0 || lo.slice(2, dc).includes('<')) return null
    pos = dc + 2
  }
  if (lo.indexOf('<?', pos) >= 0) return null
  while (pos < lo.length) {
    const r = findXmlTagRange(lo, tag, pos, true)
    if (r === 'bad') return null
    if (!r) break
    if (hit !== undefined) return null
    if (r[3]) { hit = ''; pos = r[2]; continue }
    const rv = body.slice(r[0], r[1])
    if (rv.includes('<')) return null
    hit = rv.replace(/&lt;/gi, '<').replace(/&gt;/gi, '>').replace(/&quot;/gi, '"')
      .replace(/&apos;|&#0*39;|&#x0*27;/gi, "'").replace(/&amp;/gi, '&')
    pos = r[2]
  }
  return hit
}

function extractBooleanParamValue(arm: BooleanDifferentialArm, param: string): string | null {
  // R3-05 W10: an indexed JSON path binds ONLY its exact leaf (no last-segment key-name or form-key fallback).
  const hits: string[] = [], segs = parseIndexedJsonPath(param), w = segs ? param : leafOf(param)
  const add = (vs: readonly string[]) => (vs.length > 1 ? false : (vs.length === 1 && hits.push(vs[0]!), true))
  const walkJson = (root: unknown) => jsonParamHits(root, param, segs)
  const u = parseUrl(arm.pathAndQuery)
  if (u && !add(u.searchParams.getAll(param))) return null
  let objHits: string[] | null = null
  if (arm.requestJson && typeof arm.requestJson === 'object') {
    objHits = walkJson(arm.requestJson)
    if (!objHits || !add(objHits)) return null
  }
  const rb = rawBodyOf(arm)
  if (rb && rb.trim()) {
    if (rb.length > BODY_CAP) return null
    const t = rb.trim()
    if (t.startsWith('<')) {
      const xv = extractXmlTagValue(t, param)
      if (xv === null) return null
      if (xv !== undefined) hits.push(xv)
    } else if (t[0] === '{' || t[0] === '[') {
      let bh: string[] | null
      try { bh = walkJson(JSON.parse(t)) } catch { return null }
      if (!bh || bh.length > 1) return null
      if (objHits) { if (bh.length !== objHits.length || bh[0] !== objHits[0]) return null }
      else if (bh.length === 1) hits.push(bh[0]!)
    } else if (t.includes('=')) {
      const sp = parseForm(t)
      if (!sp || !add(sp.has(param) ? sp.getAll(param) : w !== param ? sp.getAll(w) : [])) return null
    }
  }
  if (arm.requestHeaders) {
    const lw = param.toLowerCase()
    for (const [k, v] of Object.entries(arm.requestHeaders)) if (k.toLowerCase() === lw) { if (typeof v !== 'string') return null; hits.push(v) }
  }
  return hits.length === 1 ? hits[0]! : null
}

function maskBody(rawBody: string, param: string, segs: readonly JsonPathSegment[] | null): string | null {
  const t = rawBody.trim().slice(0, BODY_CAP), w = segs ? param : leafOf(param)
  if (!t) return null
  if (segs && (t[0] === '{' || t[0] === '[')) {
    // Unparsable JSON stays verbatim so any cross-arm difference still fails the shape check (fail closed).
    try { return JSON.stringify(maskJsonLeaf(JSON.parse(t), segs, INJ)) } catch { return t }
  }
  if (t.startsWith('<')) {
    const lo = asciiLower(t); let out = '', cur = 0
    while (cur < t.length) {
      const r = findXmlTagRange(lo, w, cur, false)
      if (!r || r === 'bad') { out += t.slice(cur); break }
      out += t.slice(cur, r[0]) + INJ + t.slice(r[1], r[2]); cur = r[2]
    }
    return out
  }
  if (t.includes('=')) {
    const sp = parseForm(t)
    if (sp) { if (sp.has(param)) sp.set(param, INJ); else if (w !== param && sp.has(w)) sp.set(w, INJ); return sortedParams(sp) }
  }
  return t
}

function requestShape(arm: BooleanDifferentialArm, param: string, segIdx?: number | null): string {
  const ex = param ? param.toLowerCase() : null, segs = parseIndexedJsonPath(param), w = leafOf(param)
  let authDigest = typeof arm.authDigest === 'string' ? arm.authDigest.trim().toLowerCase() : ''
  const headers: Record<string, string> = {}, authPairs: string[] = []
  for (const [k, v] of Object.entries(arm.requestHeaders ?? {})) {
    const lk = k.toLowerCase()
    if (!authDigest && AUTH_HDRS.has(lk) && (!ex || lk !== ex)) authPairs.push(`${lk}=${v}`)
    if (!BOOLEAN_VOLATILE_HEADERS.has(lk)) headers[lk] = ex && lk === ex ? INJ : v
  }
  if (!authDigest && authPairs.length) authDigest = createHash('sha256').update(authPairs.sort().join('\n')).digest('hex').slice(0, 16)
  let path = arm.pathAndQuery ?? ''
  const u = parseUrl(arm.pathAndQuery)
  if (u) {
    if (u.searchParams.has(param)) u.searchParams.set(param, INJ)
    let pn = u.pathname
    if (segIdx != null && segIdx >= 0) { const s = pn.split('/'); if (segIdx < s.length) { s[segIdx] = INJ; pn = s.join('/') } }
    path = `${pn}?${sortedParams(u.searchParams)}`
  }
  const maskJson = (n: unknown): unknown => Array.isArray(n) ? n.map(maskJson) : !n || typeof n !== 'object' ? n
    : Object.fromEntries(Object.entries(n as Record<string, unknown>).map(([k, c]) => [k, k === param || k === w ? INJ : maskJson(c)]))
  const rb = rawBodyOf(arm)
  return JSON.stringify({
    origin: (arm.origin ?? '').trim().toLowerCase(), persona: (arm.persona ?? '').trim().toLowerCase(),
    authDigest, method: (arm.method ?? '').toUpperCase(), path,
    json: arm.requestJson === undefined || typeof arm.requestJson === 'string' ? null
      : segs ? maskJsonLeaf(arm.requestJson, segs, INJ) : maskJson(arm.requestJson),
    body: rb === undefined ? null : maskBody(rb, param, segs), headers,
  })
}

function resolveTriangleValues(input: {
  baseline: BooleanDifferentialArm; armA: BooleanDifferentialArm; armB: BooleanDifferentialArm
  param?: string | null; requireNamedParam?: boolean
}) {
  const arms = [input.baseline, input.armA, input.armB] as const
  let param = input.param?.trim() || ''
  if (!param && !input.requireNamedParam) {
    const collect = (arm: BooleanDifferentialArm) => {
      const m = new Map<string, string>(), put = (k: string, v: string) => { if (!m.has(k)) m.set(k, v) }
      const u = parseUrl(arm.pathAndQuery); if (u) for (const [k, v] of u.searchParams.entries()) put(k, v)
      if (arm.requestJson && typeof arm.requestJson === 'object') for (const [p, v] of flattenJson(arm.requestJson)) put(leafOf(p), v)
      const rb = rawBodyOf(arm)?.trim()
      if (rb && !rb.startsWith('<') && rb.includes('=')) { const sp = parseForm(rb.slice(0, BODY_CAP)); if (sp) for (const [k, v] of sp) put(k, v) }
      for (const [k, v] of Object.entries(arm.requestHeaders ?? {})) { const lk = k.toLowerCase(); if (!BOOLEAN_VOLATILE_HEADERS.has(lk)) put(lk, v) }
      return m
    }
    const [b, a, c] = arms.map(collect) as [Map<string, string>, Map<string, string>, Map<string, string>]
    const d = [...new Set([...b.keys(), ...a.keys(), ...c.keys()])].filter(k => triDiff(b.get(k), a.get(k), c.get(k)))
    if (d.length === 1) param = d[0]!
  }
  let [bVal, vA, vB] = param ? arms.map(x => extractBooleanParamValue(x, param)) : [null, null, null]
  let segIdx: number | null = null
  if (bVal === null && vA === null && vB === null && (param || !input.requireNamedParam)) {
    const urls = arms.map(x => parseUrl(x.pathAndQuery))
    if (urls.every(Boolean)) {
      const [bs, as, cs] = urls.map(u => u!.pathname.split('/')) as [string[], string[], string[]]
      const d = bs.length === as.length && bs.length === cs.length ? bs.map((_, i) => i).filter(i => triDiff(bs[i], as[i], cs[i])) : []
      if (d.length === 1) {
        const i = d[0]!
        segIdx = i; bVal = decodedText(bs[i]!); vA = decodedText(as[i]!); vB = decodedText(cs[i]!)
        if (!param) param = `$path[${i}]`
      }
    }
  }
  return { param, bVal: bVal ?? null, vA: vA ?? null, vB: vB ?? null, segIdx }
}

export function verifyBooleanTriangleBinding(input: {
  baseline: BooleanDifferentialArm; armA: BooleanDifferentialArm; armB: BooleanDifferentialArm
  param?: string | null; requireNamedParam?: boolean
  hostPair?: HostBooleanPairBinding | null; allowUnequalLength?: boolean
}): BooleanTriangleBindingResult {
  const { baseline, armA, armB, hostPair, allowUnequalLength } = input
  const { param, bVal, vA, vB, segIdx } = resolveTriangleValues(input)
  const fail = (code: BooleanTriangleBindingResult['code'], reason: string): BooleanTriangleBindingResult =>
    ({ ok: false, param: param || null, baseValue: null, trueArm: null, code, reason, pathSegmentIndex: segIdx, skeleton: null })
  if (!param) return fail('param', 'Must name the injected parameter.')
  const baseShape = requestShape(baseline, param, segIdx)
  if (baseShape !== requestShape(armA, param, segIdx) || baseShape !== requestShape(armB, param, segIdx)) {
    return fail('shape', 'Arms differ beyond injected parameter (origin, persona, auth, or request shape).')
  }
  if (bVal === null || vA === null || vB === null || !bVal.trim()) return fail('base_binding', `Non-empty "${param}" required uniquely in all 3 arms.`)
  if (canonicalPredicateSkeleton(bVal) || parseBooleanPredicateCore(bVal, true, true, bVal)) return fail('predicate', 'Baseline must be non-predicate.')
  if (hostPair && (bVal !== hostPair.baseValue || !pairDir(hostPair, vA, vB))) return fail('base_binding', `"${param}" != host-minted boolean pair.`)
  const pA = canonicalPredicateSkeleton(vA), pB = canonicalPredicateSkeleton(vB)
  if (!pA || !pB || pA.truth === pB.truth) return fail('predicate', 'Arms must carry opposite, explicit non-empty-base boolean predicate expressions.')
  const tP = pA.truth ? pA : pB, fP = pA.truth ? pB : pA
  if (!tP.baseValue || !fP.baseValue || tP.baseValue !== fP.baseValue || tP.baseValue !== bVal || tP.quoteDelimiter !== fP.quoteDelimiter) {
    return fail('base_binding', `Base value or quote delimiter mismatch on "${param}".`)
  }
  if (tP.predicatePrefix !== fP.predicatePrefix || tP.skeleton !== fP.skeleton
    || tP.clauseCharClass !== fP.clauseCharClass || tP.operandCharClass !== fP.operandCharClass) {
    return fail('skeleton', `Skeleton or character-class mismatch on "${param}".`)
  }
  if (!allowUnequalLength) {
    const lensOk = tP.operands.length === fP.operands.length && tP.operands.every((op, i) => op.length === fP.operands[i]!.length)
    if (tP.rawLength !== fP.rawLength || !lensOk) return fail('skeleton', `Unequal lengths on "${param}" (${tP.rawLength} vs ${fP.rawLength}).`)
  }
  return {
    ok: true, param, baseValue: bVal, trueArm: pA.truth ? 'armA' : 'armB', code: 'ok', reason: '',
    pathSegmentIndex: segIdx, skeleton: tP.skeleton, trueArmLength: tP.rawLength, falseArmLength: fP.rawLength,
  }
}

export function verifyStampedBooleanPairRound(
  input: StampedBooleanPairRoundInput,
): { ok: true; challenge: HostMintedBooleanPairChallenge } | { ok: false; reason: string } {
  const { baseline, armA, armB, param, requireBaseline, requireArmATrue, oracle, targetOrigin, runId,
    extractParam, normalizeOrigin, exactPathnameOf } = input
  const bad = (reason: string) => ({ ok: false as const, reason })
  if (!runId) return bad('hostBooleanPair requires a host runId.')
  const sA = armA.hostBooleanPair, sB = armB.hostBooleanPair
  if (!sA || !sB) return bad('missing host-minted hostBooleanPair stamp.')
  const ver = (e: ReceiptTranscriptEntry, armRole: BooleanPairArm) =>
    oracle.verifyBooleanPair(e.hostBooleanPair!, {
      runId, origin: e.origin ? normalizeOrigin(e.origin) : targetOrigin, method: e.step.method,
      route: exactPathnameOf(e.step.pathAndQuery ?? e.step.route ?? '/'), param, armRole, exchangeId: e.exchangeId,
    })
  const vA = ver(armA, sA.arm), vB = ver(armB, sB.arm)
  if (!vA || !vB) return bad('hostBooleanPair stamp failed verification.')
  if (vA.challengeId !== vB.challengeId || (vA.param && vA.param !== param)) return bad('hostBooleanPair challengeId/param mismatch.')
  const aT = sA.arm === 'true' && sB.arm === 'false', aF = sA.arm === 'false' && sB.arm === 'true'
  if (requireArmATrue ? !aT : (!aT && !aF)) return bad(`need opposing hostBooleanPair true/false stamps (${sA.arm}/${sB.arm}).`)
  const arms = [armA, armB]
  if (requireBaseline || baseline) {
    const sB0 = baseline?.hostBooleanPair
    if (!baseline || !sB0) return bad('baseline missing hostBooleanPair stamp.')
    const vB0 = ver(baseline, 'baseline')
    if (!vB0 || vB0.challengeId !== vA.challengeId || sB0.arm !== 'baseline') return bad('baseline hostBooleanPair stamp mismatch.')
    arms.unshift(baseline)
  }
  for (const e of arms) if (extractParam(e, param) !== e.hostBooleanPair!.mintedValue) return bad(`"${e.exchangeId}" != hostBooleanPair value.`)
  return { ok: true, challenge: vA }
}

/** C-7: a cited host pair challenge must cite EVERY host-recorded round (no cherry-picked subset); returns the first omitted id. */
export function uncitedBooleanPairRound(entries: readonly ReceiptTranscriptEntry[], cited: readonly string[]): string | null {
  const ids = new Set(cited), pairs = new Set(entries.filter(e => ids.has(e.exchangeId)).map(e => e.hostBooleanPair?.challengeId))
  return entries.find(e => e.hostBooleanPair && pairs.has(e.hostBooleanPair.challengeId) && !ids.has(e.exchangeId))?.exchangeId ?? null
}

const sigKey = (s: Map<string, string>) => [...s.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => `${k}=${v}`).join('|')

export function assessBooleanDifferential(input: {
  rounds: readonly BooleanDifferentialRound[]; param?: string | null
  baseline?: BooleanDifferentialArm; hostPair?: HostBooleanPairBinding | null
}): BooleanDifferentialAssessment {
  const { rounds, hostPair } = input, param = input.param?.trim() || ''
  const ev: BooleanDifferentialAssessment['evidence'] = {
    rounds: rounds.length, stable: false, controlStable: false, probeStable: false, requestShapeMismatch: false,
    serverErrors: false, echoedOnly: false, predicateContrast: false, changedPaths: [], echoPaths: [],
    hasBaseline: false, baselineStable: false, trueMatchesBaseline: false, baseBindingMismatch: false, statusClassMismatch: false,
  }
  const reject = (reason: string): BooleanDifferentialAssessment => ({ required: true, satisfied: false, reason, evidence: ev })
  if (!param) return reject('Must name the injected parameter.')
  if (rounds.length < 2) return reject('Needs at least two paired baseline/true/false triangle rounds.')

  const sCls = (s: number | null) => (s === null ? null : Math.floor(s / 100))
  const rawMap = (a: BooleanDifferentialArm) => (a.json !== undefined ? flattenJson(a.json) : new Map([['body.text', String(a.body ?? '')]]))
  const bSigs: string[] = [], tSigs: string[] = [], fSigs: string[] = [], cSigs: string[] = [], pSigs: string[] = []
  const diffs: Array<{ changed: string[]; echoed: string[] }> = []
  for (const r of rounds) {
    const base = r.baseline ?? input.baseline
    if (!base) return reject('Requires a full baseline / true-variant / false-variant triangle in every round.')
    if ([base, r.control, r.probe].some(a => (a.status ?? 0) >= 500)) { ev.serverErrors = true; return reject('Arm returned a server error (5xx).') }
    const bind = verifyBooleanTriangleBinding({
      baseline: base, armA: r.control, armB: r.probe, param, requireNamedParam: true, hostPair: r.hostPair ?? hostPair ?? null,
    })
    if (!bind.ok) {
      if (bind.code === 'shape') ev.requestShapeMismatch = true
      if (bind.code === 'base_binding') ev.baseBindingMismatch = true
      return reject(bind.reason)
    }
    const tArm = bind.trueArm === 'armA' ? r.control : r.probe, fArm = bind.trueArm === 'armA' ? r.probe : r.control
    const bCls = sCls(base.status)
    if (bCls === null || sCls(tArm.status) !== bCls || sCls(fArm.status) !== bCls) {
      ev.statusClassMismatch = true
      return reject(`Status class mismatch (${base.status ?? 'none'} vs ${tArm.status ?? 'none'}/${fArm.status ?? 'none'}).`)
    }
    const tMap = bodySignature(tArm, param), fMap = bodySignature(fArm, param), tS = sigKey(tMap), fS = sigKey(fMap)
    bSigs.push(sigKey(bodySignature(base, param))); tSigs.push(tS); fSigs.push(fS)
    cSigs.push(bind.trueArm === 'armA' ? tS : fS); pSigs.push(bind.trueArm === 'armA' ? fS : tS)
    const cRaw = rawMap(tArm), pRaw = rawMap(fArm)
    const inj = [extractBooleanParamValue(fArm, param) ?? '', extractBooleanParamValue(tArm, param) ?? ''].filter(Boolean)
    const changed: string[] = [], echoed: string[] = []
    for (const p of new Set([...cRaw.keys(), ...pRaw.keys(), ...tMap.keys(), ...fMap.keys()])) {
      if ((tMap.get(p) ?? '') === (fMap.get(p) ?? '')) continue
      changed.push(p)
      if (isBooleanDifferentialEchoOnly(cRaw.get(p) ?? '', pRaw.get(p) ?? '', leafOf(p), param, inj)) echoed.push(p)
    }
    diffs.push({ changed, echoed })
  }
  ev.hasBaseline = true; ev.predicateContrast = true
  ev.baselineStable = allEq(bSigs); ev.controlStable = allEq(cSigs); ev.probeStable = allEq(pSigs)
  if (!ev.baselineStable || !ev.controlStable || !ev.probeStable) return reject('Response structure unstable across rounds.')
  ev.trueMatchesBaseline = tSigs.every((s, i) => s === bSigs[i])
  if (!ev.trueMatchesBaseline) return reject('True-predicate variant did not match benign baseline structure.')

  const struct = diffs.map(d => (d.echoed.length === d.changed.length ? '' : d.changed.filter(p => !d.echoed.includes(p)).sort().join(',')))
  ev.echoPaths = [...new Set(diffs.flatMap(d => d.echoed))]
  ev.changedPaths = [...new Set(struct.flatMap(v => (v ? v.split(',') : [])))]
  if (diffs.every(d => d.changed.length > 0 && d.echoed.length === d.changed.length)) {
    ev.echoedOnly = true
    return reject('The only difference was the injected predicate echoed back (or a rotating nonce); no structural response change.')
  }
  if (struct.some(v => !v)) return reject('Round showed no structural response change.')
  if (!allEq(struct) || !allEq(fSigs)) return reject('Structural response difference unstable across rounds.')
  ev.stable = true
  return {
    required: true, satisfied: true, evidence: ev,
    reason: `Full baseline/true/false triangle across ${rounds.length} rounds (diverged in ${ev.changedPaths.slice(0, 6).join(', ')}).`,
  }
}

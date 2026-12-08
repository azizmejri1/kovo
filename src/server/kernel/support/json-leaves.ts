/**
 * C32-W1-K2 path-aware JSON leaves and fact text views for the capability lattice's causal tiers (pure kernel support).
 *
 * A leaf path is unambiguous: array index bare, object key JSON-quoted. A slot's record is its enclosing container, so
 * a record binds to a tenant only through an identity leaf beside the slot, never through a bare array position.
 * Tier 3B custody: principal alias closure, the directed-seed prior-value guard, and the item-read / sibling READ
 * entitlement path shapes. Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { nonCredHeadersMatch } from './request-credentials.ts'

const MAX_VALUE_DEPTH = 16, SEP = '\u0000'

const norm = (v: string): string => v.trim().toLowerCase()
const isRec = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v)

/** Case-folded string / number leaves keyed by JSON path; `ups` (when given) maps each leaf path to its record path. */
export function leafPaths(node: unknown, ups?: Map<string, string>, out = new Map<string, string>(), at = '', depth = 0,
  up = ''): Map<string, string> {
  if (depth > MAX_VALUE_DEPTH) return out
  if (Array.isArray(node) || isRec(node)) {
    for (const [k, v] of Object.entries(node)) leafPaths(v, ups, out, `${at}.${Array.isArray(node) ? k : JSON.stringify(k)}`, depth + 1, at)
  } else if (typeof node === 'string' || typeof node === 'number') {
    out.set(at, norm(String(node)))
    ups?.set(at, up)
  }
  return out
}

export function collectLeaves(node: unknown, out = new Set<string>()): Set<string> {
  for (const v of leafPaths(node).values()) out.add(v)
  return out
}

/** Leaf paths other than `p` that hold `v` in `p`'s own record (`at` / `ups` from one {@link leafPaths} walk). */
export function recordPeers(at: ReadonlyMap<string, string>, ups: ReadonlyMap<string, string>, p: string, v: string): string[] {
  return [...at].filter(([q, w]) => w === v && q !== p && ups.get(q) === ups.get(p)).map(([q]) => q)
}

/** True iff some record of `at` holds `role` under the slot key `key` beside a leaf equal to `tenant`. */
export function recordReportsRole(at: ReadonlyMap<string, string>, ups: ReadonlyMap<string, string>, key: string, role: string,
  tenant: string): boolean {
  return [...at].some(([q, w]) => w === role && q.slice((ups.get(q) ?? '').length) === key && recordPeers(at, ups, q, tenant).length > 0)
}

/** Response text view: raw body + JSON. */
export const respText = (f: FactExchange): string =>
  [f.responseBody ?? '', f.responseJson === undefined ? '' : JSON.stringify(f.responseJson) ?? ''].join(SEP)
/** Request text view: target, raw body, JSON and header values. */
export const reqText = (f: FactExchange): string =>
  [f.pathAndQuery, f.requestBody ?? '', JSON.stringify(f.requestJson ?? null) ?? '', ...Object.values(f.requestHeaders)].join(SEP)

const MIN_SUBSTRING_VALUE = 8
const isWordChar = (ch: string): boolean =>
  (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch > '\u007f' || '_-.+@'.includes(ch)

/** Case-folded words of `text`, each with its `@` / `.` parts. */
function wordParts(text: string): string[][] {
  const out: string[][] = []
  let w = ''
  for (const ch of `${text.toLowerCase()} `) {
    if (isWordChar(ch)) w += ch
    else if (w) {
      out.push([w, ...w.split('@').flatMap(x => x.split('.'))])
      w = ''
    }
  }
  return out
}

/**
 * True iff `text` names a value of `vals`: a case-folded word (or one of its `@` / `.` parts) equals a value, or a value
 * of 8+ chars occurs anywhere (glued or multi-word forms). Empty values never match.
 */
export function textNamesAny(text: string, vals: ReadonlySet<string>): boolean {
  const low = text.toLowerCase()
  for (const v of vals) if (v.length >= MIN_SUBSTRING_VALUE && low.includes(v)) return true
  return wordParts(low).some(parts => parts.some(x => x.length > 0 && vals.has(x)))
}

const HEX = '0123456789abcdef', MAX_DECODE_PASSES = 4

/** Byte of a valid `%XX` escape at `i`, else -1. */
function escapeByte(s: string, i: number): number {
  if (s[i] !== '%' || i + 2 >= s.length) return -1
  const hi = HEX.indexOf(s.charAt(i + 1).toLowerCase()), lo = HEX.indexOf(s.charAt(i + 2).toLowerCase())
  return hi < 0 || lo < 0 ? -1 : hi * 16 + lo
}

/** One run of escapes as UTF-8; an invalid sequence still decodes its ASCII bytes and keeps the rest escaped. */
function decodeRun(run: string): string {
  try {
    return decodeURIComponent(run)
  } catch {
    let out = ''
    for (let k = 0; k < run.length; k += 3) out += escapeByte(run, k) < 0x80 ? String.fromCharCode(escapeByte(run, k)) : run.slice(k, k + 3)
    return out
  }
}

/** One lossless percent-decoding pass: every run of valid `%XX` escapes decodes; a malformed `%` stays literal. */
export function percentDecode(s: string): string {
  let out = ''
  for (let i = 0; i < s.length;) {
    let j = i
    while (escapeByte(s, j) >= 0) j += 3
    out += j === i ? s.charAt(i) : decodeRun(s.slice(i, j))
    i = Math.max(j, i + 1)
  }
  return out
}

/** Percent-decodes to a fixpoint, at most {@link MAX_DECODE_PASSES} passes (double / triple encoding). */
function percentDecodeDeep(s: string): string {
  for (let n = 0; n < MAX_DECODE_PASSES; n++) {
    const d = percentDecode(s)
    if (d === s) break
    s = d
  }
  return s
}

const formDecode = (s: string): string => percentDecodeDeep(s.split('+').join(' '))

/**
 * Transport-decoded views of `raw` (bounded, never throws): the raw text, its deep percent-decoding, its form decoding
 * (`+` as space, then percent-decoded) and its form key / value pairs (query string and urlencoded body split on `?`,
 * `&` and the first `=` of each pair, each part form-decoded on its own).
 */
export function decodeTransportVariants(raw: string): string[] {
  const pairs = raw.split('?').flatMap(q => q.split('&')).flatMap(p => {
    const k = p.indexOf('=')
    return k < 0 ? [p] : [p.slice(0, k), p.slice(k + 1)]
  })
  return [...new Set([raw, percentDecodeDeep(raw), formDecode(raw), pairs.map(formDecode).join(SEP)])]
}

/**
 * True iff some transport-decoded view of `f` names a `vals` value: request (target, raw body, JSON, header values),
 * the codec-decoded request args, and the response (raw body, JSON, header values).
 */
export function exchangeNamesAny(f: FactExchange, vals: ReadonlySet<string>): boolean {
  if (vals.size === 0) return false
  const text = [reqText(f), JSON.stringify(f.args) ?? '', respText(f), ...Object.values(f.responseHeaders)].join(SEP)
  return decodeTransportVariants(text).some(t => textNamesAny(t, vals))
}

/** Form / query values of `raw` (keys dropped; a bare part is a value), each form-decoded. */
const formValues = (raw: string): string[] =>
  raw.split('&').map(p => formDecode(p.slice(p.indexOf('=') + 1))).filter(Boolean)

/**
 * Directed-seed guard (fail closed): `seed`'s request values (query, raw body, JSON and codec args leaves; never its path
 * scope) name a value an exchange completed before it carried (seq is completion order, so every value the client held
 * when it sent `seed` came from one: a recipient id, membership id or handle it looked up), or a number (sequential ids
 * are guessable unseen). `scope` values (the tenant) are exempt.
 */
export function namesPriorValue(seed: FactExchange, facts: readonly FactExchange[], scope: ReadonlySet<string>): boolean {
  const prior = new Set<string>()
  for (const f of facts) {
    if (f !== seed && f.seq < seed.seq) for (const n of [f.requestJson, f.responseJson, f.args]) collectLeaves(n, prior)
  }
  for (const v of scope) prior.delete(v)
  const raw = seed.pathAndQuery.split('#')[0] ?? '', q = raw.indexOf('?')
  const vals = [...(q < 0 ? [] : formValues(raw.slice(q + 1))), ...formValues(seed.requestBody ?? ''),
    ...collectLeaves(seed.requestJson), ...collectLeaves(seed.args)].filter(v => !scope.has(norm(v)))
  return vals.flatMap(decodeTransportVariants).some(t => textNamesAny(t, prior)
    || wordParts(t).some(parts => parts.some(x => x.length > 0 && [...x].every(ch => ch >= '0' && ch <= '9'))))
}

const MAX_ALIAS_PASSES = 4, MIN_ALIAS = 3

/**
 * Principal alias closure of identity values `ids` over every request / response / args record of `facts` (bounded
 * fixpoint): a record holding a closure value joins all its leaves (membership id, handle, display name), and every
 * value adds its email local part and display-name words. `scope` values (the tenant) never join or link.
 */
export function identityClosure(facts: readonly FactExchange[], ids: ReadonlySet<string>, scope: ReadonlySet<string>): Set<string> {
  const out = new Set<string>(), records: string[][] = []
  const add = (v: string): boolean => {
    if (!v || scope.has(v) || out.has(v)) return false
    out.add(v)
    for (const w of [v.split('@')[0] ?? '', ...v.split(' ')]) if (w.length >= MIN_ALIAS && !scope.has(w)) out.add(w)
    return true
  }
  for (const v of ids) add(v)
  for (const f of facts) {
    for (const n of [f.requestJson, f.responseJson, f.args]) {
      const ups = new Map<string, string>(), byRec = new Map<string, string[]>()
      for (const [p, v] of leafPaths(n, ups)) {
        const r = ups.get(p) ?? '', rec = byRec.get(r) ?? []
        rec.push(v)
        byRec.set(r, rec)
      }
      records.push(...byRec.values())
    }
  }
  for (let pass = 0, grew = true; grew && pass < MAX_ALIAS_PASSES; pass++) {
    grew = false
    for (const rec of records) if (rec.some(v => out.has(v))) for (const v of rec) grew = add(v) || grew
  }
  return out
}

/** Case-folded path segments of a request target (fragment and query dropped). */
const pathSegs = (pathAndQuery: string): string[] =>
  ((pathAndQuery.split('#')[0] ?? '').split('?')[0] ?? '').split('/').filter(Boolean).map(norm)

/** Item read of `ids`: a body/query-free GET of `seed`'s URL + an id (or of the client-addressed seed URL itself). */
export function isItemReadOf(seed: FactExchange, rd: FactExchange, ids: readonly string[]): boolean {
  const r = pathSegs(rd.pathAndQuery), s = pathSegs(seed.pathAndQuery), eq = (a: readonly string[]): boolean =>
    a.length === r.length && a.every((x, k) => x === r[k])
  if (rd.method.toUpperCase() !== 'GET' || ((rd.pathAndQuery.split('#')[0] ?? '').split('?')[1] ?? '') !== ''
    || (rd.requestBody ?? '').trim() || (rd.requestJson !== undefined && rd.requestJson !== null) || r.some(x => x === '.' || x === '..')) {
    return false
  }
  return ids.some(id => eq([...s, id]) || (s.at(-1) === id && eq(s)))
}

/** The sibling item id `E'` (never an `entity` id) `sib` reads where `rd` reads `E`, else ''. */
function siblingItemId(rd: FactExchange, sib: FactExchange, entity: readonly string[]): string {
  const r = pathSegs(rd.pathAndQuery), s = pathSegs(sib.pathAndQuery), e = s.at(-1) ?? ''
  const same = s.length === r.length && r.slice(0, -1).every((x, k) => x === s[k]) && entity.includes(r.at(-1) ?? '')
  return same && e && !entity.map(norm).includes(e) ? e : ''
}

/**
 * Tier 3B READ entitlement witness `[c, sib]` (else null): `sib` (`memberOk`, same origin, non-credential header parity
 * with `rd`, no `canary`) reads back a sibling `E'` where `rd` reads `E`; `c` (`ownerOk`: the seed's twin) minted `E'`
 * before `seed` with its origin and method on its collection (`sib` is `c`'s item read). A namespace the member may only
 * manage never serves `E'`.
 */
export function siblingItemRead(facts: readonly FactExchange[], seed: FactExchange, rd: FactExchange, entity: readonly string[],
  canary: string, memberOk: (f: FactExchange) => boolean, ownerOk: (f: FactExchange) => boolean): FactExchange[] | null {
  for (const sib of facts) {
    const e = siblingItemId(rd, sib, entity)
    if (!e || sib.origin !== rd.origin || !nonCredHeadersMatch(rd, sib) || respText(sib).includes(canary)
      || !collectLeaves(sib.responseJson).has(e) || !memberOk(sib)) continue
    const c = facts.find(f => f.seq < seed.seq && f.origin === seed.origin && f.method === seed.method && !f.isReadOperation
      && collectLeaves(f.responseJson).has(e) && isItemReadOf(f, sib, [e]) && ownerOk(f))
    if (c) return [c, sib]
  }
  return null
}

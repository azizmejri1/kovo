/**
 * C32-W1-K2 path-aware JSON leaves and fact text views for the capability lattice's causal tiers (pure kernel support).
 *
 * A leaf path is unambiguous: array index bare, object key JSON-quoted. A slot's record is its enclosing container, so
 * a record binds to a tenant only through an identity leaf beside the slot, never through a bare array position.
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { FactExchange } from '../fact-graph/types.ts'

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

/**
 * True iff `text` names a value of `vals`: a case-folded word (or one of its `@` / `.` parts) equals a value, or a value
 * of 8+ chars occurs anywhere (glued or multi-word forms). Empty values never match.
 */
export function textNamesAny(text: string, vals: ReadonlySet<string>): boolean {
  const low = text.toLowerCase(), hit = (x: string): boolean => x.length > 0 && vals.has(x)
  for (const v of vals) if (v.length >= MIN_SUBSTRING_VALUE && low.includes(v)) return true
  let w = ''
  for (const ch of `${low} `) {
    if (isWordChar(ch)) w += ch
    else if (w) {
      if (hit(w) || w.split('@').flatMap(x => x.split('.')).some(hit)) return true
      w = ''
    }
  }
  return false
}

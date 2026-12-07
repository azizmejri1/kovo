/**
 * R3-05 W10: exact JSON leaf-path binding. An indexed body param (`payload[0].values[0]`, signed verbatim into the host
 * stamp) resolves ONLY at that exact leaf; unindexed params keep the legacy key-name walk.
 */
const MAX_JSON_LEAF_DEPTH = 6 // legacy walk bound: depth 0..6 => at most 7 path segments

export type JsonPathSegment = string | number

const PATH_RE = /^(?:[A-Za-z0-9_$-]+|\[(?:0|[1-9][0-9]*)\])(?:\.[A-Za-z0-9_$-]+|\[(?:0|[1-9][0-9]*)\])*$/
const isObj = (n: unknown): n is Record<string, unknown> => !!n && typeof n === 'object' && !Array.isArray(n)
const isPrim = (v: unknown): v is string | number | boolean =>
  typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'

/** Parses an indexed JSON path; `null` when the path is malformed, over-deep, or carries no array index. */
export function parseIndexedJsonPath(path: string): readonly JsonPathSegment[] | null {
  if (!PATH_RE.test(path)) return null
  const segs: JsonPathSegment[] = []
  for (const m of path.matchAll(/([A-Za-z0-9_$-]+)|\[([0-9]+)\]/g)) {
    if (m[1] !== undefined) segs.push(m[1])
    else if (Number.isSafeInteger(Number(m[2]))) segs.push(Number(m[2]))
    else return null
  }
  if (!segs.length || segs.length > MAX_JSON_LEAF_DEPTH + 1 || !segs.some(s => typeof s === 'number')) return null
  return segs
}

/** Exact lookup: `undefined` when absent, `null` when present but not a primitive leaf. */
function resolveJsonLeaf(root: unknown, segs: readonly JsonPathSegment[]): string | null | undefined {
  let cur: unknown = root
  for (const s of segs) {
    if (typeof s === 'number' ? !Array.isArray(cur) || s >= cur.length : !isObj(cur) || !Object.hasOwn(cur, s)) return undefined
    cur = (cur as Record<string | number, unknown>)[s]
  }
  return isPrim(cur) ? String(cur) : null
}

/** Copies `root`, replacing ONLY the leaf at `segs` (array lengths and all other keys kept). */
export function maskJsonLeaf(root: unknown, segs: readonly JsonPathSegment[], mask: string): unknown {
  if (!segs.length) return mask
  const [s, ...rest] = segs
  if (typeof s === 'number') {
    if (!Array.isArray(root) || s >= root.length) return root
    return root.map((c, i) => (i === s ? maskJsonLeaf(c, rest, mask) : c))
  }
  if (!isObj(root) || !Object.hasOwn(root, s!)) return root
  return Object.fromEntries(Object.entries(root).map(([k, c]) => [k, k === s ? maskJsonLeaf(c, rest, mask) : c]))
}

/** Legacy fallback key: bracket-bearing params (indexed or malformed) never fall back to their last dotted segment. */
export const legacyLeafKey = (param: string): string => (param.includes('[') ? param : (param.split('.').pop() ?? param))

/** Raw JSON text minus insignificant whitespace (string contents verbatim); input is already JSON.parse-valid. */
function compactRawJson(t: string): string {
  let out = '', str = false
  for (let i = 0; i < t.length; i++) {
    const ch = t[i]!
    if (str) {
      out += ch
      if (ch === '\\') out += t[++i] ?? ''
      else if (ch === '"') str = false
    } else if (ch === '"') {
      str = true
      out += ch
    } else if (ch !== ' ' && ch !== '\t' && ch !== '\n' && ch !== '\r') out += ch
  }
  return out
}

/**
 * R3-05 W10 review: masks ONLY the exact leaf of a RAW JSON body, and only when the raw text is lossless-canonical
 * (compact text === JSON.stringify(parse)). Duplicate keys, >2^53 / overflowing / non-canonical numbers, escapes or key
 * reorders would otherwise be erased by the parse and hide request bytes the server still sees. `null` = fail closed.
 */
export function maskRawJsonLeaf(raw: string, segs: readonly JsonPathSegment[], mask: string): string | null {
  let v: unknown
  try {
    v = JSON.parse(raw)
  } catch {
    return null
  }
  return compactRawJson(raw) === JSON.stringify(v) ? JSON.stringify(maskJsonLeaf(v, segs, mask)) : null
}

/** JSON hits for `param`: exact leaf when `segs`, else legacy key-name walk; `null` = fail closed. */
export function jsonParamHits(root: unknown, param: string, segs: readonly JsonPathSegment[] | null): string[] | null {
  if (segs) {
    const v = resolveJsonLeaf(root, segs)
    return v === null ? null : v === undefined ? [] : [v]
  }
  // A bracket-bearing param that is not a valid indexed path (`[01]`, unsafe index, over-deep) claims an array location
  // the key-name walk cannot honor: a literal decoy key match fails closed instead of binding.
  const br = param.includes('['), leaf = legacyLeafKey(param), out: string[] = []
  const walk = (n: unknown, d: number): boolean => {
    if (d > MAX_JSON_LEAF_DEPTH) return false
    if (out.length > 1 || !n || typeof n !== 'object') return true
    if (Array.isArray(n)) return n.every(x => walk(x, d + 1))
    for (const [k, c] of Object.entries(n as Record<string, unknown>)) {
      if (k === param || k === leaf) {
        if (br || !isPrim(c)) return false
        out.push(String(c))
      } else if (!walk(c, d + 1)) return false
    }
    return true
  }
  return walk(root, 0) ? out : null
}

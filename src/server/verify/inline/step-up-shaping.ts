/**
 * `step_up_bypass` request shaping (host-side, pure): wrong-factor and factor-less variants of the recorded probe.
 * JSON bodies traverse flat objects, array-rooted RSC Flight payloads (`[{...}]`), and SuperJSON
 * `{ json, meta: { values } }` envelopes (pruning `meta.values` whenever a factor field is omitted or mutated),
 * and every variant must be a real, distinct edit of the probe (`null` = `step_up_factor_unshapeable`).
 * The unauth control body keeps the probe's input shape so auth middleware, not schema validation, answers it.
 */
import { randomBytes } from 'node:crypto'
import { BROKER_OWNED_HEADERS } from '../../core/http/credential-headers.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { parseJsonSafe } from './verify-prove-handlers-shared.ts'

type JsonObj = Record<string, unknown>
type JsonContainer = JsonObj | unknown[]
type JsonMutator = (
  r: JsonObj,
  s: readonly string[],
  op: 'set' | 'delete',
  v?: unknown,
) => JsonObj | null

const asObj = (v: unknown): JsonObj | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as JsonObj) : null
const asContainer = (v: unknown): JsonContainer | null =>
  v && typeof v === 'object' ? (v as JsonContainer) : null
const INDEX_KEY_RE = /^\d+$/
const PROTO_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype'])

function parsePathSegments(raw: string): string[] {
  return raw
    .replace(/\[(\d+)\]/g, '.$1')
    .split('.')
    .filter(Boolean)
}

function stepChild(
  cur: unknown,
  seg: string,
): { readonly found: boolean; readonly value: unknown } {
  if (PROTO_KEYS.has(seg)) return { found: false, value: undefined }
  if (Array.isArray(cur)) {
    if (!INDEX_KEY_RE.test(seg)) return { found: false, value: undefined }
    const idx = Number(seg)
    return idx >= 0 && idx < cur.length
      ? { found: true, value: cur[idx] }
      : { found: false, value: undefined }
  }
  const o = asObj(cur)
  return o && Object.hasOwn(o, seg)
    ? { found: true, value: o[seg] }
    : { found: false, value: undefined }
}

function hasPath(root: JsonContainer, segs: readonly string[]): boolean {
  let cur: unknown = root
  for (const s of segs) {
    const next = stepChild(cur, s)
    if (!next.found) return false
    cur = next.value
  }
  return true
}

function valueAt(root: JsonContainer, segs: readonly string[]): unknown {
  let cur: unknown = root
  for (const s of segs) {
    const next = stepChild(cur, s)
    if (!next.found) return undefined
    cur = next.value
  }
  return cur
}

const randomOf = (alphabet: string): string => alphabet[randomBytes(1)[0]! % alphabet.length]!
const DIGITS = '0123456789'
const LOWER = 'abcdefghijklmnopqrstuvwxyz'

/**
 * Same-shape stand-in for a recorded factor value (digits stay digits, letters stay letters, length kept): the
 * unauthenticated control stays schema-valid without replaying the recorded factor itself.
 */
function mimicFactorValue(v: unknown): unknown {
  const digits = (x: string) => x.replace(/[0-9]/g, () => randomOf(DIGITS))
  if (typeof v === 'number') {
    const n = Number(digits(String(v)))
    return Number.isFinite(n) ? n : v
  }
  if (typeof v !== 'string') return v
  return digits(v)
    .replace(/[a-z]/g, () => randomOf(LOWER))
    .replace(/[A-Z]/g, () => randomOf(LOWER).toUpperCase())
}

function pushObjEnvelopePrefixes(obj: JsonObj, base: readonly string[], out: string[][]): void {
  const vars = typeof obj.query === 'string' ? asObj(obj.variables) : null
  if (vars) {
    out.push([...base, 'variables'])
    if (asObj(vars.input)) out.push([...base, 'variables', 'input'])
    return
  }
  out.push([...base])
  if (asObj(obj.json)) out.push([...base, 'json'])
  if (base.length > 0) return
  for (const [k, v] of Object.entries(obj)) {
    const call = INDEX_KEY_RE.test(k) ? asObj(v) : null
    if (!call) continue
    out.push([k])
    if (asObj(call.json)) out.push([k, 'json'])
  }
}

/** Envelope prefixes a protocol body may nest its procedure input under (bare object or Flight array elements). */
function envelopePrefixes(parsed: JsonContainer): string[][] {
  const out: string[][] = []
  if (Array.isArray(parsed)) {
    for (let i = 0; i < parsed.length; i += 1) {
      const el = asObj(parsed[i])
      if (el) pushObjEnvelopePrefixes(el, [String(i)], out)
    }
    return out
  }
  pushObjEnvelopePrefixes(parsed, [], out)
  return out
}

/**
 * Full JSON path of `segs` inside the protocol envelope of `parsed` (plain object, SuperJSON `{ json, meta }`,
 * or array-rooted RSC Flight payload `[{...}]`): the envelope already carrying the field, else the deepest
 * envelope whose parent exists (`present: false`); `null` when no envelope can carry it.
 */
export function resolveEnvelopePath(
  parsed: JsonContainer,
  segs: readonly string[],
): { path: string[]; present: boolean } | null {
  if (segs.length === 0 || segs.some(s => PROTO_KEYS.has(s))) return null
  const pres = envelopePrefixes(parsed)
  if (Array.isArray(parsed) && INDEX_KEY_RE.test(segs[0]!)) pres.unshift([])
  for (const pre of pres)
    if (hasPath(parsed, [...pre, ...segs])) return { path: [...pre, ...segs], present: true }
  const parent = segs.slice(0, -1)
  const pre = [...pres]
    .sort((a, b) => b.length - a.length)
    .find(p => {
      const fullParent = [...p, ...parent]
      if (!hasPath(parsed, fullParent)) return false
      const target = valueAt(parsed, fullParent)
      return asObj(target) !== null || (Array.isArray(target) && INDEX_KEY_RE.test(segs.at(-1)!))
    })
  return pre ? { path: [...pre, ...segs], present: false } : null
}

function isAllPlainObjPath(root: JsonContainer, path: readonly string[]): root is JsonObj {
  if (!asObj(root)) return false
  let cur: unknown = root
  for (const seg of path.slice(0, -1)) {
    const o = asObj(cur)
    if (!o || !Object.hasOwn(o, seg) || !asObj(o[seg])) return false
    cur = o[seg]
  }
  return true
}

function mutateContainer(
  root: JsonContainer,
  path: readonly string[],
  op: 'set' | 'delete',
  val: unknown,
  mutate: JsonMutator,
): JsonContainer | null {
  if (path.length === 0 || path.some(s => PROTO_KEYS.has(s))) return null
  if (isAllPlainObjPath(root, path)) return mutate(root, path, op, val)
  const out = structuredClone(root)
  const parentPath = path.slice(0, -1)
  let parent: JsonContainer | null = null
  let parentKey: string | number = ''
  let cur: unknown = out
  for (const seg of parentPath) {
    const next = stepChild(cur, seg)
    if (!next.found || !asContainer(next.value)) return null
    parent = cur as JsonContainer
    parentKey = Array.isArray(cur) ? Number(seg) : seg
    cur = next.value
  }
  const leaf = path[path.length - 1]!
  const leafObj = asObj(cur)
  if (leafObj) {
    const mutated = mutate(leafObj, [leaf], op, val)
    if (!mutated) return null
    if (parent === null) return mutated
    if (Array.isArray(parent)) parent[parentKey as number] = mutated
    else parent[parentKey as string] = mutated
    return out
  }
  if (Array.isArray(cur) && INDEX_KEY_RE.test(leaf)) {
    const idx = Number(leaf)
    if (idx < 0 || idx >= cur.length) return null
    if (op === 'delete') cur.splice(idx, 1)
    else cur[idx] = val
    return out
  }
  return null
}

/** Prune SuperJSON `meta.values` entries for an omitted or mutated factor field (and drop empty `meta.values` / `meta`). */
function pruneSuperJsonMetaValues(root: JsonContainer, fullPath: readonly string[]): JsonContainer {
  let jsonIdx = -1
  for (let i = fullPath.length - 2; i >= 0; i -= 1) {
    if (fullPath[i] === 'json') {
      jsonIdx = i
      break
    }
  }
  if (jsonIdx < 0) return root
  const owner = asObj(valueAt(root, fullPath.slice(0, jsonIdx)))
  const meta = asObj(owner?.meta)
  const values = asObj(meta?.values)
  if (!owner || !meta || !values) return root
  const rel = fullPath.slice(jsonIdx + 1).join('.')
  let changed = false
  for (const key of Object.keys(values)) {
    if (key === rel || key.startsWith(`${rel}.`)) {
      delete values[key]
      changed = true
    }
  }
  if (!changed) return root
  if (Object.keys(values).length === 0) delete meta.values
  if (Object.keys(meta).length === 0) delete owner.meta
  return root
}

/** Extract the recorded factor scalar value from a probe exchange (used to keep factor slots isolated from mint rebinding). */
export function extractStepUpFactorValue(
  probe: Readonly<HostExchangeFact>,
  factorField: string,
): string | null {
  const raw = factorField.trim()
  if (!raw) return null
  const forcedHdr = raw.toLowerCase().startsWith('header:')
  const hdrTarget = (forcedHdr ? raw.slice(7) : raw).trim().toLowerCase()
  const hdrEntry = Object.entries(probe.requestHeaders).find(
    ([k]) =>
      k.trim().toLowerCase() === hdrTarget && !BROKER_OWNED_HEADERS.has(k.trim().toLowerCase()),
  )
  if (forcedHdr || hdrEntry) return hdrEntry?.[1]?.trim() || null
  const ct =
    Object.entries(probe.requestHeaders).find(
      ([k]) => k.trim().toLowerCase() === 'content-type',
    )?.[1] ?? ''
  if (ct.toLowerCase().includes('application/x-www-form-urlencoded')) {
    const val = new URLSearchParams(probe.rawRequestBody ?? '').get(raw)
    return val !== null && val.trim() ? val : null
  }
  const parsed = probe.rawRequestBody?.trim()
    ? asContainer(parseJsonSafe(probe.rawRequestBody))
    : null
  if (!parsed) return null
  const at = resolveEnvelopePath(parsed, parsePathSegments(raw))
  if (!at?.present) return null
  const val = valueAt(parsed, at.path)
  return typeof val === 'string' || typeof val === 'number' ? String(val) : null
}

/** Shape wrong-factor and factor-less request variants for `step_up_bypass` choreography. */
export function shapeStepUpProbeVariants(
  probe: Readonly<HostExchangeFact>,
  factorField: string,
  mutate: JsonMutator,
) {
  const base = Object.fromEntries(
    Object.entries(probe.requestHeaders).filter(
      ([k]) => !BROKER_OWNED_HEADERS.has(k.trim().toLowerCase()),
    ),
  )
  const raw = factorField.trim(),
    forcedHdr = raw.toLowerCase().startsWith('header:')
  const hdrTarget = (forcedHdr ? raw.slice(7) : raw).trim()
  const existingHdr = Object.keys(base).find(k => k.toLowerCase() === hdrTarget.toLowerCase())
  const wrongTok = `invalid-factor-${randomBytes(6).toString('hex')}`
  if (forcedHdr || existingHdr) {
    const name = existingHdr ?? hdrTarget
    if (!name || BROKER_OWNED_HEADERS.has(name.toLowerCase())) return null
    const factorlessHeaders = { ...base }
    delete factorlessHeaders[name]
    const b = probe.rawRequestBody ?? undefined
    return {
      wrongHeaders: { ...base, [name]: wrongTok },
      factorlessHeaders,
      ...(b !== undefined ? { wrongBody: b, factorlessBody: b, unauthBody: b } : {}),
    }
  }
  const ct = Object.entries(base).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? ''
  if (ct.toLowerCase().includes('application/x-www-form-urlencoded')) {
    const [w, c] = [
      new URLSearchParams(probe.rawRequestBody ?? ''),
      new URLSearchParams(probe.rawRequestBody ?? ''),
    ]
    if (!c.has(raw)) return null
    const u = new URLSearchParams(probe.rawRequestBody ?? '')
    u.set(raw, String(mimicFactorValue(u.get(raw) ?? '')))
    w.set(raw, wrongTok)
    c.delete(raw)
    return {
      wrongHeaders: base,
      wrongBody: w.toString(),
      factorlessHeaders: base,
      factorlessBody: c.toString(),
      unauthBody: u.toString(),
    }
  }
  const parsed = probe.rawRequestBody?.trim()
    ? asContainer(parseJsonSafe(probe.rawRequestBody))
    : {}
  if (!parsed) return null
  const at = resolveEnvelopePath(parsed, parsePathSegments(raw))
  if (!at) return null
  // A probe recorded WITHOUT the factor is itself the factor-less arm; a present factor must really be removed.
  const rawW = mutateContainer(parsed, at.path, 'set', wrongTok, mutate)
  const rawC = at.present
    ? mutateContainer(parsed, at.path, 'delete', undefined, mutate)
    : structuredClone(parsed)
  // Unauth control: the probe's own input shape (factor slot kept, value replaced by a same-shape stand-in).
  const rawU = at.present
    ? mutateContainer(parsed, at.path, 'set', mimicFactorValue(valueAt(parsed, at.path)), mutate)
    : structuredClone(parsed)
  if (!rawW || !rawC || !rawU) return null
  const w = pruneSuperJsonMetaValues(rawW, at.path)
  const c = pruneSuperJsonMetaValues(rawC, at.path)
  const u = pruneSuperJsonMetaValues(rawU, at.path)
  const [orig, wrongBody, factorlessBody] = [parsed, w, c].map(o => JSON.stringify(o))
  if (at.present && factorlessBody === orig) return null
  if (wrongBody === orig || wrongBody === factorlessBody) return null
  const h = ct ? base : { ...base, 'content-type': 'application/json' }
  return {
    wrongHeaders: h,
    wrongBody: wrongBody!,
    factorlessHeaders: h,
    factorlessBody: factorlessBody!,
    unauthBody: JSON.stringify(u),
  }
}

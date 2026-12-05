/**
 * `step_up_bypass` request shaping (host-side, pure): wrong-factor and factor-less variants of the recorded probe.
 * JSON bodies resolve the protocol envelope (tRPC `json` / batch `<i>.json`, GraphQL `variables[.input]`) before
 * mutating, and every variant must be a real, distinct edit of the probe (`null` = `step_up_factor_unshapeable`).
 */
import { randomBytes } from 'node:crypto'
import { BROKER_OWNED_HEADERS } from '../../core/http/credential-headers.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { parseJsonSafe } from './verify-prove-handlers-shared.ts'

type JsonObj = Record<string, unknown>
type JsonMutator = (
  r: JsonObj,
  s: readonly string[],
  op: 'set' | 'delete',
  v?: unknown,
) => JsonObj | null

const asObj = (v: unknown): JsonObj | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as JsonObj) : null
const INDEX_KEY_RE = /^\d+$/

function hasPath(root: JsonObj, segs: readonly string[]): boolean {
  let cur: unknown = root
  for (const s of segs) {
    const o = asObj(cur)
    if (!o || !Object.hasOwn(o, s)) return false
    cur = o[s]
  }
  return true
}

/** Envelope prefixes a protocol body may nest its procedure input under (bare body first). */
function envelopePrefixes(parsed: JsonObj): string[][] {
  const vars = typeof parsed.query === 'string' ? asObj(parsed.variables) : null
  if (vars) return asObj(vars.input) ? [['variables'], ['variables', 'input']] : [['variables']]
  const out: string[][] = [[]]
  if (asObj(parsed.json)) out.push(['json'])
  for (const [k, v] of Object.entries(parsed)) {
    const call = INDEX_KEY_RE.test(k) ? asObj(v) : null
    if (!call) continue
    out.push([k])
    if (asObj(call.json)) out.push([k, 'json'])
  }
  return out
}

/**
 * Full JSON path of `segs` inside the protocol envelope of `parsed`: the envelope already carrying the field, else the
 * deepest envelope whose parent object exists (`present: false`); `null` when no envelope can carry it.
 */
export function resolveEnvelopePath(
  parsed: JsonObj,
  segs: readonly string[],
): { path: string[]; present: boolean } | null {
  if (segs.length === 0) return null
  const pres = envelopePrefixes(parsed)
  for (const pre of pres)
    if (hasPath(parsed, [...pre, ...segs])) return { path: [...pre, ...segs], present: true }
  const parent = segs.slice(0, -1)
  const pre = [...pres]
    .sort((a, b) => b.length - a.length)
    .find(p => hasPath(parsed, [...p, ...parent]))
  return pre ? { path: [...pre, ...segs], present: false } : null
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
      ...(b !== undefined ? { wrongBody: b, factorlessBody: b } : {}),
    }
  }
  const ct = Object.entries(base).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? ''
  if (ct.toLowerCase().includes('application/x-www-form-urlencoded')) {
    const [w, c] = [
      new URLSearchParams(probe.rawRequestBody ?? ''),
      new URLSearchParams(probe.rawRequestBody ?? ''),
    ]
    if (!c.has(raw)) return null
    w.set(raw, wrongTok)
    c.delete(raw)
    return {
      wrongHeaders: base,
      wrongBody: w.toString(),
      factorlessHeaders: base,
      factorlessBody: c.toString(),
    }
  }
  const parsed = probe.rawRequestBody?.trim() ? asObj(parseJsonSafe(probe.rawRequestBody)) : {}
  if (!parsed) return null
  const at = resolveEnvelopePath(parsed, raw.split('.').filter(Boolean))
  if (!at) return null
  // A probe recorded WITHOUT the factor is itself the factor-less arm; a present factor must really be removed.
  const w = mutate(parsed, at.path, 'set', wrongTok)
  const c = at.present ? mutate(parsed, at.path, 'delete') : parsed
  if (!w || !c) return null
  const [orig, wrongBody, factorlessBody] = [parsed, w, c].map(o => JSON.stringify(o))
  if (at.present && factorlessBody === orig) return null
  if (wrongBody === orig || wrongBody === factorlessBody) return null
  const h = ct ? base : { ...base, 'content-type': 'application/json' }
  return {
    wrongHeaders: h,
    wrongBody: wrongBody!,
    factorlessHeaders: h,
    factorlessBody: factorlessBody!,
  }
}

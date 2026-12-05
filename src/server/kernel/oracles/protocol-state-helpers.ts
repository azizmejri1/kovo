/**
 * Shared pure primitives for the `protocol-state` custody oracle: sync, zero-I/O, no clock/randomness/regex/
 * mutable state. Exchanges are host-recorded facts; wire statuses are classified only via `TypedOutcome`.
 */
import { foldStatus, outcomeIsAuthDenial, outcomeIsOk } from '../support/typed-outcome.ts'

/** Host-recorded CSRF token state presented on a mutating request (never parsed from headers here). */
export type CsrfTokenState = 'valid' | 'missing' | 'mismatched'

/** One host-recorded exchange (control, probe, or readback arm). */
export interface ProtocolExchange {
  readonly exchangeId: string
  /** Host transcript sequence (strictly increasing in wall order). */
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly requestJson?: unknown
  readonly responseJson?: unknown
  /** Host persona bound to the presented credential; `null` = anonymous (no credential presented). */
  readonly principalId?: string | null
  /** Host-computed digest of the presented bearer/session credential; `null` = none presented. */
  readonly credentialFingerprint?: string | null
  readonly csrfToken?: CsrfTokenState | null
  /** Host-recorded `Origin` request header value; `null` = not sent. */
  readonly requestOrigin?: string | null
  /** Host-recorded credential carrier: only browser-ambient `cookie` credentials are CSRF-reachable. */
  readonly credentialCarrier?: 'cookie' | 'header' | null
  /** Host-measured monotonic offsets (ms) for concurrency proofs. */
  readonly startedAtMs?: number | null
  readonly endedAtMs?: number | null
}

export type ProtocolStateOracleId =
  | 'jwt_oauth_bypass'
  | 'csrf_bypass'
  | 'serial_twin_race'
  | 'authority_twin_mass_assign'
  | 'step_up_bypass'
  | 'protocol_state'

export interface ProtocolStateVerdict {
  readonly confirmed: boolean
  readonly oracleId: ProtocolStateOracleId
  readonly reason: string
  readonly rejectedBy: string | null
  readonly missingEvidence: readonly string[]
  readonly evidence: Readonly<Record<string, unknown>>
}

export type Obj = Record<string, unknown>
export type JsonPath = readonly string[]

/** Thrown-free rejection carrier: evaluators return `Reject` from checks and short-circuit on it. */
export interface Reject {
  readonly rejectedBy: string
  readonly need: string
  readonly reason: string
}

export const reject = (rejectedBy: string, need: string, reason: string): Reject => ({
  rejectedBy,
  need,
  reason,
})
export const isReject = (v: unknown): v is Reject =>
  typeof v === 'object' && v !== null && typeof (v as Reject).rejectedBy === 'string' && 'need' in v

export function rejectVerdict(
  oracleId: ProtocolStateOracleId,
  r: Reject,
  evidence: Obj = {},
): ProtocolStateVerdict {
  return Object.freeze({
    confirmed: false,
    oracleId,
    reason: r.reason,
    rejectedBy: `${oracleId}_${r.rejectedBy}`,
    missingEvidence: Object.freeze([r.need]),
    evidence: Object.freeze({ ...evidence }),
  })
}

export function confirmVerdict(
  oracleId: ProtocolStateOracleId,
  reason: string,
  evidence: Obj,
): ProtocolStateVerdict {
  return Object.freeze({
    confirmed: true,
    oracleId,
    reason,
    rejectedBy: null,
    missingEvidence: Object.freeze([]),
    evidence: Object.freeze({ ...evidence }),
  })
}

/** Rejection table entry per code: `[missingEvidence, human-facing reason]`. */
export type RejectTable<C extends string> = Readonly<Record<C, readonly [string, string]>>
export type Fail<C extends string> = (r: C | Reject, ev?: Obj) => ProtocolStateVerdict

/** Binds an oracle id + rejection table into a compact fail-closed verdict builder. */
export function makeFail<C extends string>(
  oracleId: ProtocolStateOracleId,
  table: RejectTable<C>,
): Fail<C> {
  return (r, ev = {}) =>
    rejectVerdict(
      oracleId,
      typeof r === 'string' ? { rejectedBy: r, need: table[r][0], reason: table[r][1] } : r,
      ev,
    )
}

const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const KNOWN_METHODS: ReadonlySet<string> = new Set([
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
])
const PROTOTYPE_SEGMENTS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype'])
const MAX_JSON_DEPTH = 12

export const cleanStr = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
export const isOk = (status: number | null | undefined): boolean => outcomeIsOk(foldStatus(status))
export const isAuthDenied = (status: number | null | undefined): boolean =>
  outcomeIsAuthDenial(foldStatus(status))
export const isPrototypeSegment = (seg: string): boolean => PROTOTYPE_SEGMENTS.has(seg)

/** Canonical request target: lower-cased http(s) origin, upper-cased method, normalized path (query dropped). */
export interface Target {
  readonly origin: string
  readonly method: string
  readonly path: string
}

function normalizeOrigin(raw: unknown): string | null {
  const t = cleanStr(raw)
  if (!t) return null
  let u: URL
  try {
    u = new URL(t)
  } catch {
    return null
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null
  if (!u.hostname || u.username || u.password || u.search || u.hash) return null
  if (u.pathname !== '/' && u.pathname !== '') return null
  return u.origin.toLowerCase()
}

function normalizePath(raw: unknown): string | null {
  const t = typeof raw === 'string' ? raw : ''
  if (!t.startsWith('/') || t.startsWith('//') || t.includes('#') || t.includes('\\')) return null
  for (const ch of t) if (ch.charCodeAt(0) <= 0x20 || ch.charCodeAt(0) === 0x7f) return null
  const q = t.indexOf('?')
  const segs = (q >= 0 ? t.slice(0, q) : t).split('/').slice(1)
  if (segs.length > 1 && segs[segs.length - 1] === '') segs.pop()
  if (segs.some(s => s === '.' || s === '..' || (s === '' && segs.length > 1))) return null
  return `/${segs.join('/')}`
}

/** Returns the canonical target of a well-formed exchange, or `null` when any custody field is malformed. */
export function targetOf(ex: ProtocolExchange | null | undefined): Target | null {
  if (!ex || typeof ex !== 'object') return null
  if (!cleanStr(ex.exchangeId) || !Number.isSafeInteger(ex.seq) || ex.seq < 0) return null
  const origin = normalizeOrigin(ex.origin)
  const method = cleanStr(ex.method).toUpperCase()
  const path = normalizePath(ex.pathAndQuery)
  if (!origin || !path || !KNOWN_METHODS.has(method)) return null
  return { origin, method, path }
}

export const sameTarget = (a: Target, b: Target): boolean =>
  a.origin === b.origin && a.method === b.method && a.path === b.path
export const isMutating = (t: Target): boolean => MUTATING_METHODS.has(t.method)

/** Every exchange id and seq across the arms is unique (no arm reuses another arm's recorded exchange). */
export function armsDistinct(arms: readonly ProtocolExchange[]): boolean {
  const ids = new Set(arms.map(a => cleanStr(a.exchangeId)))
  const seqs = new Set(arms.map(a => a.seq))
  return ids.size === arms.length && seqs.size === arms.length
}

/** Typed structured failure envelope inside a 2xx (e.g. `{ ok: false }` / `{ error: ... }`). */
export function isStructuredFailure(json: unknown): boolean {
  if (!json || typeof json !== 'object' || Array.isArray(json)) return false
  const o = json as Obj
  if (o.ok === false || o.success === false) return true
  if (o.error !== undefined && o.error !== null && o.error !== false && o.error !== '') return true
  return Array.isArray(o.errors) && o.errors.length > 0
}

/** Accepted write/read: folded `ok` outcome and no structured failure envelope. */
export const isAccepted = (ex: ProtocolExchange): boolean =>
  isOk(ex.status) && !isStructuredFailure(ex.responseJson)

/** Semantic refusal (2xx failure envelope, conflict/validation, denial, gone): never throttle / 5xx / auth noise. */
export const isSemanticRefusal = (ex: ProtocolExchange): boolean =>
  ['ok', 'refused', 'forbidden', 'not_found'].includes(foldStatus(ex.status).kind)

/** Parses a JSON value from an object or a JSON string; returns `undefined` when absent or unparseable. */
export function asJson(v: unknown): unknown {
  if (typeof v !== 'string') return v ?? undefined
  const t = v.trim()
  if (!t.startsWith('{') && !t.startsWith('[')) return undefined
  try {
    return JSON.parse(t) as unknown
  } catch {
    return undefined
  }
}

const hasOwn = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k)

/** Own-property path read (never walks real prototypes); `found: false` when any segment is absent. */
export function readPath(root: unknown, path: JsonPath): { found: boolean; value: unknown } {
  let cur = asJson(root)
  if (path.length === 0 || path.length > MAX_JSON_DEPTH) return { found: false, value: undefined }
  for (const seg of path) {
    if (cur === null || typeof cur !== 'object' || !hasOwn(cur, seg)) {
      return { found: false, value: undefined }
    }
    cur = (cur as Obj)[seg]
  }
  return { found: true, value: cur }
}

export type Scalar = string | number | boolean

export const isScalar = (v: unknown): v is Scalar =>
  typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))

/** Collects every own-property leaf path whose scalar value strictly equals `needle`. */
export function leafPathsEqual(root: unknown, needle: Scalar): string[] {
  const out: string[] = []
  const walk = (node: unknown, prefix: string, depth: number): void => {
    if (depth > MAX_JSON_DEPTH) return
    if (isScalar(node)) {
      if (node === needle) out.push(prefix || '$')
      return
    }
    if (node === null || typeof node !== 'object') return
    for (const k of Object.keys(node)) {
      walk((node as Obj)[k], prefix ? `${prefix}.${k}` : k, depth + 1)
    }
  }
  walk(asJson(root), '', 0)
  return out
}

/** Sorted set of own-property leaf key paths (array indices collapsed to `[]`). */
export function leafKeyPaths(root: unknown): Set<string> {
  const out = new Set<string>()
  const walk = (node: unknown, prefix: string, depth: number): void => {
    if (depth > MAX_JSON_DEPTH) return
    if (node === null || typeof node !== 'object') {
      if (prefix) out.add(prefix)
      return
    }
    const arr = Array.isArray(node)
    for (const k of Object.keys(node)) {
      walk((node as Obj)[k], arr ? `${prefix}[]` : prefix ? `${prefix}.${k}` : k, depth + 1)
    }
  }
  walk(asJson(root), '', 0)
  return out
}

/** Canonical JSON (sorted keys) for twin comparisons; `undefined` serializes as an empty marker. */
export function canonicalJson(v: unknown): string {
  const walk = (node: unknown, depth: number): unknown => {
    if (depth > MAX_JSON_DEPTH || node === null || typeof node !== 'object') return node
    if (Array.isArray(node)) return node.map(x => walk(x, depth + 1))
    const o: Obj = {}
    for (const k of Object.keys(node).sort()) o[k] = walk((node as Obj)[k], depth + 1)
    return o
  }
  const j = asJson(v)
  return j === undefined ? '\u0000' : JSON.stringify(walk(j, 0))
}

/** A substantive JSON object body (non-empty object, not a structured failure envelope). */
export function isSubstantiveObject(json: unknown): boolean {
  const j = asJson(json)
  return (
    j !== null &&
    typeof j === 'object' &&
    !Array.isArray(j) &&
    Object.keys(j).length > 0 &&
    !isStructuredFailure(j)
  )
}

/** Normalizes a JSON path given as `['a','b']`; rejects empty/blank segments. */
export function cleanPath(p: unknown): JsonPath | null {
  if (!Array.isArray(p) || p.length === 0 || p.length > MAX_JSON_DEPTH) return null
  const out: string[] = []
  for (const seg of p) {
    if (typeof seg !== 'string' || !seg.trim()) return null
    out.push(seg.trim())
  }
  return out
}

export { normalizeOrigin as normalizeProtocolOrigin }

export type Arm = ProtocolExchange | null | undefined
export const isGet = (t: Target): boolean => t.method === 'GET'
export const principal = (ex: ProtocolExchange): string => cleanStr(ex.principalId)
export const fingerprint = (ex: ProtocolExchange): string => cleanStr(ex.credentialFingerprint)

/** Resolves every named arm to a canonical target, failing closed on a missing/malformed/reused arm. */
export function assessArmCustody<K extends string>(
  arms: Record<K, Arm>,
): Record<K, Target> | Reject {
  const out = {} as Record<K, Target>
  const present: ProtocolExchange[] = []
  for (const name of Object.keys(arms) as K[]) {
    const ex = arms[name]
    const t = targetOf(ex)
    if (!ex || !t) return reject('missing_arm', name, `Arm ${name} is missing or malformed.`)
    out[name] = t
    present.push(ex)
  }
  if (!armsDistinct(present)) {
    return reject(
      'arm_reuse',
      'distinct_exchanges_per_arm',
      'Two arms share an exchange id or seq.',
    )
  }
  return out
}

// Serial-twin race primitives

export interface RaceBatch {
  readonly batchId: string
  /** Host-recorded identifier of the freshly reset state the batch ran against. */
  readonly freshStateId: string
  /** Host readback of the conserved counter before / after the batch. */
  readonly stateBefore: number | null
  readonly stateAfter: number | null
  readonly exchanges: readonly ProtocolExchange[]
}

export const finite = (n: unknown): n is number => typeof n === 'number' && Number.isFinite(n)
const starts = (xs: readonly ProtocolExchange[]): number[] => xs.map(x => x.startedAtMs as number)
const ends = (xs: readonly ProtocolExchange[]): number[] => xs.map(x => x.endedAtMs as number)
export const twinSignature = (xs: readonly ProtocolExchange[]): string =>
  xs
    .map(x => `${principal(x)}\u0001${canonicalJson(x.requestJson)}`)
    .sort()
    .join('\u0000')

export function batchTarget(
  b: RaceBatch | null | undefined,
): 'missing_batch' | 'missing_arm' | 'target_mismatch' | 'missing_timing' | Target {
  if (!b || !Array.isArray(b.exchanges) || !cleanStr(b.batchId) || !cleanStr(b.freshStateId)) {
    return 'missing_batch'
  }
  let first: Target | null = null
  for (const ex of b.exchanges) {
    const t = targetOf(ex)
    if (!t) return 'missing_arm'
    if (first && !sameTarget(first, t)) return 'target_mismatch'
    if (!finite(ex.startedAtMs) || !finite(ex.endedAtMs) || ex.endedAtMs < ex.startedAtMs) {
      return 'missing_timing'
    }
    first = first ?? t
  }
  return first ?? 'missing_batch'
}

/** Barrier overlap for the parallel batch, strict sequencing for the serial twin, disjoint windows. */
export function timingViolation(
  pxs: readonly ProtocolExchange[],
  sxs: readonly ProtocolExchange[],
): 'parallel_not_overlapping' | 'serial_overlapping' | 'twins_interleaved' | null {
  if (Math.max(...starts(pxs)) >= Math.min(...ends(pxs))) return 'parallel_not_overlapping'
  const serial = [...sxs].sort((a, b) => (a.startedAtMs as number) - (b.startedAtMs as number))
  for (let i = 1; i < serial.length; i++) {
    if ((serial[i - 1]!.endedAtMs as number) > (serial[i]!.startedAtMs as number))
      return 'serial_overlapping'
  }
  const [p0, p1] = [Math.min(...starts(pxs)), Math.max(...ends(pxs))]
  const [s0, s1] = [Math.min(...starts(sxs)), Math.max(...ends(sxs))]
  return p1 <= s0 || s1 <= p0 ? null : 'twins_interleaved'
}

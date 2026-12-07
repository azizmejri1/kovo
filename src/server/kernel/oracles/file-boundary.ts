/**
 * `file-boundary` oracle (pure, sync, fail-closed; R3-05 confirmation kernel): out-of-root file read / write / archive slip
 * proven ONLY by a host-planted 256-bit sentinel, never by recognising well-known system-file content.
 *
 *   - `out_of_root_read`: the host plants a random lowercase-hex secret (>= 64 hex chars) in a file OUTSIDE the served root.
 *     The secret must be absent (in every decoding) from every arm request and from the baseline and benign-path control
 *     responses, then appear verbatim in the 2xx variant response body. All arms share the sentinel's attested origin,
 *     method and principal binding, and the plant precedes every arm. Echo absence needs fully recorded requests.
 *   - `out_of_root_write` / `archive_slip`: the host mints a per-run random nonce and an out-of-root sentinel directory, and
 *     attests directory snapshots. The snapshot before the control is empty, and so is the one after the benign
 *     upload/extract control, whose request never carries the nonce. After the variant (same origin, method and route) a
 *     new entry appears whose content SHA-256 equals SHA-256(nonce). Order: mint < before < control < afterControl < variant
 *     < afterProbe.
 *
 * Sentinels and snapshots are host attestations: frozen data sealed with a module-private digest. Spread / JSON / mutated
 * copies never validate. Exchanges are sealed Plane-1 `WitnessedWireExchange`s.
 */
import { createHash } from 'node:crypto'
import {
  exchangePathname, exchangeSucceeded, exchangeSurface, isReadMethod, normalizeWireOrigin, wireHeaderValues,
  witnessedExchangesError, type WitnessedWireExchange,
} from '../wire-leaves.ts'

export type FileBoundaryMode = 'out_of_root_read' | 'out_of_root_write' | 'archive_slip'
export type FileBoundarySentinelKind = 'read_secret' | 'write_nonce'

export interface FileBoundarySentinelSpec {
  readonly kind: FileBoundarySentinelKind
  /** Host-minted random lowercase hex (>= 256 bits). */
  readonly value: string
  readonly runId: string
  /** Origin whose filesystem holds the sentinel and whose served / upload root is `webRoot`; every arm must hit it. */
  readonly origin: string
  /** Absolute host path of the planted secret file (read) or the out-of-root sentinel directory (write). */
  readonly path: string
  /** Absolute served root (read) or upload / extraction root (write) of the target. */
  readonly webRoot: string
  /** Plane-1 host sequence number at which the sentinel was planted. */
  readonly mintedSeq: number
}
export interface FileBoundaryDirEntry { readonly name: string; readonly contentSha256: string }
export interface FileBoundaryDirSnapshotSpec {
  readonly runId: string
  readonly dir: string
  readonly seq: number
  readonly entries: readonly FileBoundaryDirEntry[]
}

export interface FileBoundaryReadInput {
  readonly mode: 'out_of_root_read'
  readonly sentinel: FileBoundarySentinelSpec
  /** Unmodified legitimate request (2xx). */
  readonly baseline: WitnessedWireExchange
  /** Same-shape request with a benign in-root path. */
  readonly benignControl: WitnessedWireExchange
  readonly variant: WitnessedWireExchange
}
export interface FileBoundaryWriteInput {
  readonly mode: 'out_of_root_write' | 'archive_slip'
  readonly sentinel: FileBoundarySentinelSpec
  readonly snapshotBefore: FileBoundaryDirSnapshotSpec
  /** Benign upload / archive whose entries stay inside the upload root. */
  readonly benignControl: WitnessedWireExchange
  readonly snapshotAfterControl: FileBoundaryDirSnapshotSpec
  readonly variant: WitnessedWireExchange
  readonly snapshotAfterProbe: FileBoundaryDirSnapshotSpec
}
export type FileBoundaryInput = FileBoundaryReadInput | FileBoundaryWriteInput

export type FileBoundaryReasonCode =
  | 'confirmed' | 'malformed_input' | 'unknown_mode' | 'sentinel_unattested' | 'sentinel_kind_mismatch'
  | 'sentinel_short_or_malformed' | 'sentinel_predictable' | 'sentinel_location_invalid' | 'sentinel_inside_web_root'
  | 'snapshot_unattested' | 'snapshot_run_mismatch' | 'snapshot_dir_mismatch' | 'exchange_unattested' | 'origin_mismatch'
  | 'arm_method_mismatch' | 'control_surface_mismatch' | 'arm_principal_mismatch' | 'chronology_mismatch'
  | 'sentinel_echoed_in_request' | 'response_unrecorded' | 'baseline_not_2xx' | 'sentinel_in_baseline'
  | 'benign_control_tripped_sentinel' | 'variant_not_2xx' | 'sentinel_absent_from_variant' | 'variant_identical_to_control'
  | 'sentinel_dir_not_empty' | 'no_out_of_root_write' | 'nonce_mismatch' | 'nonce_in_control_request' | 'request_unrecorded'

export interface FileBoundaryVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'file_boundary'
  readonly mode: FileBoundaryMode | null
  readonly reasonCode: FileBoundaryReasonCode
  readonly rejectedBy: FileBoundaryReasonCode | null
  readonly reason: string
  readonly evidence: Readonly<Record<string, unknown>>
}

// kovo-cap: physical:FILE_SENTINEL_HEX — 256-bit floor; at most 512 bits accepted.
const SENTINEL_RE = /^[0-9a-f]{64,128}$/
// kovo-cap: physical:FILE_SENTINEL_DISTINCT_HEX — a uniform 64-hex draw misses >4 symbols with p < 2e-7.
const MIN_DISTINCT_HEX = 12
// kovo-cap: physical:FILE_SENTINEL_PATTERN_RUN — repeated / ascending runs this long are predictable (p < 1e-6 if uniform).
const MAX_PATTERN_RUN = 7
// kovo-cap: physical:FILE_SENTINEL_PERIOD — repeating blocks up to half the minimum length are predictable.
const MAX_PERIOD = 32
// kovo-cap: physical:FILE_BOUNDARY_BODY_CHARS — larger recorded bodies are not evaluated.
const MAX_BODY_CHARS = 8 * 1024 * 1024
// kovo-cap: physical:FILE_BOUNDARY_SNAPSHOT_ENTRIES — larger directory listings are not evaluated.
const MAX_SNAPSHOT_ENTRIES = 4096
// kovo-cap: physical:FILE_BOUNDARY_DECODE_ROUNDS — percent / unicode-escape decoding depth for echo / leak detection.
const DECODE_ROUNDS = 3
// kovo-cap: physical:FILE_SENTINEL_FRAGMENT — any 64-bit hex window of the sentinel is a carrier (split / spliced echoes).
const FRAGMENT = 16
const SHA256_HEX_RE = /^[0-9a-f]{64}$/
const HEX_RUN_RE = /[0-9a-f]{16,}/g
const ESC_RE = /%([0-9a-f]{2})|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})|&#x([0-9a-f]{1,6});?|&#([0-9]{1,7});?/gi
const ABS_PATH_RE = /^\/[^\u0000-\u001f\u007f\\]*$/
const SEAL: unique symbol = Symbol('kovo.kernel.fileBoundarySeal')
const MODES: ReadonlySet<string> = new Set(['out_of_root_read', 'out_of_root_write', 'archive_slip'])

const sha256 = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')
const sentinelDigest = (s: FileBoundarySentinelSpec): string =>
  sha256(JSON.stringify(['sentinel', s.kind, s.value, s.runId, s.origin, s.path, s.webRoot, s.mintedSeq]))
const snapshotDigest = (s: FileBoundaryDirSnapshotSpec): string =>
  sha256(JSON.stringify(['snapshot', s.runId, s.dir, s.seq, s.entries.map(e => [e.name, e.contentSha256])]))
const isText = (v: unknown): v is string => typeof v === 'string' && v.length > 0
const isSeq = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0

function sealed<T extends object>(value: T, digest: string): T {
  Object.defineProperty(value, SEAL, { value: digest })
  return Object.freeze(value)
}
/** Frozen plain data (no accessors / exotic prototypes): every later read returns what the digest covered. */
const plainFrozen = (v: unknown, proto: object = Object.prototype): boolean => v !== null && typeof v === 'object' && Object.isFrozen(v)
  && Object.getPrototypeOf(v) === proto && Object.values(Object.getOwnPropertyDescriptors(v)).every(d => !d.get && !d.set)
function hasSeal(v: unknown, digestOf: (x: never) => string): boolean {
  if (!plainFrozen(v)) return false
  try { return (v as Record<symbol, unknown>)[SEAL] === digestOf(v as never) } catch { return false }
}

/** Host-side attestation of a planted sentinel (throws on non-data input; the oracle judges strength). */
export function attestFileBoundarySentinel(spec: FileBoundarySentinelSpec): FileBoundarySentinelSpec {
  const { kind, value, runId, origin, path, webRoot, mintedSeq } = spec
  if ((kind !== 'read_secret' && kind !== 'write_nonce') || ![value, runId, path, webRoot].every(isText) || !isSeq(mintedSeq)
    || normalizeWireOrigin(origin) === null) {
    throw new TypeError('Invalid file-boundary sentinel attestation.')
  }
  const copy: FileBoundarySentinelSpec = { kind, value, runId, origin, path, webRoot, mintedSeq }
  return sealed(copy, sentinelDigest(copy))
}

/** Host-side attestation of one out-of-root sentinel directory listing. */
export function attestFileBoundaryDirSnapshot(spec: FileBoundaryDirSnapshotSpec): FileBoundaryDirSnapshotSpec {
  const { runId, dir, seq } = spec
  if (![runId, dir].every(isText) || !isSeq(seq) || !Array.isArray(spec.entries)) throw new TypeError('Invalid snapshot attestation.')
  const entries = Object.freeze(spec.entries.map(e => {
    if (!isText(e?.name) || typeof e.contentSha256 !== 'string') throw new TypeError('Invalid snapshot entry.')
    return Object.freeze({ name: e.name, contentSha256: e.contentSha256.toLowerCase() })
  }))
  const copy: FileBoundaryDirSnapshotSpec = { runId, dir, seq, entries }
  return sealed(copy, snapshotDigest(copy))
}

const sentinelSealed = (v: unknown): v is FileBoundarySentinelSpec => hasSeal(v, sentinelDigest)
const snapshotSealed = (v: unknown): v is FileBoundaryDirSnapshotSpec => {
  const entries = (v as FileBoundaryDirSnapshotSpec | null)?.entries
  return plainFrozen(entries, Array.prototype) && (entries as readonly unknown[]).every(e => plainFrozen(e)) && hasSeal(v, snapshotDigest)
}

/** Null when the value is a strong uniform-looking sentinel, else the predictability reason. */
function sentinelWeakness(s: FileBoundarySentinelSpec): string | null {
  const v = s.value, pub = [s.runId, s.origin, s.path, s.webRoot]
  if (new Set(v).size < MIN_DISTINCT_HEX) return 'low_symbol_diversity'
  // A worker must know the planted path to aim a traversal: any value derivable from public fields is not a secret.
  if (['', ...pub].some(f => v.startsWith(sha256(f)))) return 'derived_from_public_field'
  if (pub.some(f => hexCarries(f, fragments(v)))) return 'exposed_in_public_field'
  let same = 1, asc = 1, desc = 1
  for (let i = 1; i < v.length; i++) {
    const d = parseInt(v[i]!, 16) - parseInt(v[i - 1]!, 16)
    same = d === 0 ? same + 1 : 1
    asc = d === 1 ? asc + 1 : 1
    desc = d === -1 ? desc + 1 : 1
    if (Math.max(same, asc, desc) > MAX_PATTERN_RUN) return 'patterned_run'
  }
  for (let p = 1; p <= MAX_PERIOD && p < v.length; p++) {
    let periodic = true
    for (let i = p; i < v.length && periodic; i++) periodic = v[i] === v[i - p]
    if (periodic) return 'periodic'
  }
  return null
}

/** Lexical POSIX normalisation of an absolute path; null when relative, dotted or control-bearing. */
function absPath(p: string): string | null {
  if (!ABS_PATH_RE.test(p)) return null
  const segs = p.split('/').filter(s => s !== '' && s !== '.')
  if (segs.some(s => s === '..')) return null
  return `/${segs.join('/')}`
}
const lexWithin = (child: string, root: string): boolean => root === '/' || child === root || child.startsWith(`${root}/`)
/** Overlap is judged raw AND case / compatibility-folded (case-insensitive or normalising filesystems alias the root). */
const fold = (p: string): string => p.normalize('NFKC').toLowerCase()
const isWithin = (child: string, root: string): boolean => lexWithin(child, root) || lexWithin(fold(child), fold(root))

function escDecode(s: string): string[] {
  const out = [s]
  let cur = s
  for (let i = 0; i < DECODE_ROUNDS; i++) {
    const next = cur.replace(ESC_RE, (m: string, ...g: (string | undefined)[]) => {
      const cp = g[4] !== undefined ? parseInt(g[4], 10) : parseInt((g[0] ?? g[1] ?? g[2] ?? g[3])!, 16)
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : m
    })
    if (next === cur) break
    out.push(next)
    cur = next
  }
  return out
}
/** Every 64-bit window of the sentinel (16 hex) and of the hex of its either-case text (32 hex = 16 sentinel chars). */
const fragments = (v: string): ReadonlySet<string> => {
  const out = new Set<string>()
  for (const [h, n] of [[v, 1], [Buffer.from(v).toString('hex'), 2], [Buffer.from(v.toUpperCase()).toString('hex'), 2]] as const) {
    for (let i = 0; i + FRAGMENT * n <= h.length; i++) out.add(h.slice(i, i + FRAGMENT * n))
  }
  return out
}
function hexCarries(text: string, frags: ReadonlySet<string>): boolean {
  for (const [run] of text.toLowerCase().matchAll(HEX_RUN_RE)) {
    for (let i = 0; i + FRAGMENT <= run.length; i++) {
      if (frags.has(run.slice(i, i + FRAGMENT)) || frags.has(run.slice(i, i + 2 * FRAGMENT))) return true
    }
  }
  return false
}
/** Base64 / base64url of `bytes` at each of the 3 alignments it takes inside a larger blob (JWT / encoded JSON), edges dropped. */
function b64Cores(bytes: Buffer): string[] {
  return [0, 1, 2].flatMap(k => {
    const enc = Buffer.concat([Buffer.alloc(k), bytes]).toString('base64')
    const core = enc.slice(k ? 4 : 0, 4 * Math.floor((k + bytes.length) / 3))
    return [core, core.replace(/\+/g, '-').replace(/\//g, '_')]
  })
}
interface Forms { readonly frags: ReadonlySet<string>; readonly b64: readonly string[] }
const sentinelForms = (v: string): Forms =>
  ({ frags: fragments(v), b64: [v, v.toUpperCase(), Buffer.from(v, 'hex')].flatMap(x => b64Cores(Buffer.from(x))) })
/** Base64 is also matched with whitespace squeezed out (MIME / PEM line wrapping). */
function carries(text: string, forms: Forms): boolean {
  return escDecode(text).some(t => hexCarries(t, forms.frags) || [t, t.replace(/\s+/g, '')].some(x => forms.b64.some(f => x.includes(f))))
}
const headerText = (h: WitnessedWireExchange['requestHeaders']): string =>
  JSON.stringify([...wireHeaderValues(h).values].map(([k, v]) => [k, v]))
const requestCarries = (ex: WitnessedWireExchange, forms: Forms): boolean =>
  carries(ex.path, forms) || carries(headerText(ex.requestHeaders), forms) || carries(ex.requestBody ?? '', forms)
const responseCarries = (ex: WitnessedWireExchange, forms: Forms): boolean =>
  carries(ex.responseBody ?? '', forms) || carries(headerText(ex.responseHeaders), forms)
/** Echo absence is only provable over a fully recorded request: well-formed headers, and a body unless a read method. */
const requestRecorded = (ex: WitnessedWireExchange): boolean =>
  !wireHeaderValues(ex.requestHeaders).malformed && (typeof ex.requestBody === 'string' || isReadMethod(ex.method))
const bodyRecorded = (ex: WitnessedWireExchange): boolean => typeof ex.responseBody === 'string'
  && ex.responseBody.length <= MAX_BODY_CHARS && !wireHeaderValues(ex.responseHeaders).malformed
const binding = (ex: WitnessedWireExchange): string =>
  JSON.stringify([ex.principal.trim(), typeof ex.credentialFingerprint === 'string' ? ex.credentialFingerprint.trim() : ''])

const REASONS: Readonly<Record<FileBoundaryReasonCode, string>> = Object.freeze({
  confirmed: 'host-planted sentinel crossed the file boundary',
  malformed_input: 'input is not an object',
  unknown_mode: 'mode is not a file-boundary mode',
  sentinel_unattested: 'the sentinel is not a host attestation',
  sentinel_kind_mismatch: 'the sentinel kind does not match the mode',
  sentinel_short_or_malformed: 'the sentinel is not >= 256-bit lowercase hex',
  sentinel_predictable: 'the sentinel is patterned / low-entropy',
  sentinel_location_invalid: 'sentinel or root path is not a normalised absolute path',
  sentinel_inside_web_root: 'the sentinel lives inside the served / upload root',
  snapshot_unattested: 'a directory snapshot is not a host attestation',
  snapshot_run_mismatch: 'a snapshot belongs to another run',
  snapshot_dir_mismatch: 'a snapshot lists a directory other than the sentinel directory',
  exchange_unattested: 'an arm is not a sealed host-witnessed exchange',
  origin_mismatch: 'arms target different origins',
  arm_method_mismatch: 'arms use different methods',
  control_surface_mismatch: 'control and variant hit different routes',
  arm_principal_mismatch: 'arms run under different principal / credential bindings',
  chronology_mismatch: 'host sequence order does not match the required chronology',
  sentinel_echoed_in_request: 'an arm request carries the read sentinel',
  response_unrecorded: 'a response body or header set was not recorded (or exceeds the cap)',
  baseline_not_2xx: 'the baseline request did not succeed',
  sentinel_in_baseline: 'the baseline response already carries the sentinel',
  benign_control_tripped_sentinel: 'the benign control also tripped the sentinel',
  variant_not_2xx: 'the variant response is not 2xx',
  sentinel_absent_from_variant: 'the variant response body does not carry the sentinel verbatim',
  variant_identical_to_control: 'the variant request is identical to a control',
  sentinel_dir_not_empty: 'the sentinel directory was not empty before the control',
  no_out_of_root_write: 'no new entry appeared in the sentinel directory after the variant',
  nonce_mismatch: 'no new entry carries the host-minted per-run nonce',
  nonce_in_control_request: 'the benign control carries the nonce, so a late control write could pose as the variant',
  request_unrecorded: 'an arm request body or header set was not fully recorded, so a sentinel echo cannot be excluded',
})

type Evidence = Record<string, unknown>
const verdict = (mode: FileBoundaryMode | null, code: FileBoundaryReasonCode, evidence: Evidence = {}): FileBoundaryVerdict =>
  Object.freeze({
    confirmed: code === 'confirmed', oracleId: 'file_boundary' as const, mode, reasonCode: code,
    rejectedBy: code === 'confirmed' ? null : code,
    reason: code === 'confirmed' ? `File boundary violated (${mode}): ${REASONS[code]}.` : `File boundary not proven: ${REASONS[code]}.`,
    evidence: Object.freeze(evidence),
  })

/** Shared sentinel admission: attestation, kind, strength and out-of-root location. */
function sentinelError(s: unknown, kind: FileBoundarySentinelKind): [FileBoundaryReasonCode, Record<string, unknown>] | null {
  if (!sentinelSealed(s)) return ['sentinel_unattested', {}]
  if (s.kind !== kind) return ['sentinel_kind_mismatch', { kind: s.kind }]
  if (!SENTINEL_RE.test(s.value)) return ['sentinel_short_or_malformed', { length: s.value.length }]
  const weak = sentinelWeakness(s)
  if (weak) return ['sentinel_predictable', { weakness: weak }]
  const at = absPath(s.path), root = absPath(s.webRoot)
  if (at === null || root === null || at === '/') return ['sentinel_location_invalid', {}]
  if (isWithin(at, root) || isWithin(root, at)) return ['sentinel_inside_web_root', {}]
  return null
}

function evaluateRead(i: FileBoundaryReadInput): FileBoundaryVerdict {
  const mode = i.mode, bad = sentinelError(i.sentinel, 'read_secret')
  if (bad) return verdict(mode, bad[0], bad[1])
  const s = i.sentinel, { baseline: b, benignControl: c, variant: v } = i
  const exErr = witnessedExchangesError([[b, 'baseline'], [c, 'benign_control'], [v, 'variant']])
  if (exErr) return verdict(mode, 'exchange_unattested', { detail: exErr })
  if (new Set([s, b, c, v].map(e => normalizeWireOrigin(e.origin))).size !== 1) return verdict(mode, 'origin_mismatch')
  if (b.method !== v.method || c.method !== v.method) return verdict(mode, 'arm_method_mismatch')
  if (binding(b) !== binding(v) || binding(c) !== binding(v)) return verdict(mode, 'arm_principal_mismatch')
  if (!(s.mintedSeq < b.seq && s.mintedSeq < c.seq && b.seq < v.seq && c.seq < v.seq)) return verdict(mode, 'chronology_mismatch')
  const unrecorded = [b, c, v].find(e => !requestRecorded(e))
  if (unrecorded) return verdict(mode, 'request_unrecorded', { seq: unrecorded.seq })
  const forms = sentinelForms(s.value)
  const echo = [b, c, v].find(e => requestCarries(e, forms))
  if (echo) return verdict(mode, 'sentinel_echoed_in_request', { seq: echo.seq })
  if (![b, c, v].every(bodyRecorded)) return verdict(mode, 'response_unrecorded')
  if (exchangeSurface(v) === exchangeSurface(b) || exchangeSurface(v) === exchangeSurface(c)) {
    return verdict(mode, 'variant_identical_to_control')
  }
  if (!exchangeSucceeded(b)) return verdict(mode, 'baseline_not_2xx', { status: b.status })
  if (responseCarries(b, forms)) return verdict(mode, 'sentinel_in_baseline')
  if (responseCarries(c, forms)) return verdict(mode, 'benign_control_tripped_sentinel', { status: c.status })
  if (!exchangeSucceeded(v)) return verdict(mode, 'variant_not_2xx', { status: v.status })
  if (!(v.responseBody as string).includes(s.value)) return verdict(mode, 'sentinel_absent_from_variant')
  return verdict(mode, 'confirmed', { runId: s.runId, baselineSeq: b.seq, controlSeq: c.seq, variantSeq: v.seq, variantStatus: v.status })
}

function evaluateWrite(i: FileBoundaryWriteInput): FileBoundaryVerdict {
  const mode = i.mode, bad = sentinelError(i.sentinel, 'write_nonce')
  if (bad) return verdict(mode, bad[0], bad[1])
  const s = i.sentinel, snaps = [i.snapshotBefore, i.snapshotAfterControl, i.snapshotAfterProbe]
  if (!snaps.every(snapshotSealed)) return verdict(mode, 'snapshot_unattested')
  if (snaps.some(x => x.runId !== s.runId)) return verdict(mode, 'snapshot_run_mismatch')
  const dir = absPath(s.path)
  if (snaps.some(x => absPath(x.dir) !== dir)) return verdict(mode, 'snapshot_dir_mismatch')
  if (snaps.some(x => x.entries.length > MAX_SNAPSHOT_ENTRIES)) return verdict(mode, 'snapshot_unattested', { detail: 'entries_over_cap' })
  const { benignControl: c, variant: v } = i
  const exErr = witnessedExchangesError([[c, 'benign_control'], [v, 'variant']])
  if (exErr) return verdict(mode, 'exchange_unattested', { detail: exErr })
  if (new Set([s, c, v].map(e => normalizeWireOrigin(e.origin))).size !== 1) return verdict(mode, 'origin_mismatch')
  if (c.method !== v.method) return verdict(mode, 'arm_method_mismatch')
  if (exchangePathname(c) !== exchangePathname(v)) return verdict(mode, 'control_surface_mismatch')
  if (binding(c) !== binding(v)) return verdict(mode, 'arm_principal_mismatch')
  const [before, afterCtl, afterProbe] = snaps as [FileBoundaryDirSnapshotSpec, FileBoundaryDirSnapshotSpec, FileBoundaryDirSnapshotSpec]
  const order = [s.mintedSeq, before.seq, c.seq, afterCtl.seq, v.seq, afterProbe.seq]
  if (order.some((n, k) => k > 0 && n <= order[k - 1]!)) return verdict(mode, 'chronology_mismatch')
  if (exchangeSurface(c) === exchangeSurface(v)) return verdict(mode, 'variant_identical_to_control')
  if (!requestRecorded(c)) return verdict(mode, 'request_unrecorded', { seq: c.seq })
  if (requestCarries(c, sentinelForms(s.value))) return verdict(mode, 'nonce_in_control_request')
  if (before.entries.length !== 0) return verdict(mode, 'sentinel_dir_not_empty', { entries: before.entries.length })
  if (afterCtl.entries.length !== 0) return verdict(mode, 'benign_control_tripped_sentinel', { entries: afterCtl.entries.length })
  if (afterProbe.entries.length === 0) return verdict(mode, 'no_out_of_root_write')
  const want = sha256(s.value)
  const hit = afterProbe.entries.find(e => SHA256_HEX_RE.test(e.contentSha256) && e.contentSha256 === want)
  if (!hit) return verdict(mode, 'nonce_mismatch', { entries: afterProbe.entries.length })
  return verdict(mode, 'confirmed', {
    runId: s.runId, controlSeq: c.seq, variantSeq: v.seq, variantStatus: v.status, newEntries: afterProbe.entries.length,
  })
}

/** File-boundary verdict over a host-planted sentinel and control-vs-variant arms. */
export function evaluateFileBoundaryOracle(input: FileBoundaryInput): FileBoundaryVerdict {
  if (input === null || typeof input !== 'object') return verdict(null, 'malformed_input')
  if (typeof input.mode !== 'string' || !MODES.has(input.mode)) return verdict(null, 'unknown_mode')
  return input.mode === 'out_of_root_read' ? evaluateRead(input) : evaluateWrite(input as FileBoundaryWriteInput)
}

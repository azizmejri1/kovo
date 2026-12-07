/**
 * Host-side shallow props projection of Next.js App Router RSC page Flight streams (pure, sync, zero I/O).
 *
 * A `GET` with `RSC: 1` answers `text/x-component` rows whose component props sit inside React element tuples
 * `["$", <tag>, <key>, <props>]`, frequently nested past the depth / size limits of downstream JSON consumers. This
 * module walks the stream once and flattens every component props object into a shallow `rscProps` array, so record
 * fields (ids, labels, foreign-key ids) land at depth 2-5. Values are never invented: each emitted object is a copy
 * of the stream's own props with nested element tuples omitted (after their own props were collected). The element
 * nesting itself is kept as `rscChildren` links (parent props -> nearest collected descendant props) so a consumer can
 * scope an entity element's own id together with the record fields its descendant elements render.
 *
 * Fail-closed (returns `undefined`):
 *   - silently (no telemetry) for a non-`text/x-component` media type, malformed / truncated row framing, a Flight
 *     error row (`E`), a React / Next.js wire digest sentinel (`NEXT_REDIRECT;` / `NEXT_HTTP_ERROR_FALLBACK;`)
 *     anywhere in the body, duplicate value-row ids, a reference cycle, or a Server Action root envelope (`$@` ref) in
 *     row `0` (action results belong to the authoritative `classifyNextActionResponse` / `decodeNextFlightPayload`
 *     codec in `core/http/next-flight.ts`, never to this projection);
 *   - with `verify.witness_replay.rsc_flight_projection_truncated` when any `RSC_FLIGHT_PROJECTION_BUDGETS` cap is
 *     exceeded: body UTF-8 bytes (`Buffer.byteLength`), framed rows, element nesting depth, collected props objects,
 *     or reference-expansion node visits (bounded by `maxBodyBytes`). Container recursion depth (arrays / objects /
 *     row hops) is bounded by `maxRows` so a hostile deeply nested row can never exhaust the stack.
 *
 * Id-less React hint / timing rows (`:H...` preload hints, `:N...` dev timing) carry no value data and are skipped, in
 * parity with `readFlightRows` in `core/http/next-flight.ts`; any other id-less row is malformed framing.
 *
 * References: `"$<hex>"` / `"$@<hex>"` resolve to the named value row (memoized, so a shared row is copied and its
 * props collected once); a dangling reference stays as its literal string. `"$$..."` unescapes to a literal `$...`
 * string, `"$undefined"` is dropped, and every other `$`-prefixed sentinel (`$L1` lazy, `$S...` symbol, `$D...`
 * date, ...) is left verbatim.
 *
 * Canary-guided retention (`opts.anchors`: host-minted canaries / target entity ids): a deep App Router page whose
 * props count exceeds `maxCollectedProps` is scanned up to `maxAnchorScanProps`, then projected to ONLY the subtrees
 * carrying an anchor (anchor props + ancestor chain first, then descendants), capped at `maxCollectedProps`, so the
 * target record is never silently dropped behind unrelated layout props. Every such retention reports
 * `verify.witness_replay.rsc_flight_projection_anchor_retained` (unanchored props were cut, never silently). Without an
 * anchor-bearing subtree the projection still fails closed with the truncation counter.
 */
import { RSC_FLIGHT_PROJECTION_BUDGETS } from '../../run-safety-budgets.ts'

export type RscFlightProjectionCounter =
  | 'verify.witness_replay.rsc_flight_projection_truncated'
  | 'verify.witness_replay.rsc_flight_projection_anchor_retained'
export interface RscFlightProjection {
  readonly rscProps: readonly Record<string, unknown>[]
  /**
   * Element nesting of `rscProps`: each collected props object -> the props objects of its nearest collected
   * descendant elements (children-only structural wrappers are transparent). Same object references as `rscProps`.
   */
  readonly rscChildren: ReadonlyMap<Record<string, unknown>, readonly Record<string, unknown>[]>
}
export interface RscFlightProjectionOptions {
  /** Host-minted canaries / target entity ids whose carrying subtrees are always retained (canary-guided). */
  readonly anchors?: readonly string[]
}
type PropsRec = Record<string, unknown>
/** Shorter anchors (enum-like values) would match by coincidence and never guide retention. */
const MIN_ANCHOR_CHARS = 4

const TRUNCATED_COUNTER: RscFlightProjectionCounter =
  'verify.witness_replay.rsc_flight_projection_truncated'
const ANCHOR_RETAINED_COUNTER: RscFlightProjectionCounter =
  'verify.witness_replay.rsc_flight_projection_anchor_retained'
const FLIGHT_MEDIA_TYPE = 'text/x-component'
/** Row id is 1-8 hex digits; an empty id is a React id-less hint / timing row (`:HL[...]`, `:N<ms>`). */
const ROW_HEAD_RE = /^([0-9a-fA-F]{0,8}):/
/** Length-prefixed rows: `T` text plus React's binary typed-array / byte-stream tags (`<id>:<tag><hexlen>,<bytes>`). */
const LEN_ROW_RE = /^([TAOoUSsLlGgMmVb])([0-9a-fA-F]{1,8}),/
const JSON_START_RE = /^[[{"\-0-9tfn]/
const SKIPPED_TAG_RE = /^[A-Z]/
const REF_RE = /^\$@?([0-9a-fA-F]{1,8})$/
const REDIRECT_DIGEST = 'NEXT_REDIRECT;'
const HTTP_FALLBACK_DIGEST = 'NEXT_HTTP_ERROR_FALLBACK;'
const NEWLINE = 0x0a
const OMIT = Symbol('rsc-omit')

class ProjectionTruncated extends Error {}
class ProjectionRejected extends Error {}

type Json = null | boolean | number | string | Json[] | { [key: string]: Json }

function mediaType(headers: Readonly<Record<string, string>> | null | undefined): string {
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (k.trim().toLowerCase() === 'content-type' && typeof v === 'string') {
      return (v.split(';')[0] ?? '').trim().toLowerCase()
    }
  }
  return ''
}

function isPlainObject(v: unknown): v is Record<string, Json> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function isRootActionEnvelope(row0: Json | undefined): boolean {
  if (Array.isArray(row0))
    return typeof row0[0] === 'string' && row0[0].startsWith('$@') && REF_RE.test(row0[0])
  if (!isPlainObject(row0) || !Object.hasOwn(row0, 'a')) return false
  const a = row0.a
  return typeof a === 'string' && a.startsWith('$@') && REF_RE.test(a)
}

/** Strict Flight framing cursor: value rows (JSON / `T` text) keyed by lowercase hex id, in stream order. */
function parseRows(buf: Buffer): Map<string, Json> {
  const rows = new Map<string, Json>()
  const { maxRows } = RSC_FLIGHT_PROJECTION_BUDGETS
  let pos = 0
  let rowCount = 0
  while (pos < buf.length) {
    if (++rowCount > maxRows) throw new ProjectionTruncated()
    const peek = buf.toString('latin1', pos, Math.min(pos + 32, buf.length))
    const head = ROW_HEAD_RE.exec(peek)
    if (!head) throw new ProjectionRejected()
    const id = head[1]!.toLowerCase()
    pos += head[0].length
    if (id === '') {
      pos = skipIdlessRow(buf, pos)
      continue
    }
    const lenRow = LEN_ROW_RE.exec(buf.toString('latin1', pos, Math.min(pos + 16, buf.length)))
    if (lenRow) {
      const start = pos + lenRow[0].length
      const end = start + Number.parseInt(lenRow[2]!, 16)
      if (end > buf.length) throw new ProjectionRejected()
      if (lenRow[1] === 'T') setRow(rows, id, buf.toString('utf8', start, end))
      pos = end < buf.length && buf[end] === NEWLINE ? end + 1 : end
      continue
    }
    const nl = buf.indexOf(NEWLINE, pos)
    const lineEnd = nl < 0 ? buf.length : nl
    const payload = buf.toString('utf8', pos, lineEnd)
    pos = lineEnd + 1
    if (JSON_START_RE.test(payload)) {
      let value: Json
      try {
        value = JSON.parse(payload) as Json
      } catch {
        throw new ProjectionRejected()
      }
      setRow(rows, id, value)
    } else if (
      payload.startsWith('E') ||
      payload.startsWith('T') ||
      !SKIPPED_TAG_RE.test(payload)
    ) {
      throw new ProjectionRejected()
    }
  }
  return rows
}

/**
 * Id-less rows (React `emitHint` `:H<code>[...]` preload hints, dev `:N<timestamp>` timing rows) carry no value-row
 * data, so they are skipped like `readFlightRows` in `core/http/next-flight.ts`. Only a newline-framed uppercase tag
 * row is tolerated: an id-less JSON / text / length-prefixed / `E` error row stays malformed and fails closed.
 */
function skipIdlessRow(buf: Buffer, pos: number): number {
  const nl = buf.indexOf(NEWLINE, pos)
  const lineEnd = nl < 0 ? buf.length : nl
  const payload = buf.toString('utf8', pos, lineEnd)
  if (!SKIPPED_TAG_RE.test(payload) || payload.startsWith('E') || payload.startsWith('T')) {
    throw new ProjectionRejected()
  }
  return lineEnd + 1
}

function setRow(rows: Map<string, Json>, id: string, value: Json): void {
  if (rows.has(id)) throw new ProjectionRejected()
  rows.set(id, value)
}

function isElementTuple(v: Json[]): boolean {
  return v.length === 4 && v[0] === '$'
}

class PropsCollector {
  readonly rscProps: Record<string, unknown>[] = []
  readonly rscChildren = new Map<Record<string, unknown>, Record<string, unknown>[]>()
  /** Open element / row scopes: each collects the props objects of its nearest collected descendant elements. */
  private readonly frames: Record<string, unknown>[][] = []
  /** Top-level collected elements of each resolved row, re-linked into every later referencing scope. */
  private readonly rowKids = new Map<string, Record<string, unknown>[]>()
  private readonly memo = new Map<string, unknown>()
  private readonly inProgress = new Set<string>()
  private visits = 0
  private readonly rows: Map<string, Json>
  private readonly limit: number

  constructor(rows: Map<string, Json>, limit: number) {
    this.rows = rows
    this.limit = limit
  }

  resolveRow(id: string, elemDepth: number, nest: number): unknown {
    if (this.memo.has(id)) {
      this.link(this.rowKids.get(id) ?? [])
      return this.memo.get(id)
    }
    if (this.inProgress.has(id)) throw new ProjectionRejected()
    this.inProgress.add(id)
    this.frames.push([])
    const out = this.copy(this.rows.get(id)!, elemDepth, nest + 1)
    const kids = this.frames.pop()!
    this.inProgress.delete(id)
    this.memo.set(id, out)
    this.rowKids.set(id, kids)
    this.link(kids)
    return out
  }

  /** Links `kids` into the innermost open scope (no-op at top level). */
  private link(kids: readonly Record<string, unknown>[]): void {
    const top = this.frames.at(-1)
    if (top) for (const k of kids) if (!top.includes(k)) top.push(k)
  }

  /** Copies `v` with refs resolved; element tuples collect their props and come back as `OMIT`. */
  copy(v: Json, elemDepth: number, nest: number): unknown {
    if (++this.visits > RSC_FLIGHT_PROJECTION_BUDGETS.maxBodyBytes) throw new ProjectionTruncated()
    if (nest > RSC_FLIGHT_PROJECTION_BUDGETS.maxRows) throw new ProjectionTruncated()
    if (typeof v === 'string') return this.copyString(v, elemDepth, nest)
    if (Array.isArray(v)) {
      if (isElementTuple(v)) return this.element(v, elemDepth + 1, nest)
      const out: unknown[] = []
      let omitted = false
      for (const item of v) {
        const c = this.copy(item, elemDepth, nest + 1)
        if (c === OMIT) omitted = true
        else if (c !== undefined) out.push(c)
      }
      // A children list made only of element tuples is pure structure, not record data.
      return omitted && out.length === 0 ? OMIT : out
    }
    if (isPlainObject(v)) return this.copyObject(v, elemDepth, nest)
    return v
  }

  private copyString(v: string, elemDepth: number, nest: number): unknown {
    if (!v.startsWith('$')) return v
    if (v.startsWith('$$')) return v.slice(1)
    if (v === '$undefined') return undefined
    const ref = REF_RE.exec(v)
    if (!ref) return v
    const id = ref[1]!.toLowerCase()
    return this.rows.has(id) ? this.resolveRow(id, elemDepth, nest) : v
  }

  private copyObject(
    v: Record<string, Json>,
    elemDepth: number,
    nest: number,
  ): Record<string, unknown> {
    const out: Record<string, unknown> = {}
    for (const [k, child] of Object.entries(v)) {
      const c = this.copy(child, elemDepth, nest + 1)
      if (c !== OMIT && c !== undefined)
        Object.defineProperty(out, k, { value: c, enumerable: true, writable: true })
    }
    return out
  }

  private element(tuple: Json[], elemDepth: number, nest: number): typeof OMIT {
    if (elemDepth > RSC_FLIGHT_PROJECTION_BUDGETS.maxPropsDepth) throw new ProjectionTruncated()
    let props: unknown = tuple[3]
    this.frames.push([])
    if (typeof props === 'string') props = this.copyString(props, elemDepth, nest)
    else if (isPlainObject(props)) props = this.copyObject(props, elemDepth, nest)
    const kids = this.frames.pop()!
    const copied = isPlainObject(props as Json) ? (props as Record<string, unknown>) : null
    // Structural wrappers (no props of their own) pass their descendants up to the enclosing element.
    if (!copied || Object.keys(copied).length === 0) {
      this.link(kids)
      return OMIT
    }
    this.link([copied])
    if (this.rscProps.includes(copied)) return OMIT
    if (this.rscProps.length >= this.limit) throw new ProjectionTruncated()
    this.rscProps.push(copied)
    if (kids.length > 0) this.rscChildren.set(copied, kids)
    return OMIT
  }
}

/** Bounded walk: true when any string / number leaf of `v` contains an anchor token. */
function carriesAnchor(v: unknown, tokens: readonly string[], budget: { n: number }): boolean {
  if (--budget.n < 0) throw new ProjectionTruncated()
  if (typeof v === 'string' || typeof v === 'number') {
    const text = String(v)
    return tokens.some(t => text.includes(t))
  }
  if (Array.isArray(v)) return v.some(item => carriesAnchor(item, tokens, budget))
  if (typeof v === 'object' && v !== null)
    return Object.values(v).some(item => carriesAnchor(item, tokens, budget))
  return false
}

/**
 * Keeps only anchor-bearing subtrees of an over-cap projection: every anchor props object with its ancestor chain
 * first (so the target record always survives), then their descendants breadth-first, all capped at
 * `maxCollectedProps`. `undefined` when no props object carries an anchor.
 */
function retainAnchoredSubtrees(
  p: RscFlightProjection,
  anchors: readonly string[],
): RscFlightProjection | undefined {
  const tokens = [...new Set(anchors.map(a => a.trim()).filter(a => a.length >= MIN_ANCHOR_CHARS))]
  if (tokens.length === 0) return undefined
  const { maxCollectedProps, maxAnchorScanValues } = RSC_FLIGHT_PROJECTION_BUDGETS
  const budget = { n: maxAnchorScanValues }
  const parent = new Map<PropsRec, PropsRec>()
  for (const [par, kids] of p.rscChildren)
    for (const k of kids) if (!parent.has(k)) parent.set(k, par)
  const anchored = p.rscProps.filter(r => carriesAnchor(r, tokens, budget))
  const keep = new Set<PropsRec>()
  for (const r of anchored) {
    for (let a: PropsRec | undefined = r; a && !keep.has(a); a = parent.get(a)) {
      if (keep.size >= maxCollectedProps) break
      keep.add(a)
    }
  }
  const queue = anchored.flatMap(r => p.rscChildren.get(r) ?? [])
  for (let k = queue.shift(); k && keep.size < maxCollectedProps; k = queue.shift()) {
    if (keep.has(k)) continue
    keep.add(k)
    queue.push(...(p.rscChildren.get(k) ?? []))
  }
  if (keep.size === 0) return undefined
  const rscChildren = new Map<PropsRec, PropsRec[]>()
  for (const [par, kids] of p.rscChildren) {
    const kept = keep.has(par) ? kids.filter(k => keep.has(k)) : []
    if (kept.length > 0) rscChildren.set(par, kept)
  }
  return { rscProps: p.rscProps.filter(r => keep.has(r)), rscChildren }
}

/**
 * Flattens every component props object of a `text/x-component` RSC page Flight stream into `rscProps`.
 * `undefined` when the response is not an RSC page stream, is malformed, carries a Flight `E` error row or a
 * `NEXT_REDIRECT;` / `NEXT_HTTP_ERROR_FALLBACK;` digest, is a Server Action result, carries no props, or exceeds a projection budget (the latter also reports `onTruncated`).
 */
export function projectRscFlightProps(
  headers: Readonly<Record<string, string>> | null | undefined,
  body: string | null | undefined,
  onTruncated?: (counter: RscFlightProjectionCounter) => void,
  opts: RscFlightProjectionOptions = {},
): RscFlightProjection | undefined {
  if (mediaType(headers) !== FLIGHT_MEDIA_TYPE || typeof body !== 'string' || body.length === 0)
    return undefined
  try {
    if (Buffer.byteLength(body, 'utf8') > RSC_FLIGHT_PROJECTION_BUDGETS.maxBodyBytes)
      throw new ProjectionTruncated()
    if (body.includes(REDIRECT_DIGEST) || body.includes(HTTP_FALLBACK_DIGEST)) return undefined
    const rows = parseRows(Buffer.from(body, 'utf8'))
    if (isRootActionEnvelope(rows.get('0'))) return undefined
    const { maxCollectedProps, maxAnchorScanProps } = RSC_FLIGHT_PROJECTION_BUDGETS
    const guided = (opts.anchors ?? []).length > 0
    const collector = new PropsCollector(rows, guided ? maxAnchorScanProps : maxCollectedProps)
    for (const id of rows.keys()) collector.resolveRow(id, 0, 0)
    if (collector.rscProps.length === 0) return undefined
    const all = { rscProps: collector.rscProps, rscChildren: collector.rscChildren }
    if (all.rscProps.length <= maxCollectedProps) return all
    const kept = retainAnchoredSubtrees(all, opts.anchors ?? [])
    if (!kept) throw new ProjectionTruncated()
    onTruncated?.(ANCHOR_RETAINED_COUNTER) // unanchored props past `maxCollectedProps` were cut
    return kept
  } catch (err) {
    if (err instanceof ProjectionTruncated) {
      onTruncated?.(TRUNCATED_COUNTER)
      return undefined
    }
    if (err instanceof ProjectionRejected) return undefined
    throw err
  }
}

/**
 * Host-side shallow props projection of Next.js App Router RSC page Flight streams (pure, sync, zero I/O).
 *
 * A `GET` with `RSC: 1` answers `text/x-component` rows whose component props sit inside React element tuples
 * `["$", <tag>, <key>, <props>]`, frequently nested past the depth / size limits of downstream JSON consumers. This
 * module walks the stream once and flattens every component props object into a shallow `rscProps` array, so record
 * fields (ids, labels, foreign-key ids) land at depth 2-5. Values are never invented: each emitted object is a copy
 * of the stream's own props with nested element tuples omitted (after their own props were collected).
 *
 * Fail-closed (returns `undefined`):
 *   - silently (no telemetry) for a non-`text/x-component` media type, malformed / truncated row framing, an error
 *     row (`E`), a `NEXT_REDIRECT;` / `NEXT_HTTP_ERROR_FALLBACK;` digest anywhere in the body, any JSON object
 *     carrying an error / denial envelope key, duplicate value-row ids, a reference cycle, or a Server Action root
 *     envelope in row `0` (action results are flat JSON handled elsewhere);
 *   - with `verify.witness_replay.rsc_flight_projection_truncated` when any `RSC_FLIGHT_PROJECTION_BUDGETS` cap is
 *     exceeded: body UTF-8 bytes (`Buffer.byteLength`), framed rows, element nesting depth, collected props objects,
 *     or reference-expansion node visits (bounded by `maxBodyBytes`). Container recursion depth (arrays / objects /
 *     row hops) is bounded by `maxRows` so a hostile deeply nested row can never exhaust the stack.
 *
 * References: `"$<hex>"` / `"$@<hex>"` resolve to the named value row (memoized, so a shared row is copied and its
 * props collected once); a dangling reference stays as its literal string. `"$$..."` unescapes to a literal `$...`
 * string, `"$undefined"` is dropped, and every other `$`-prefixed sentinel (`$L1` lazy, `$S...` symbol, `$D...`
 * date, ...) is left verbatim.
 */
import { RSC_FLIGHT_PROJECTION_BUDGETS } from '../../run-safety-budgets.ts'

export type RscFlightProjectionCounter = 'verify.witness_replay.rsc_flight_projection_truncated'
export interface RscFlightProjection {
  readonly rscProps: readonly Record<string, unknown>[]
}

const TRUNCATED_COUNTER: RscFlightProjectionCounter =
  'verify.witness_replay.rsc_flight_projection_truncated'
const FLIGHT_MEDIA_TYPE = 'text/x-component'
const ROW_HEAD_RE = /^([0-9a-fA-F]{1,8}):/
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

function truthyKey(o: Record<string, Json>, key: string): boolean {
  return Object.hasOwn(o, key) && Boolean(o[key])
}

/** Error / denial envelope keys, checked one by one (structural envelope shape, not a vocabulary matcher). */
function isDenialEnvelope(o: Record<string, Json>): boolean {
  if (truthyKey(o, 'serverError')) return true
  if (truthyKey(o, 'validationErrors')) return true
  if (truthyKey(o, 'fieldErrors')) return true
  if (truthyKey(o, 'formErrors')) return true
  if (o.ok === false && Object.hasOwn(o, 'ok')) return true
  if (o.success === false && Object.hasOwn(o, 'success')) return true
  if (o.unauthorized === true && Object.hasOwn(o, 'unauthorized')) return true
  return o.forbidden === true && Object.hasOwn(o, 'forbidden')
}

/** Iterative (stack-safe) scan of one parsed row; node count is bounded by the already-capped body size. */
function containsDenialEnvelope(root: Json): boolean {
  const stack: Json[] = [root]
  while (stack.length > 0) {
    const v = stack.pop()!
    if (Array.isArray(v)) stack.push(...v)
    else if (isPlainObject(v)) {
      if (isDenialEnvelope(v)) return true
      for (const child of Object.values(v)) stack.push(child)
    }
  }
  return false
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
      if (containsDenialEnvelope(value)) throw new ProjectionRejected()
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

function setRow(rows: Map<string, Json>, id: string, value: Json): void {
  if (rows.has(id)) throw new ProjectionRejected()
  rows.set(id, value)
}

function isElementTuple(v: Json[]): boolean {
  return v.length === 4 && v[0] === '$'
}

class PropsCollector {
  readonly rscProps: Record<string, unknown>[] = []
  private readonly memo = new Map<string, unknown>()
  private readonly inProgress = new Set<string>()
  private visits = 0
  private readonly rows: Map<string, Json>

  constructor(rows: Map<string, Json>) {
    this.rows = rows
  }

  resolveRow(id: string, elemDepth: number, nest: number): unknown {
    if (this.memo.has(id)) return this.memo.get(id)
    if (this.inProgress.has(id)) throw new ProjectionRejected()
    this.inProgress.add(id)
    const out = this.copy(this.rows.get(id)!, elemDepth, nest + 1)
    this.inProgress.delete(id)
    this.memo.set(id, out)
    return out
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
    if (typeof props === 'string') props = this.copyString(props, elemDepth, nest)
    else if (isPlainObject(props)) props = this.copyObject(props, elemDepth, nest)
    if (!isPlainObject(props as Json)) return OMIT
    const copied = props as Record<string, unknown>
    if (Object.keys(copied).length === 0) return OMIT
    if (this.rscProps.includes(copied)) return OMIT
    if (this.rscProps.length >= RSC_FLIGHT_PROJECTION_BUDGETS.maxCollectedProps)
      throw new ProjectionTruncated()
    this.rscProps.push(copied)
    return OMIT
  }
}

/**
 * Flattens every component props object of a `text/x-component` RSC page Flight stream into `rscProps`.
 * `undefined` when the response is not an RSC page stream, is malformed / an error / a denial / a redirect, is a
 * Server Action result, carries no props, or exceeds a projection budget (the latter also reports `onTruncated`).
 */
export function projectRscFlightProps(
  headers: Readonly<Record<string, string>> | null | undefined,
  body: string | null | undefined,
  onTruncated?: (counter: RscFlightProjectionCounter) => void,
): RscFlightProjection | undefined {
  if (mediaType(headers) !== FLIGHT_MEDIA_TYPE || typeof body !== 'string' || body.length === 0)
    return undefined
  try {
    if (Buffer.byteLength(body, 'utf8') > RSC_FLIGHT_PROJECTION_BUDGETS.maxBodyBytes)
      throw new ProjectionTruncated()
    if (body.includes(REDIRECT_DIGEST) || body.includes(HTTP_FALLBACK_DIGEST)) return undefined
    const rows = parseRows(Buffer.from(body, 'utf8'))
    if (isRootActionEnvelope(rows.get('0'))) return undefined
    const collector = new PropsCollector(rows)
    for (const id of rows.keys()) collector.resolveRow(id, 0, 0)
    return collector.rscProps.length > 0 ? { rscProps: collector.rscProps } : undefined
  } catch (err) {
    if (err instanceof ProjectionTruncated) {
      onTruncated?.(TRUNCATED_COUNTER)
      return undefined
    }
    if (err instanceof ProjectionRejected) return undefined
    throw err
  }
}

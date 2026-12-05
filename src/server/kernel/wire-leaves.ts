/**
 * Canonical protocol-agnostic wire-leaf codec (Council 23 Move 2; R3-05 confirmation kernel).
 *
 * `extractWireLeaves()` flattens one HTTP message into deterministic scalar leaves with canonical paths: JSON
 * `json:$.a[0].b` / `json:$["odd key"]`, Next.js Flight rows `flight:<row>:$.a` (length-prefixed `T` rows `flight:<row>:$`),
 * form `form:<name>`, multipart text parts `multipart:<name>`, XML/SVG `xml:/root/child[/@attr]`, SSE `sse:<n>:$...` /
 * `sse:<n>:event` / `sse:<n>:id`, headers `hdr:<lower-name>`, `Set-Cookie` `cookie:<name>`. A missing / generic / wrong
 * `Content-Type` falls back to structural sniffing. Paths may repeat: consumers needing one value MUST fail closed.
 *
 * Invariants: pure, synchronous, zero I/O, no semantic vocabulary; XML never resolves DTDs / external entities. Every
 * recursion / size dimension has a physical ceiling that sets `truncated` (never a prefix posing as the whole message),
 * so absence claims MUST fail closed on it. The second half holds the Plane-1 witnessed-exchange views of the oracles.
 */
import { createHash } from 'node:crypto'
import { decodeProtocolRequest } from '../protocol/operation-ir.ts'
import { isHttp2xx, isHttpAuthDenied } from './fact-graph/predicates.ts'
import { isHostVerifiedExchangeWitness, type HostVerifiedExchangeWitness } from './oracles/sca-corroborated-cve.ts'

export type WireLeafFormat = 'json' | 'flight' | 'form' | 'multipart' | 'xml' | 'sse' | 'hdr' | 'cookie'
export type WireBodyFormat = Exclude<WireLeafFormat, 'hdr' | 'cookie'>
export type WireLeafKind = 'string' | 'number' | 'boolean'
export interface WireLeaf {
  /** Canonical path (`<format>:<locator>`). */
  readonly path: string
  readonly format: WireLeafFormat
  /** Nearest object key / field / element / header name (`''` at a keyless root). */
  readonly key: string
  readonly kind: WireLeafKind
  /** `String(raw)`, untrimmed. */
  readonly value: string
}
export type WireHeaderValue = string | readonly string[] | null | undefined
export type WireHeadersLike = Readonly<Record<string, WireHeaderValue>>
export interface WireLeafInput {
  readonly body?: string | null
  /** Overrides the `content-type` header when supplied. */
  readonly contentType?: string | null
  /** Header map emitted as `hdr:` / `cookie:` leaves. */
  readonly headers?: WireHeadersLike | null
  /** Pre-parsed JSON body; when defined it replaces body decoding. */
  readonly json?: unknown
}
export interface WireLeafExtraction {
  readonly leaves: readonly WireLeaf[]
  readonly bodyFormat: WireBodyFormat | 'none' | 'opaque'
  /** A physical ceiling was hit or the stream was cut: callers MUST fail closed. */
  readonly truncated: boolean
}

// kovo-cap: physical:WIRE_BODY_CHARS — never decode more than 1 MiB of body text (a clipped prefix is never decoded).
export const MAX_WIRE_BODY_CHARS = 1_048_576
// kovo-cap: physical:WIRE_DEPTH — recursion ceiling for every nested format (JSON / Flight / SSE data / XML).
const MAX_WIRE_DEPTH = 32
// kovo-cap: physical:WIRE_LEAVES — total leaves per message (headers + body) before `truncated`.
export const MAX_WIRE_LEAVES = 4096
// kovo-cap: physical:WIRE_HEADER_VALUES — values per header name before `truncated`.
const MAX_WIRE_HEADER_VALUES = 64

const IDENT_KEY_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9a-z-]+$/
const FLIGHT_ROW_HEAD_RE = /^([0-9a-f]{1,8}):/i
const FLIGHT_LEN_ROW_RE = /^([0-9a-fA-F]{1,8}):([TAOoUSsLlGgMmVb])([0-9a-fA-F]{1,8}),/
const SSE_FIELDS: ReadonlySet<string> = new Set(['data', 'event', 'id', 'retry'])
const XML_NAME_START_RE = /^[A-Za-z_:]/
const XML_SPACE_RE = /\s/
const DECIMAL_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?$/

const jsonSeg = (key: string): string => (IDENT_KEY_RE.test(key) ? `.${key}` : `[${JSON.stringify(key)}]`)

// --- Bounded JSON leaf walk ----------------------------------------------------------------------------------------

export interface JsonLeafWalkOptions {
  /** Node depth (root = 0) above which a node overflows (<= `MAX_WIRE_DEPTH`). */
  readonly maxDepth?: number
  /** Visiting a node once this many leaves were emitted overflows (<= `MAX_WIRE_LEAVES`). */
  readonly maxLeaves?: number
  /** Longer arrays overflow (`truncate` visits the first `maxArrayItems`). */
  readonly maxArrayItems?: number
  /** `fail` aborts on the first overflow (`ok: false`); `truncate` (default) skips the excess. */
  readonly onOverflow?: 'truncate' | 'fail'
  readonly sortKeys?: boolean
  readonly skipKey?: (key: string) => boolean
  /** Per candidate leaf in visit order; rejected leaves are neither emitted nor counted. */
  readonly admit?: (leaf: WireLeaf) => boolean
  /** Canonical path prefix before `$` (default `json:`). */
  readonly prefix?: string
  readonly format?: WireLeafFormat
}
export interface JsonLeafWalk { readonly ok: boolean; readonly truncated: boolean; readonly leaves: readonly WireLeaf[] }

const clampInt = (v: number | undefined, dflt: number, max: number): number =>
  v === undefined || !Number.isFinite(v) ? dflt : Math.max(0, Math.min(Math.floor(v), max))

/** Deterministic bounded scalar-leaf walk of an already-parsed JSON value (`null` / `undefined` never emit). */
export function walkJsonLeaves(root: unknown, opts: JsonLeafWalkOptions = {}): JsonLeafWalk {
  const maxDepth = clampInt(opts.maxDepth, MAX_WIRE_DEPTH, MAX_WIRE_DEPTH)
  const maxLeaves = clampInt(opts.maxLeaves, MAX_WIRE_LEAVES, MAX_WIRE_LEAVES)
  const maxArray = clampInt(opts.maxArrayItems, MAX_WIRE_LEAVES, MAX_WIRE_LEAVES)
  const fail = opts.onOverflow === 'fail', format = opts.format ?? 'json', prefix = opts.prefix ?? 'json:'
  const leaves: WireLeaf[] = []
  let truncated = false, aborted = false
  const overflow = (): void => { truncated = true; if (fail) aborted = true }
  const visit = (node: unknown, depth: number, path: string, key: string): void => {
    if (aborted) return
    if (depth > maxDepth || leaves.length >= maxLeaves) return overflow()
    if (node === null || node === undefined) return
    const t = typeof node
    if (t === 'string' || t === 'number' || t === 'boolean') {
      const leaf: WireLeaf = { path: prefix + path, format, key, kind: t as WireLeafKind, value: String(node) }
      if (!opts.admit || opts.admit(leaf)) leaves.push(leaf)
      return
    }
    if (Array.isArray(node)) {
      if (node.length > maxArray) overflow()
      const n = Math.min(node.length, maxArray)
      for (let i = 0; i < n && !aborted; i++) visit(node[i], depth + 1, `${path}[${i}]`, key)
      return
    }
    if (t !== 'object') return fail ? overflow() : undefined
    const keys = Object.keys(node as object)
    if (opts.sortKeys) keys.sort()
    for (const k of keys) {
      if (aborted) return
      if (opts.skipKey?.(k)) continue
      visit((node as Record<string, unknown>)[k], depth + 1, path + jsonSeg(k), k)
    }
  }
  try {
    visit(root, 0, '$', '')
  } catch {
    // Exotic getters / proxies: report a fail-closed overflow rather than a partial leaf set.
    return { ok: false, truncated: true, leaves }
  }
  return { ok: !aborted, truncated, leaves }
}

// --- Leaf sink & body decoders --------------------------------------------------------------------------------------

interface Sink { readonly leaves: WireLeaf[]; truncated: boolean; readonly cap: number }
const newSink = (cap: number): Sink => ({ leaves: [], truncated: false, cap })
function push(s: Sink, leaf: WireLeaf): boolean {
  if (s.leaves.length >= s.cap) { s.truncated = true; return false }
  s.leaves.push(leaf)
  return true
}
const room = (s: Sink): number => Math.max(0, s.cap - s.leaves.length)
function walkInto(s: Sink, root: unknown, prefix: string, format: WireLeafFormat): void {
  const w = walkJsonLeaves(root, { prefix, format, maxLeaves: room(s) })
  for (const l of w.leaves) push(s, l)
  if (w.truncated) s.truncated = true
}
const looksJson = (t: string): boolean => {
  const c = t[0]
  return c === '{' || c === '[' || c === '"' || c === '-' || (c !== undefined && c >= '0' && c <= '9') || t === 'true' || t === 'false' || t === 'null'
}
function parseJson(text: string): { ok: true; value: unknown } | { ok: false } {
  try { return { ok: true, value: JSON.parse(text) as unknown } } catch { return { ok: false } }
}
const stringLeaf = (path: string, format: WireLeafFormat, key: string, value: string): WireLeaf =>
  ({ path, format, key, kind: 'string', value })

type Decoder = (body: string, sink: Sink, boundary: string | null) => boolean

const decodeJson: Decoder = (body, sink) => {
  const t = body.trim()
  if (!t || !looksJson(t)) return false
  const p = parseJson(t)
  if (!p.ok) return false
  walkInto(sink, p.value, 'json:', 'json')
  return true
}

/** Char index after exactly `bytes` UTF-8 bytes of `s[start..]` (lone surrogates = 3 bytes); `-1` if short. */
function utf8ByteEnd(s: string, start: number, bytes: number): number {
  let i = start, b = 0
  while (b < bytes && i < s.length) {
    const cp = s.codePointAt(i)!
    b += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp <= 0xffff ? 3 : 4
    i += cp > 0xffff ? 2 : 1
  }
  return b === bytes ? i : -1
}

/** Flight cursor reader: length-prefixed rows consume exact bytes; every other non-empty line must be a row. */
const decodeFlight: Decoder = (body, sink) => {
  let p = 0, decoded = 0
  while (p < body.length) {
    const nl = body.indexOf('\n', p)
    const rawLine = body.slice(p, nl < 0 ? body.length : nl)
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine
    const lenRow = FLIGHT_LEN_ROW_RE.exec(line)
    if (lenRow) {
      const start = p + lenRow[0].length
      const end = utf8ByteEnd(body, start, Number.parseInt(lenRow[3]!, 16))
      if (end < 0) { sink.truncated = true; return decoded > 0 }
      if (lenRow[2] === 'T') { push(sink, stringLeaf(`flight:${lenRow[1]!.toLowerCase()}:$`, 'flight', '', body.slice(start, end))); decoded++ }
      p = end
      continue
    }
    p = nl < 0 ? body.length : nl + 1
    if (!line.trim()) continue
    const head = FLIGHT_ROW_HEAD_RE.exec(line)
    if (!head) return false
    const payload = line.slice(head[0].length)
    if (!looksJson(payload)) continue
    const parsed = parseJson(payload)
    if (!parsed.ok) continue
    walkInto(sink, parsed.value, `flight:${head[1]!.toLowerCase()}:`, 'flight')
    decoded++
  }
  return decoded > 0
}

/** WHATWG `text/event-stream` (last event id persists; a final unterminated event still dispatches). */
const decodeSse: Decoder = (body, sink) => {
  let idx = 0, data: string[] = [], event = '', id = '', sawField = false, firstLine = true
  const dispatch = (): void => {
    if (data.length === 0) { event = ''; return }
    const n = idx++, text = data.join('\n')
    if (event) push(sink, stringLeaf(`sse:${n}:event`, 'sse', 'event', event))
    if (id) push(sink, stringLeaf(`sse:${n}:id`, 'sse', 'id', id))
    const t = text.trim(), parsed = t && looksJson(t) ? parseJson(t) : { ok: false as const }
    if (parsed.ok) walkInto(sink, parsed.value, `sse:${n}:`, 'sse')
    else push(sink, stringLeaf(`sse:${n}:$`, 'sse', 'data', text))
    data = []; event = ''
  }
  let p = 0
  while (p <= body.length) {
    let e = p
    while (e < body.length && body[e] !== '\n' && body[e] !== '\r') e++
    const line = body.slice(p, e)
    p = e < body.length && body[e] === '\r' && body[e + 1] === '\n' ? e + 2 : e + 1
    if (line === '') { dispatch(); continue }
    if (line.startsWith(':')) { firstLine = false; continue }
    const c = line.indexOf(':')
    const field = c < 0 ? line : line.slice(0, c)
    let value = c < 0 ? '' : line.slice(c + 1)
    if (value.startsWith(' ')) value = value.slice(1)
    if (!SSE_FIELDS.has(field)) { if (firstLine) return false; continue }
    firstLine = false
    sawField = true
    if (field === 'data') data.push(value)
    else if (field === 'event') event = value
    else if (field === 'id' && !value.includes('\u0000')) id = value
  }
  dispatch()
  return sawField && idx > 0
}

const XML_ENTITIES: Readonly<Record<string, string>> = Object.freeze({ amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" })
/** Decodes only predefined + numeric entities; any other `&name;` is kept literally (no DTD expansion, no XXE). */
function decodeXmlText(s: string): string {
  if (!s.includes('&')) return s
  let out = '', i = 0
  while (i < s.length) {
    const amp = s.indexOf('&', i)
    if (amp < 0) { out += s.slice(i); break }
    out += s.slice(i, amp)
    const semi = s.indexOf(';', amp)
    const ref = semi > amp && semi - amp <= 10 ? s.slice(amp + 1, semi) : ''
    let rep: string | null = null
    if (ref.startsWith('#x') || ref.startsWith('#X')) rep = codePoint(Number.parseInt(ref.slice(2), 16))
    else if (ref.startsWith('#')) rep = codePoint(Number.parseInt(ref.slice(1), 10))
    else if (Object.hasOwn(XML_ENTITIES, ref)) rep = XML_ENTITIES[ref]!
    if (rep === null) { out += '&'; i = amp + 1 } else { out += rep; i = semi + 1 }
  }
  return out
}
const codePoint = (n: number): string | null => (Number.isInteger(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : null)

function readXmlName(s: string, i: number): { name: string; end: number } | null {
  if (!XML_NAME_START_RE.test(s[i] ?? '')) return null
  let e = i
  while (e < s.length && !XML_SPACE_RE.test(s[e]!) && s[e] !== '/' && s[e] !== '>' && s[e] !== '=') e++
  return { name: s.slice(i, e), end: e }
}

/** Well-formedness-checked XML tokenizer: element text + attributes become leaves; DOCTYPE is skipped. */
const decodeXml: Decoder = (body, sink) => {
  const s = body.trim()
  if (!s.startsWith('<')) return false
  const stack: { name: string; path: string; text: string }[] = []
  let i = 0, elements = 0, closedRoot = false
  while (i < s.length) {
    const lt = s.indexOf('<', i)
    const text = s.slice(i, lt < 0 ? s.length : lt)
    if (text.trim()) {
      if (stack.length === 0) return false
      stack[stack.length - 1]!.text += decodeXmlText(text)
    }
    if (lt < 0) break
    if (s.startsWith('<?', lt)) { const e = s.indexOf('?>', lt + 2); if (e < 0) return false; i = e + 2; continue }
    if (s.startsWith('<!--', lt)) { const e = s.indexOf('-->', lt + 4); if (e < 0) return false; i = e + 3; continue }
    if (s.startsWith('<![CDATA[', lt)) {
      const e = s.indexOf(']]>', lt + 9)
      if (e < 0 || stack.length === 0) return false
      stack[stack.length - 1]!.text += s.slice(lt + 9, e)
      i = e + 3
      continue
    }
    if (s.startsWith('<!', lt)) {
      // DOCTYPE / markup declaration: skipped (internal subset brackets balanced), never interpreted.
      let depth = 0, e = lt + 2
      for (; e < s.length; e++) { const c = s[e]; if (c === '[') depth++; else if (c === ']') depth--; else if (c === '>' && depth <= 0) break }
      if (e >= s.length) return false
      i = e + 1
      continue
    }
    if (s[lt + 1] === '/') {
      const nm = readXmlName(s, lt + 2), top = stack.pop()
      if (!nm || !top || top.name !== nm.name) return false
      const gt = s.indexOf('>', nm.end)
      if (gt < 0 || s.slice(nm.end, gt).trim()) return false
      const t = top.text.trim()
      if (t) push(sink, stringLeaf(top.path, 'xml', top.name, t))
      if (stack.length === 0) closedRoot = true
      i = gt + 1
      continue
    }
    if (closedRoot) return false
    const nm = readXmlName(s, lt + 1)
    if (!nm) return false
    const parentPath = stack.length ? stack[stack.length - 1]!.path : 'xml:'
    const path = `${parentPath}/${nm.name}`
    let j = nm.end, selfClose = false
    for (;;) {
      while (j < s.length && XML_SPACE_RE.test(s[j]!)) j++
      if (j >= s.length) return false
      if (s[j] === '>') { j++; break }
      if (s[j] === '/' && s[j + 1] === '>') { selfClose = true; j += 2; break }
      const an = readXmlName(s, j)
      if (!an || s[an.end] !== '=') return false
      const q = s[an.end + 1]
      if (q !== '"' && q !== "'") return false
      const qe = s.indexOf(q, an.end + 2)
      if (qe < 0) return false
      push(sink, stringLeaf(`${path}/@${an.name}`, 'xml', an.name, decodeXmlText(s.slice(an.end + 2, qe))))
      j = qe + 1
    }
    elements++
    if (selfClose) { if (stack.length === 0) closedRoot = true }
    else {
      if (stack.length >= MAX_WIRE_DEPTH) { sink.truncated = true; return true }
      stack.push({ name: nm.name, path, text: '' })
    }
    i = j
  }
  return elements > 0 && stack.length === 0 && closedRoot
}

function safeDecodeComponent(s: string): string {
  try { return decodeURIComponent(s) } catch { return s }
}
/** `application/x-www-form-urlencoded`; sniffing only accepts whitespace-free `k=v(&k=v)*` text. */
const decodeForm: Decoder = (body, sink) => {
  const t = body.trim()
  if (!t || !t.includes('=') || XML_SPACE_RE.test(t) || t.startsWith('{') || t.startsWith('[') || t.startsWith('<')) return false
  const pairs = t.split('&')
  for (const pair of pairs) if (!pair || pair.startsWith('=')) return false
  for (const pair of pairs) {
    const eq = pair.indexOf('=')
    const name = safeDecodeComponent((eq < 0 ? pair : pair.slice(0, eq)).replaceAll('+', ' '))
    const value = eq < 0 ? '' : safeDecodeComponent(pair.slice(eq + 1).replaceAll('+', ' '))
    if (!push(sink, stringLeaf(`form:${name}`, 'form', name, value))) break
  }
  return true
}

function headerParams(value: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of value.split(';').slice(1)) {
    const eq = part.indexOf('=')
    if (eq < 0) continue
    const k = part.slice(0, eq).trim().toLowerCase()
    let v = part.slice(eq + 1).trim()
    if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) v = v.slice(1, -1)
    if (k && !out.has(k)) out.set(k, v)
  }
  return out
}
/** `multipart/form-data` text parts (boundary from the header, or sniffed from a leading `--<token>` line). */
const decodeMultipart: Decoder = (body, sink, declaredBoundary) => {
  let boundary = declaredBoundary
  if (!boundary) {
    const first = body.slice(0, Math.max(0, body.indexOf('\n'))).replace(/\r$/, '')
    if (!first.startsWith('--') || first.length < 3 || XML_SPACE_RE.test(first)) return false
    boundary = first.slice(2)
  }
  const delim = `--${boundary}`
  if (!body.startsWith(delim)) return false
  let p = delim.length, parts = 0, closed = false
  while (p < body.length) {
    if (body.startsWith('--', p)) { closed = true; break }
    const next = body.indexOf(delim, p)
    if (next < 0) break
    const part = body.slice(p, next).replace(/^\r?\n/, '').replace(/\r?\n$/, '')
    const sep = part.search(/\r?\n\r?\n/)
    if (sep < 0) return false
    const head = part.slice(0, sep), content = part.slice(sep).replace(/^\r?\n\r?\n/, '')
    let name = ''
    for (const hl of head.split(/\r?\n/)) {
      const c = hl.indexOf(':')
      if (c > 0 && hl.slice(0, c).trim().toLowerCase() === 'content-disposition') name = headerParams(hl.slice(c + 1)).get('name') ?? ''
    }
    if (name) push(sink, stringLeaf(`multipart:${name}`, 'multipart', name, content))
    parts++
    p = next + delim.length
  }
  if (!closed) sink.truncated = true
  return parts > 0
}

const DECODERS: Readonly<Record<WireBodyFormat, Decoder>> = Object.freeze({
  json: decodeJson, flight: decodeFlight, sse: decodeSse, xml: decodeXml, multipart: decodeMultipart, form: decodeForm,
})
/** Sniff order: strict grammars first; form (the loosest) last. */
const SNIFF_ORDER: readonly WireBodyFormat[] = Object.freeze(['json', 'flight', 'sse', 'xml', 'multipart', 'form'])

function declaredBodyFormat(mediaType: string): WireBodyFormat | null {
  if (mediaType === 'application/json' || mediaType === 'text/json' || mediaType.endsWith('+json')) return 'json'
  if (mediaType === 'text/x-component') return 'flight'
  if (mediaType === 'text/event-stream') return 'sse'
  if (mediaType === 'application/xml' || mediaType === 'text/xml' || mediaType.endsWith('+xml')) return 'xml'
  if (mediaType === 'multipart/form-data') return 'multipart'
  if (mediaType === 'application/x-www-form-urlencoded') return 'form'
  return null
}

// --- Headers --------------------------------------------------------------------------------------------------------

/** Lower-cased header name -> values (multi-value arrays + case-variant duplicates merged in key order). */
export function wireHeaderValues(headers: WireHeadersLike | null | undefined): { values: Map<string, string[]>; malformed: boolean } {
  const values = new Map<string, string[]>()
  let malformed = false
  if (headers === null || headers === undefined) return { values, malformed }
  if (typeof headers !== 'object' || Array.isArray(headers)) return { values, malformed: true }
  const lower = (k: string): string => k.trim().toLowerCase()
  const names = Object.keys(headers).sort((a, b) => (lower(a) < lower(b) ? -1 : lower(a) > lower(b) ? 1 : a < b ? -1 : a > b ? 1 : 0))
  for (const rawName of names) {
    const name = lower(rawName)
    if (!HEADER_NAME_RE.test(name)) { malformed = true; continue }
    const raw = headers[rawName]
    const list = typeof raw === 'string' ? [raw] : Array.isArray(raw) ? raw : raw === null || raw === undefined ? [] : null
    if (list === null) { malformed = true; continue }
    const acc = values.get(name) ?? []
    for (const v of list) {
      if (typeof v !== 'string') { malformed = true; continue }
      if (acc.length >= MAX_WIRE_HEADER_VALUES) { malformed = true; break }
      acc.push(v)
    }
    values.set(name, acc)
  }
  return { values, malformed }
}

function headerLeaves(headers: WireHeadersLike | null | undefined, sink: Sink): void {
  const { values, malformed } = wireHeaderValues(headers)
  if (malformed) sink.truncated = true
  for (const [name, list] of values) {
    for (const v of list) {
      if (name !== 'set-cookie') { push(sink, stringLeaf(`hdr:${name}`, 'hdr', name, v.trim())); continue }
      const pair = v.split(';', 1)[0]!
      const eq = pair.indexOf('=')
      const cname = (eq < 0 ? '' : pair.slice(0, eq)).trim()
      if (!cname) { sink.truncated = true; continue }
      push(sink, stringLeaf(`cookie:${cname}`, 'cookie', cname, pair.slice(eq + 1).trim()))
    }
  }
}

// --- Public extraction API ------------------------------------------------------------------------------------------

/** Full extraction with the body format and the fail-closed `truncated` flag. */
export function extractWireLeafSet(input: WireLeafInput): WireLeafExtraction {
  const sink = newSink(MAX_WIRE_LEAVES)
  if (input === null || typeof input !== 'object') return { leaves: [], bodyFormat: 'none', truncated: true }
  headerLeaves(input.headers, sink)
  let bodyFormat: WireLeafExtraction['bodyFormat'] = 'none'
  if (input.json !== undefined) {
    walkInto(sink, input.json, 'json:', 'json')
    bodyFormat = 'json'
  } else if (typeof input.body === 'string' && input.body.trim()) {
    const body = input.body
    if (body.length > MAX_WIRE_BODY_CHARS) return { leaves: sink.leaves, bodyFormat: 'opaque', truncated: true }
    const ct = typeof input.contentType === 'string' ? input.contentType : wireHeaderValues(input.headers).values.get('content-type')?.[0] ?? ''
    const mediaType = (ct.split(';', 1)[0] ?? '').trim().toLowerCase()
    const boundary = headerParams(ct).get('boundary') || null
    const declared = declaredBodyFormat(mediaType)
    bodyFormat = 'opaque'
    for (const fmt of declared ? [declared, ...SNIFF_ORDER.filter(f => f !== declared)] : SNIFF_ORDER) {
      const trial = newSink(room(sink))
      if (!DECODERS[fmt](body, trial, fmt === 'multipart' ? boundary : null)) continue
      for (const l of trial.leaves) push(sink, l)
      if (trial.truncated) sink.truncated = true
      bodyFormat = fmt
      break
    }
  } else if (input.body !== undefined && input.body !== null && typeof input.body !== 'string') {
    sink.truncated = true
  }
  return { leaves: sink.leaves, bodyFormat, truncated: sink.truncated }
}

/** Canonical wire leaves of one HTTP message (see {@link extractWireLeafSet} for the fail-closed `truncated` flag). */
export function extractWireLeaves(input: WireLeafInput): WireLeaf[] {
  return [...extractWireLeafSet(input).leaves]
}

/** Values of every leaf at an exact canonical path. */
export const wireLeafValuesAt = (leaves: readonly WireLeaf[], path: string): string[] => leaves.filter(l => l.path === path).map(l => l.value)

/** Exact finite number at a path: one numeric / strict-decimal leaf, else `null` (fail closed). */
export function wireLeafNumberAt(leaves: readonly WireLeaf[], path: string): number | null {
  const hits = leaves.filter(l => l.path === path)
  if (hits.length !== 1) return null
  const leaf = hits[0]!
  const text = leaf.value.trim()
  if (leaf.kind === 'boolean' || (leaf.kind === 'string' && !DECIMAL_RE.test(text))) return null
  const n = Number(text)
  return Number.isFinite(n) && Math.abs(n) <= Number.MAX_SAFE_INTEGER ? n : null
}

/** sha256 hex of a trimmed leaf value (what a host browser witness records for a value read cross-origin). */
export const wireLeafValueDigest = (value: string): string => createHash('sha256').update(value.trim(), 'utf8').digest('hex')

// --- Plane-1 witnessed exchange views (universal impact oracles) ---------------------------------------------------

/** One host-recorded HTTP exchange (symbol-branded `hostWitness` + seal: deserialized JSON never validates). */
export interface WitnessedWireExchange {
  readonly hostWitness: HostVerifiedExchangeWitness
  /** Plane-1 host sequence number. */
  readonly seq: number
  readonly origin: string
  readonly method: string
  /** Path + query (no origin). */
  readonly path: string
  readonly status: number | null
  /** Host persona handle; empty / `anonymous` for the anonymous control. */
  readonly principal: string
  /** Host fingerprint of the credential binding (empty for anonymous). */
  readonly credentialFingerprint?: string | null
  readonly requestHeaders?: WireHeadersLike | null
  readonly requestBody?: string | null
  readonly responseHeaders?: WireHeadersLike | null
  readonly responseBody?: string | null
}

const CTL_OR_SPACE_RE = /[\s\u0000-\u001f\u007f]/
const METHOD_TOKEN_RE = /^[A-Z]{3,10}$/
const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
const ANONYMOUS_PRINCIPAL = 'anonymous'
// kovo-cap: physical:PRIVATE_LEAF_MIN_CHARS — shorter values are too low-entropy to attribute to a victim.
const MIN_PRIVATE_LEAF_CHARS = 4

/** `scheme://host[:port]` (lower-cased) for an http(s) origin without userinfo / path / query; `null` otherwise. */
export function normalizeWireOrigin(raw: unknown): string | null {
  if (typeof raw !== 'string' || !raw || CTL_OR_SPACE_RE.test(raw)) return null
  let u: URL
  try { u = new URL(raw) } catch { return null }
  if ((u.protocol !== 'http:' && u.protocol !== 'https:') || u.username || u.password || !u.hostname) return null
  if ((u.pathname !== '/' && u.pathname !== '') || u.search || u.hash || raw.replace(/\/$/, '').length !== u.origin.length) return null
  return u.origin.toLowerCase()
}

/** Same host, or one host is a dot-suffix subdomain of the other (same-site-ish). */
export function wireOriginsRelated(a: string, b: string): boolean {
  const ha = new URL(a).hostname, hb = new URL(b).hostname
  return ha === hb || ha.endsWith(`.${hb}`) || hb.endsWith(`.${ha}`)
}

export const isReadMethod = (m: string): boolean => READ_METHODS.has(m)
export const isAnonymousExchange = (ex: WitnessedWireExchange): boolean =>
  !cleanText(ex.credentialFingerprint) && (cleanText(ex.principal) === '' || cleanText(ex.principal) === ANONYMOUS_PRINCIPAL)
    && requestHeaderValues(ex, 'authorization').length === 0 && requestHeaderValues(ex, 'cookie').length === 0
const cleanText = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')

const SEALED_DIGEST: unique symbol = Symbol('kovo.kernel.sealedWireExchangeDigest')
const frozenHeaders = (h: WireHeadersLike | null | undefined): WireHeadersLike | null | undefined => (h === null || typeof h !== 'object' ? h
  : Object.freeze(Object.fromEntries(Object.keys(h).map(k => [k, Array.isArray(h[k]) ? Object.freeze([...h[k]]) : h[k]]))))
const sealDigest = (e: WitnessedWireExchange): string => createHash('sha256').update(JSON.stringify([e.hostWitness.signedExchangeId,
  e.hostWitness.verifiedBy, e.seq, e.origin, e.method, e.path, e.status, e.principal, e.credentialFingerprint ?? null, e.requestHeaders ?? null,
  e.requestBody ?? null, e.responseHeaders ?? null, e.responseBody ?? null])).digest('hex')
/** Frozen plain data (no accessors / functions / exotic prototypes) down to `depth`: every later read is stable. */
const frozenData = (v: unknown, depth: number): boolean => (v === null || typeof v !== 'object' ? typeof v !== 'function' : depth > 0
  && Object.isFrozen(v) && Object.getPrototypeOf(v) === (Array.isArray(v) ? Array.prototype : Object.prototype)
  && Object.values(Object.getOwnPropertyDescriptors(v)).every(d => !d.get && !d.set && frozenData(d.value, depth - 1)))

/** Host seal (BH6-C23): frozen data-only copy + Symbol-keyed SHA-256 of every field; spread / mutated / JSON copies never validate. */
export function sealWitnessedWireExchange(ex: WitnessedWireExchange): WitnessedWireExchange {
  const copy: WitnessedWireExchange = { ...ex, requestHeaders: frozenHeaders(ex.requestHeaders), responseHeaders: frozenHeaders(ex.responseHeaders) }
  Object.defineProperty(copy, SEALED_DIGEST, { value: sealDigest(copy) })
  return Object.freeze(copy)
}
function sealError(e: WitnessedWireExchange): boolean {
  if (!frozenData(e, 4)) return true
  try { return (e as unknown as Record<symbol, unknown>)[SEALED_DIGEST] !== sealDigest(e) } catch { return true }
}

/** Structural validation of a witnessed exchange; returns a reason code or `null`. */
export function witnessedExchangeError(ex: unknown, label: string): string | null {
  if (ex === null || typeof ex !== 'object') return `${label}_missing`
  const e = ex as WitnessedWireExchange
  if (!isHostVerifiedExchangeWitness(e.hostWitness)) return `${label}_not_host_witnessed`
  if (sealError(e)) return `${label}_not_sealed`
  if (!Number.isSafeInteger(e.seq) || e.seq < 0) return `${label}_invalid_seq`
  if (normalizeWireOrigin(e.origin) === null) return `${label}_invalid_origin`
  if (typeof e.method !== 'string' || !METHOD_TOKEN_RE.test(e.method)) return `${label}_invalid_method`
  if (typeof e.path !== 'string' || !e.path.startsWith('/') || CTL_OR_SPACE_RE.test(e.path)) return `${label}_invalid_path`
  if (e.status !== null && (!Number.isInteger(e.status) || e.status < 100 || e.status > 599)) return `${label}_invalid_status`
  if (typeof e.principal !== 'string') return `${label}_invalid_principal`
  return null
}

/** Validates labelled exchanges; rejects reuse of one host record across roles. */
export function witnessedExchangesError(items: readonly (readonly [unknown, string])[]): string | null {
  const seen = new Set<string>()
  for (const [ex, label] of items) {
    const err = witnessedExchangeError(ex, label)
    if (err) return err
    const id = (ex as WitnessedWireExchange).hostWitness.signedExchangeId
    if (seen.has(id)) return 'host_witness_reused_across_roles'
    seen.add(id)
  }
  return null
}

/** Method + origin + path + decoded operation key (+ body digest if non-read / multiplexed): two RPC ops on one URL never match. */
export function exchangeSurface(ex: WitnessedWireExchange): string {
  const headers = Object.fromEntries([...wireHeaderValues(ex.requestHeaders).values].map(([k, v]) => [k, v.join(', ')]))
  const body = typeof ex.requestBody === 'string' ? ex.requestBody : ''
  const op = decodeProtocolRequest({ origin: ex.origin, method: ex.method, path: ex.path, headers, ...(body ? { body } : {}) })
  const digest = !isReadMethod(ex.method) || op.transport !== 'rest' ? createHash('sha256').update(body, 'utf8').digest('hex') : ''
  return JSON.stringify([ex.method, normalizeWireOrigin(ex.origin), ex.path, op.operationKey, digest])
}
export const exchangePathname = (ex: WitnessedWireExchange): string => ex.path.split('?', 1)[0]!
export const exchangeSucceeded = (ex: WitnessedWireExchange): boolean => isHttp2xx(ex.status)

export const requestHeaderValues = (ex: WitnessedWireExchange, name: string): string[] =>
  (wireHeaderValues(ex.requestHeaders).values.get(name) ?? []).map(v => v.trim()).filter(Boolean)

/** Response leaves of a witnessed exchange. */
export const responseWireLeaves = (ex: WitnessedWireExchange): WireLeafExtraction =>
  extractWireLeafSet({ body: ex.responseBody ?? null, headers: ex.responseHeaders ?? null })

/** Origin of the single `Location`, resolved like a browser; `null` if absent / repeated / non-http(s). */
export function exchangeLocationOrigin(ex: WitnessedWireExchange): string | null {
  const set = responseWireLeaves(ex), locs = wireLeafValuesAt(set.leaves, 'hdr:location')
  if (set.truncated || locs.length !== 1 || !locs[0]!.trim()) return null
  try {
    const u = new URL(locs[0]!.trim(), `${normalizeWireOrigin(ex.origin)}${ex.path}`)
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.origin.toLowerCase() : null
  } catch { return null }
}

/** Decisive anon control: 2xx, 401 / 403, or 3xx to a same-site Location. A null / 404 / 429 / 5xx control proves nothing. */
export function anonControlInconclusive(anon: WitnessedWireExchange): boolean {
  if (exchangeSucceeded(anon) || isHttpAuthDenied(anon.status)) return false
  const loc = anon.status !== null && anon.status >= 300 && anon.status <= 399 ? exchangeLocationOrigin(anon) : null
  return loc === null || !wireOriginsRelated(loc, normalizeWireOrigin(anon.origin)!)
}

const isBodyLeaf = (l: WireLeaf): boolean => l.format !== 'hdr' && l.format !== 'cookie'
function reflectedByRequest(ex: WitnessedWireExchange, value: string): boolean {
  if (ex.path.includes(value) || safeDecodeComponent(ex.path).includes(value)) return true
  if (typeof ex.requestBody === 'string' && ex.requestBody.includes(value)) return true
  for (const list of wireHeaderValues(ex.requestHeaders).values.values()) if (list.some(v => v.includes(value))) return true
  return false
}

export interface PrivateWireLeafDiff { readonly reason: string | null; readonly leaves: readonly WireLeaf[] }

/**
 * Victim-private body leaves of an authenticated read vs a decisive anonymous control on the same surface: path absent from
 * the control, value in no control leaf / raw body, not reflected from the request, non-boolean, >= MIN_PRIVATE_LEAF_CHARS.
 */
export function privateWireLeaves(auth: WitnessedWireExchange, anon: WitnessedWireExchange): PrivateWireLeafDiff {
  if (anonControlInconclusive(anon)) return { reason: 'anon_control_inconclusive', leaves: [] }
  // Auth-side presence tolerates truncation (extracted leaves are genuine); absence claims never do.
  const authLeaves = extractWireLeaves({ body: auth.responseBody ?? null, headers: auth.responseHeaders ?? null })
  const c = responseWireLeaves(anon)
  if (c.truncated) return { reason: 'anonymous_control_leaves_truncated', leaves: [] }
  const anonRaw = typeof anon.responseBody === 'string' ? anon.responseBody : ''
  const anonPaths = new Set(c.leaves.map(l => l.path)), anonValues = new Set(c.leaves.map(l => l.value.trim()))
  const out: WireLeaf[] = []
  for (const l of authLeaves) {
    const v = l.value.trim()
    if (!isBodyLeaf(l) || l.kind === 'boolean' || v.length < MIN_PRIVATE_LEAF_CHARS) continue
    if (anonPaths.has(l.path) || anonValues.has(v) || anonRaw.includes(v) || reflectedByRequest(auth, v)) continue
    out.push(l)
  }
  out.sort((x, y) => (x.path < y.path ? -1 : x.path > y.path ? 1 : x.value < y.value ? -1 : x.value > y.value ? 1 : 0))
  return { reason: out.length ? null : 'no_private_leaf_beyond_anonymous_control', leaves: out }
}

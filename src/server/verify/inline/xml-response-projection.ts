/**
 * Host-side structured projection of XML REST response bodies for the live tenancy verifier (pure, zero transport).
 *
 * XML REST apps (e.g. a `PUT .../pages/<name>` create answering `201` with an `application/xml` echo) never record a
 * parsed `responseJson`, so the UNTOUCHED tenancy kernel cannot locate the victim object (and its id) that carries the
 * host-minted canary. This module faithfully projects a well-formed XML document into a plain record tree: element
 * names (namespace prefix dropped) become keys, repeated siblings become arrays, text-only elements become strings,
 * attributes become plain keys (a same-named child element wins), and mixed text lands under `#text`.
 *
 * Fail-closed: only an XML `content-type` (never HTML / XHTML) is projected, and any malformed, truncated, oversized,
 * too-deep or too-wide document yields `undefined` (no projection; the kernel sees the raw body only). Values are never
 * invented: the projection carries exactly the document's own element/attribute text.
 */
import { baselineIdKeyKind } from './live-tenancy-baseline-helpers.ts'
import { projectRscFlightProps, type RscFlightProjection } from './rsc-flight-projection.ts'

const XML_CONTENT_TYPE_RE = /^(?:application|text)\/(?:[\w.-]+\+)?xml$/
const MAX_XML_BYTES = 1_048_576
const MAX_XML_DEPTH = 32
const MAX_XML_NODES = 10_000 // kovo-cap: physical:UNTRUSTED_XML_PARSE_DOS_GUARD
const NAME_RE = /^[A-Za-z_][\w.:-]*$/
const ATTR_RE = /([A-Za-z_][\w.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g
const ENTITIES: Readonly<Record<string, string>> = {
  lt: '<',
  gt: '>',
  amp: '&',
  quot: '"',
  apos: "'",
}

type XmlNode = string | XmlRecord | XmlNode[]
interface XmlRecord {
  [key: string]: XmlNode
}
interface Frame {
  readonly name: string
  readonly attrs: Array<readonly [string, string]>
  readonly children: Array<readonly [string, XmlNode]>
  text: string
}

function headerValue(headers: Readonly<Record<string, string>> | undefined, name: string): string {
  const hit = Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === name)
  return (hit?.[1] ?? '').split(';')[0]!.trim().toLowerCase()
}

function decodeEntities(raw: string): string | null {
  let bad = false
  const out = raw.replace(
    /&(#x[0-9a-fA-F]+|#\d+|[A-Za-z]+)?(;?)/g,
    (_m, ent: string | undefined, semi: string) => {
      if (!ent || !semi) return ((bad = true), '')
      if (ent[0] !== '#') return ENTITIES[ent] ?? ((bad = true), '')
      const cp =
        ent[1] === 'x' ? Number.parseInt(ent.slice(2), 16) : Number.parseInt(ent.slice(1), 10)
      if (!Number.isFinite(cp) || cp < 0 || cp > 0x10ffff) return ((bad = true), '')
      return String.fromCodePoint(cp)
    },
  )
  return bad ? null : out
}

const localName = (qname: string): string => qname.slice(qname.indexOf(':') + 1)

function finishFrame(f: Frame): XmlNode {
  const text = f.text.trim()
  if (f.children.length === 0 && f.attrs.length === 0) return text
  const acc = new Map<string, XmlNode>() // Map + fromEntries: element names like `__proto__` stay plain own keys
  for (const [k, v] of f.children) {
    const prev = acc.get(k)
    acc.set(k, prev === undefined ? v : Array.isArray(prev) ? [...prev, v] : [prev, v])
  }
  for (const [k, v] of f.attrs) if (!acc.has(k)) acc.set(k, v)
  if (text) acc.set('#text', text)
  return Object.fromEntries(acc) as XmlRecord
}

/** Parse a well-formed XML document into a record tree, or `null` on any malformation or budget breach. */
export function parseXmlDocument(body: string): XmlRecord | null {
  if (body.length === 0 || body.length > MAX_XML_BYTES) return null
  const stack: Frame[] = []
  let root: XmlRecord | null = null,
    nodes = 0,
    i = 0
  while (i < body.length) {
    const lt = body.indexOf('<', i)
    const textEnd = lt < 0 ? body.length : lt
    if (textEnd > i) {
      const seg = body.slice(i, textEnd)
      if (stack.length === 0) {
        if (seg.trim()) return null
      } else {
        const dec = decodeEntities(seg)
        if (dec === null) return null
        stack[stack.length - 1]!.text += dec
      }
    }
    if (lt < 0) break
    if (body.startsWith('<?', lt)) {
      const e = body.indexOf('?>', lt + 2)
      if (e < 0) return null
      i = e + 2
      continue
    }
    if (body.startsWith('<!--', lt)) {
      const e = body.indexOf('-->', lt + 4)
      if (e < 0) return null
      i = e + 3
      continue
    }
    if (body.startsWith('<![CDATA[', lt)) {
      const e = body.indexOf(']]>', lt + 9)
      if (e < 0 || stack.length === 0) return null
      stack[stack.length - 1]!.text += body.slice(lt + 9, e)
      i = e + 3
      continue
    }
    if (body.startsWith('<!', lt)) {
      if (stack.length > 0 || root) return null // DOCTYPE only in the prolog; internal subsets / entity decls are never expanded
      const e = body.indexOf('>', lt + 2)
      if (e < 0 || body.slice(lt, e).includes('[')) return null
      i = e + 1
      continue
    }
    const gt = body.indexOf('>', lt + 1)
    if (gt < 0) return null
    const inner = body.slice(lt + 1, gt)
    i = gt + 1
    if (inner.startsWith('/')) {
      const name = inner.slice(1).trim(),
        top = stack.pop()
      if (!top || top.name !== name) return null
      const node = finishFrame(top)
      if (stack.length === 0) root = { [localName(name)]: node }
      else stack[stack.length - 1]!.children.push([localName(name), node])
      continue
    }
    if (root) return null // a single root element only
    const selfClose = inner.endsWith('/'),
      tag = (selfClose ? inner.slice(0, -1) : inner).trim()
    const nameEnd = tag.search(/\s/),
      name = nameEnd < 0 ? tag : tag.slice(0, nameEnd)
    if (!NAME_RE.test(name) || ++nodes > MAX_XML_NODES || stack.length >= MAX_XML_DEPTH) return null
    const attrs: Array<readonly [string, string]> = []
    const attrSrc = nameEnd < 0 ? '' : tag.slice(nameEnd)
    if (attrSrc.replace(ATTR_RE, '').trim()) return null
    for (const m of attrSrc.matchAll(ATTR_RE)) {
      const qn = m[1]!
      if (qn === 'xmlns' || qn.startsWith('xmlns:')) continue
      const val = decodeEntities(m[2] ?? m[3] ?? '')
      if (val === null) return null
      attrs.push([localName(qn), val])
    }
    const frame: Frame = { name, attrs, children: [], text: '' }
    if (!selfClose) {
      stack.push(frame)
      continue
    }
    const node = finishFrame(frame)
    if (stack.length === 0) root = { [localName(name)]: node }
    else stack[stack.length - 1]!.children.push([localName(name), node])
  }
  return stack.length === 0 ? root : null
}

type PropsRec = Record<string, unknown>
/** Key under which an entity element's id-free descendant element props are nested (projection structure, not data). */
const RSC_NESTED_KEY = 'rscNested'

const ownsEntityId = (rec: PropsRec): boolean =>
  Object.entries(rec).some(
    ([k, v]) => (typeof v === 'string' || typeof v === 'number') && baselineIdKeyKind(k) === 'self',
  )

/**
 * Per-object scoping of flat RSC props: an element whose own props carry an entity id keeps the props of its id-free
 * descendant elements nested under it (stopping at any descendant that owns its own id: a separate entity), so an
 * entity's id sits beside the record fields its child elements render. Every other props object stays as projected.
 * Bounded by the projection's own `maxCollectedProps` (each descendant is visited once per entity, `seen` guarded).
 */
function scopeRscEntities(rsc: RscFlightProjection): PropsRec[] {
  return rsc.rscProps.map(p => {
    if (!ownsEntityId(p) || Object.hasOwn(p, RSC_NESTED_KEY)) return p
    const nested: PropsRec[] = []
    const seen = new Set<PropsRec>([p])
    const queue = [...(rsc.rscChildren.get(p) ?? [])]
    for (let k = queue.shift(); k; k = queue.shift()) {
      if (seen.has(k) || ownsEntityId(k)) continue
      seen.add(k)
      nested.push(k)
      queue.push(...(rsc.rscChildren.get(k) ?? []))
    }
    return nested.length > 0 ? { ...p, [RSC_NESTED_KEY]: nested } : p
  })
}

/**
 * Structured `responseJson` field for a recorded exchange: RSC page Flight props (`rscProps`), else the parsed JSON when
 * recorded, else the faithful projection of an XML-typed response body, else none (raw-body-only; `text/plain`, HTML and XHTML never gain structure).
 */
export function structuredResponseField(
  ex: {
    readonly responseJson?: unknown
    readonly responseHeaders?: Readonly<Record<string, string>>
    readonly responseBody?: unknown
  },
  onRscFlightTruncated?: (counter: string) => void,
): { readonly responseJson?: unknown } {
  // An App Router RSC page stream (`text/x-component` React element tree) projects to component props, entity elements
  // scoped with their id-free descendants; Server Action envelopes, Flight `E` error rows, redirect / http-fallback
  // digests and clipped streams project to nothing.
  const body = typeof ex.responseBody === 'string' ? ex.responseBody : null
  const rsc = projectRscFlightProps(ex.responseHeaders, body, onRscFlightTruncated)
  if (rsc) return { responseJson: { rscProps: scopeRscEntities(rsc) } }
  if (ex.responseJson !== undefined) return { responseJson: ex.responseJson }
  const ctype = headerValue(ex.responseHeaders, 'content-type')
  if (
    typeof ex.responseBody !== 'string' ||
    !XML_CONTENT_TYPE_RE.test(ctype) ||
    ctype === 'application/xhtml+xml'
  )
    return {}
  const doc = parseXmlDocument(ex.responseBody)
  return doc ? { responseJson: doc } : {}
}

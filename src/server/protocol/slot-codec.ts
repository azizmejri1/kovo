/**
 * Bidirectional Media-Type + Protocol Envelope `SlotTree` Codec (Council 8 Wave 2).
 *
 * Strictly non-kernel: never imported by `src/server/kernel/*` or `src/server/protocol/operation-ir.ts`.
 * Pure, synchronous, zero I/O, zero external dependencies, static regex literals only.
 *
 * Satisfies bidirectional lens laws across all supported HTTP wire envelopes:
 *  - GetPut: `encodeWireEnvelope(decodeWireEnvelope(req))` preserves exact wire framing (multipart
 *    boundaries/EOL/preamble/epilogue, raw form-urlencoded & query encoding, GraphQL document/extensions,
 *    Next.js Flight `$ACTION_*` / `$K*` / `$undefined` framing, tRPC SuperJSON `meta` and batch indices).
 *  - PutGet: `decodeWireEnvelope(encodeWireEnvelope(patchWireSlot(tree, path, v)))` yields `v` at `path`
 *    while leaving every sibling slot and all wire framing unchanged.
 *  - PutPut: `patchWireSlot` is pure/immutable; sequential patches compose deterministically.
 */

export type WireEnvelopeFormat =
  | 'json'
  | 'form-urlencoded'
  | 'multipart'
  | 'graphql-json'
  | 'graphql-raw'
  | 'next-flight-array'
  | 'next-flight-multipart'
  | 'trpc-json'
  | 'trpc-superjson'
  | 'trpc-batch'
  | 'empty'

export type SlotLocation = 'path' | 'query' | 'body'

export type SlotValue = string | number | boolean | null

export interface SlotNode {
  readonly path: string
  readonly name: string
  readonly location: SlotLocation
  readonly kind: 'scalar' | 'object' | 'array' | 'file'
  readonly value?: SlotValue
  readonly mutable: boolean
  readonly children?: readonly SlotNode[]
  readonly meta?: Readonly<Record<string, unknown>>
}

export interface WireEnvelopeInput {
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly transport?: string
  readonly pathTemplate?: string
}

export interface WireEnvelopeOutput {
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
  readonly format: WireEnvelopeFormat
}

interface RawKeyValueEntry {
  readonly rawKey: string
  readonly key: string
  readonly rawValue: string
  readonly value: string
  readonly hasEquals: boolean
  readonly dirty: boolean
  readonly jsonRoot?: unknown
  readonly jsonKind?: 'trpc' | 'graphql_vars'
  readonly graphqlQueryText?: string
  readonly graphqlSpans?: readonly GraphqlLiteralSpan[]
}

interface MultipartPartFrame {
  readonly rawHeaders: string
  readonly headerSeparator: string
  readonly name: string
  readonly filename?: string
  readonly partContentType?: string
  readonly rawBody: string
  readonly isFile: boolean
  readonly isFlightControl: boolean
  readonly jsonRoot?: unknown
  readonly dirty: boolean
}

interface GraphqlLiteralSpan {
  readonly argPath: string
  readonly name: string
  readonly start: number
  readonly end: number
  readonly value: SlotValue
  readonly valueKind: 'string' | 'number' | 'boolean' | 'null'
}

type SlotTarget =
  | { readonly kind: 'path_segment'; readonly index: number }
  | { readonly kind: 'query_param'; readonly entryIndex: number }
  | { readonly kind: 'query_json'; readonly entryIndex: number; readonly jsonPath: readonly (string | number)[] }
  | { readonly kind: 'query_graphql_inline_arg'; readonly entryIndex: number; readonly spanIndex: number }
  | { readonly kind: 'body_json'; readonly jsonPath: readonly (string | number)[] }
  | { readonly kind: 'body_form'; readonly entryIndex: number }
  | { readonly kind: 'body_multipart_text'; readonly partIndex: number }
  | { readonly kind: 'body_multipart_json'; readonly partIndex: number; readonly jsonPath: readonly (string | number)[] }
  | { readonly kind: 'body_graphql_raw_arg'; readonly spanIndex: number }
  | { readonly kind: 'body_graphql_json_inline_arg'; readonly batchIndex: number | null; readonly spanIndex: number }

export interface WireFramingState {
  readonly format: WireEnvelopeFormat
  readonly rawPath: string
  readonly pathOnly: string
  readonly pathSegments: readonly string[]
  readonly rawPathSegments: readonly string[]
  readonly pathDirty: boolean
  readonly hasQueryMark: boolean
  readonly queryEntries: readonly RawKeyValueEntry[]
  readonly queryDirty: boolean
  readonly rawBody?: string
  readonly bodyDirty: boolean
  readonly jsonRoot?: unknown
  readonly formEntries?: readonly RawKeyValueEntry[]
  readonly multipart?: {
    readonly boundary: string
    readonly eol: '\r\n' | '\n'
    readonly preamble: string
    readonly epilogue: string
    readonly parts: readonly MultipartPartFrame[]
  }
  readonly graphqlRaw?: {
    readonly document: string
    readonly spans: readonly GraphqlLiteralSpan[]
  }
  readonly graphqlJsonInlineSpans?: ReadonlyMap<number, readonly GraphqlLiteralSpan[]>
  readonly trpc?: {
    readonly isBatch: boolean
    readonly batchKind?: 'object' | 'array'
    readonly superjson: boolean
  }
  readonly targets: ReadonlyMap<string, SlotTarget>
}

export interface SlotTree {
  readonly format: WireEnvelopeFormat
  readonly method: string
  readonly path: string
  readonly pathTemplate?: string
  readonly headers: Readonly<Record<string, string>>
  readonly root: SlotNode
  readonly nodes: ReadonlyMap<string, SlotNode>
  readonly leaves: readonly SlotNode[]
  readonly framing: WireFramingState
}

const TRPC_PREFIX_RE = /^\/(?:api\/)?trpc\//i
const GQL_PATH_RE = /^\/(?:api\/)?(?:graphql|gql|graphiql|graphql-api|metadata)$/i
const LEADING_METHOD_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/.*)$/i
const PARAM_TOKEN_RE = /^(?::([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\}|\[(?:\.\.\.)?([A-Za-z_][A-Za-z0-9_]*)\])$/
const BOUNDARY_QUOTED_RE = /;\s*boundary="([^"]+)"/i
const BOUNDARY_PLAIN_RE = /;\s*boundary=([^;\s]+)/i
const CD_NAME_RE = /\bname="([^"]*)"|\bname=([^;\s]+)/i
const CD_FILENAME_RE = /\bfilename="([^"]*)"|\bfilename=([^;\s]+)/i
const FLIGHT_SENTINEL_RE = /^\$(?:undefined|Infinity|-Infinity|NaN|-0|[A-Za-z@][0-9A-Za-z_:-]*)$/
const FLIGHT_CONTROL_PART_RE = /(?:^|_)\$ACTION_/
const FLIGHT_FORM_PREFIX_RE = /^(\d+)_(.+)$/
const NUMERIC_KEY_RE = /^\d+$/
const GQL_RAW_START_RE = /^(?:#[^\n]*\n|\s)*(?:query|mutation|subscription|fragment|\{)/i
const GQL_IDENT_CHAR_RE = /[A-Za-z0-9_]/
const GQL_IDENT_START_RE = /[A-Za-z_]/
const GQL_NUM_CHAR_RE = /[0-9eE.+\-]/
const MAX_JSON_DEPTH = 16

function isPlainObj(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v))
}

function isSuperJsonEnvelope(v: unknown): v is { json: unknown; meta?: unknown } {
  return isPlainObj(v) && 'json' in v && Object.keys(v).every(k => k === 'json' || k === 'meta')
}

function isNumericBatchObj(v: unknown): v is Record<string, unknown> {
  if (!isPlainObj(v)) return false
  const keys = Object.keys(v)
  return keys.length > 0 && keys.every(k => NUMERIC_KEY_RE.test(k))
}

function headerCI(headers: Readonly<Record<string, string>> | undefined, name: string): string | undefined {
  if (!headers) return undefined
  const target = name.toLowerCase()
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v
  }
  return undefined
}

function parseJsonSafe(raw: string | undefined): { ok: true; value: unknown } | { ok: false } {
  if (raw === undefined) return { ok: false }
  const t = raw.trim()
  if (!t) return { ok: false }
  try {
    return { ok: true, value: JSON.parse(t) }
  } catch {
    return { ok: false }
  }
}

function escapePathSegment(seg: string): string {
  return seg.replace(/\\/g, '\\\\').replace(/\./g, '\\.')
}

function joinSlotPath(parent: string, segment: string | number): string {
  const s = typeof segment === 'number' ? String(segment) : escapePathSegment(segment)
  return parent ? `${parent}.${s}` : s
}

function decodeUriSafe(raw: string): string {
  try {
    return decodeURIComponent(raw)
  } catch {
    return raw
  }
}

function decodeFormComponent(raw: string): string {
  return decodeUriSafe(raw.replace(/\+/g, ' '))
}

function encodeFormComponent(val: string): string {
  return encodeURIComponent(val).replace(/%20/g, '+')
}

function isScalar(v: unknown): v is SlotValue {
  return v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'
}

function stripLeadingMethod(template: string): string {
  const t = template.trim()
  const m = LEADING_METHOD_RE.exec(t)
  return m ? m[1]!.trim() : (t || '/')
}

function parseRawKvList(raw: string, formMode: boolean): RawKeyValueEntry[] {
  if (!raw) return []
  const decode = formMode ? decodeFormComponent : decodeUriSafe
  return raw.split('&').map(part => {
    const eq = part.indexOf('=')
    const rawKey = eq >= 0 ? part.slice(0, eq) : part
    const rawValue = eq >= 0 ? part.slice(eq + 1) : ''
    return {
      rawKey,
      key: decode(rawKey),
      rawValue,
      value: decode(rawValue),
      hasEquals: eq >= 0,
      dirty: false,
    }
  })
}

function extractMultipartBoundary(contentType: string | undefined, body: string | undefined): string | null {
  if (contentType) {
    const quoted = BOUNDARY_QUOTED_RE.exec(contentType)
    if (quoted?.[1]) return quoted[1]
    const plain = BOUNDARY_PLAIN_RE.exec(contentType)
    if (plain?.[1]) return plain[1]
  }
  if (body) {
    const firstDash = body.indexOf('--')
    if (firstDash >= 0) {
      const nl = body.indexOf('\n', firstDash)
      if (nl > firstDash + 2) {
        const line = body.slice(firstDash + 2, nl).replace(/\r$/, '')
        if (line && !line.endsWith('--')) return line
      }
    }
  }
  return null
}

function parseMultipartEnvelope(
  rawBody: string,
  boundary: string,
  isNextFlight: boolean,
): NonNullable<WireFramingState['multipart']> | null {
  const marker = `--${boundary}`
  const firstIdx = rawBody.indexOf(marker)
  if (firstIdx < 0) return null
  const preamble = rawBody.slice(0, firstIdx)
  let pos = firstIdx + marker.length
  const eol: '\r\n' | '\n' = rawBody.startsWith('\r\n', pos) ? '\r\n' : '\n'
  const parts: MultipartPartFrame[] = []
  let epilogue = ''

  while (pos <= rawBody.length) {
    if (rawBody.startsWith('--', pos)) {
      epilogue = rawBody.slice(pos + 2)
      break
    }
    if (rawBody.startsWith(eol, pos)) {
      pos += eol.length
    } else if (rawBody.startsWith('\n', pos)) {
      pos += 1
    } else {
      break
    }
    const nextDelimiter = `${eol}${marker}`
    const nextIdx = rawBody.indexOf(nextDelimiter, pos)
    if (nextIdx < 0) return null
    const chunk = rawBody.slice(pos, nextIdx)
    pos = nextIdx + eol.length + marker.length

    let sepIdx = chunk.indexOf('\r\n\r\n')
    let headerSeparator = '\r\n\r\n'
    if (sepIdx < 0 || (eol === '\n' && chunk.indexOf('\n\n') >= 0 && chunk.indexOf('\n\n') < sepIdx)) {
      const lfIdx = chunk.indexOf('\n\n')
      if (lfIdx >= 0) {
        sepIdx = lfIdx
        headerSeparator = '\n\n'
      }
    }
    if (sepIdx < 0) return null
    const rawHeaders = chunk.slice(0, sepIdx)
    const partBody = chunk.slice(sepIdx + headerSeparator.length)

    let partName = `part_${parts.length}`
    let filename: string | undefined
    let partContentType: string | undefined
    for (const line of rawHeaders.split(/\r?\n/)) {
      const colon = line.indexOf(':')
      if (colon <= 0) continue
      const hName = line.slice(0, colon).trim().toLowerCase()
      const hVal = line.slice(colon + 1).trim()
      if (hName === 'content-disposition') {
        const nm = CD_NAME_RE.exec(hVal)
        if (nm) partName = nm[1] ?? nm[2] ?? partName
        const fn = CD_FILENAME_RE.exec(hVal)
        if (fn) filename = fn[1] ?? fn[2]
      } else if (hName === 'content-type') {
        partContentType = hVal
      }
    }

    const isFile = filename !== undefined
    const isFlightControl = isNextFlight && FLIGHT_CONTROL_PART_RE.test(partName)
    let jsonRoot: unknown
    if (!isFile && !isFlightControl) {
      const ctJson = Boolean(partContentType && partContentType.toLowerCase().includes('json'))
      const flightNumericJson = isNextFlight && NUMERIC_KEY_RE.test(partName) && (partBody.trim().startsWith('[') || partBody.trim().startsWith('{'))
      if (ctJson || flightNumericJson) {
        const parsed = parseJsonSafe(partBody)
        if (parsed.ok && (isPlainObj(parsed.value) || Array.isArray(parsed.value))) {
          jsonRoot = parsed.value
        }
      }
    }

    parts.push({
      rawHeaders,
      headerSeparator,
      name: partName,
      ...(filename !== undefined ? { filename } : {}),
      ...(partContentType !== undefined ? { partContentType } : {}),
      rawBody: partBody,
      isFile,
      isFlightControl,
      ...(jsonRoot !== undefined ? { jsonRoot } : {}),
      dirty: false,
    })
  }

  return { boundary, eol, preamble, epilogue, parts }
}

function serializeMultipartEnvelope(mp: NonNullable<WireFramingState['multipart']>): string {
  const { boundary, eol, preamble, epilogue, parts } = mp
  let out = preamble
  for (const part of parts) {
    const body = part.dirty && part.jsonRoot !== undefined ? JSON.stringify(part.jsonRoot) : part.rawBody
    out += `--${boundary}${eol}${part.rawHeaders}${part.headerSeparator}${body}${eol}`
  }
  out += `--${boundary}--${epilogue}`
  return out
}

/**
 * Bounded, lexer-accurate GraphQL inline argument literal scanner.
 * Captures exact `[start, end)` spans of string, number, boolean, and null literals inside
 * field argument lists `( ... )` (including nested input objects & lists), skipping comments
 * and `$variable` references.
 */
function scanGraphqlInlineLiteralSpans(doc: string): GraphqlLiteralSpan[] {
  const spans: GraphqlLiteralSpan[] = []
  const seenArgPaths = new Map<string, number>()
  const len = doc.length
  let i = 0

  const skipWsAndComments = (): void => {
    while (i < len) {
      const ch = doc[i]!
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === ',') {
        i += 1
      } else if (ch === '#') {
        while (i < len && doc[i] !== '\n') i += 1
      } else {
        break
      }
    }
  }

  const readIdent = (): string | null => {
    if (i >= len || !GQL_IDENT_START_RE.test(doc[i]!)) return null
    const start = i
    i += 1
    while (i < len && GQL_IDENT_CHAR_RE.test(doc[i]!)) i += 1
    return doc.slice(start, i)
  }

  const readStringSpan = (): { start: number; end: number; value: string } | null => {
    if (doc[i] !== '"') return null
    const start = i
    if (doc.startsWith('"""', i)) {
      i += 3
      while (i < len) {
        if (doc[i] === '\\' && doc.startsWith('"""', i + 1)) {
          i += 4
          continue
        }
        if (doc.startsWith('"""', i)) {
          const rawInner = doc.slice(start + 3, i)
          i += 3
          return { start, end: i, value: rawInner }
        }
        i += 1
      }
      return null
    }
    i += 1
    while (i < len) {
      const ch = doc[i]!
      if (ch === '\\') {
        i += 2
        continue
      }
      if (ch === '"') {
        i += 1
        const rawLit = doc.slice(start, i)
        try {
          return { start, end: i, value: String(JSON.parse(rawLit)) }
        } catch {
          return { start, end: i, value: rawLit.slice(1, -1) }
        }
      }
      if (ch === '\n' || ch === '\r') return null
      i += 1
    }
    return null
  }

  const recordSpan = (keyStack: readonly string[], start: number, end: number, value: SlotValue, valueKind: GraphqlLiteralSpan['valueKind']): void => {
    const base = keyStack.map(escapePathSegment).join('.')
    const count = seenArgPaths.get(base) ?? 0
    seenArgPaths.set(base, count + 1)
    const argPath = count === 0 ? base : `${base}[${count}]`
    spans.push({ argPath, name: keyStack[keyStack.length - 1] ?? 'arg', start, end, value, valueKind })
  }

  const parseValue = (keyStack: readonly string[], depth: number): void => {
    if (depth > MAX_JSON_DEPTH) return
    skipWsAndComments()
    if (i >= len) return
    const ch = doc[i]!
    if (ch === '"') {
      const str = readStringSpan()
      if (str) recordSpan(keyStack, str.start, str.end, str.value, 'string')
      return
    }
    if (ch === '$') {
      i += 1
      readIdent()
      return
    }
    if (ch === '{') {
      i += 1
      while (i < len) {
        skipWsAndComments()
        if (i >= len || doc[i] === '}') {
          if (i < len) i += 1
          return
        }
        const field = readIdent()
        if (!field) {
          i += 1
          continue
        }
        skipWsAndComments()
        if (doc[i] === ':') {
          i += 1
          parseValue([...keyStack, field], depth + 1)
        }
      }
      return
    }
    if (ch === '[') {
      i += 1
      let idx = 0
      while (i < len) {
        skipWsAndComments()
        if (i >= len || doc[i] === ']') {
          if (i < len) i += 1
          return
        }
        const before = i
        parseValue([...keyStack, String(idx)], depth + 1)
        idx += 1
        if (i === before) i += 1
      }
      return
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      const start = i
      i += 1
      while (i < len && GQL_NUM_CHAR_RE.test(doc[i]!)) i += 1
      const rawNum = doc.slice(start, i)
      const parsed = Number(rawNum)
      if (!Number.isNaN(parsed)) recordSpan(keyStack, start, i, parsed, 'number')
      return
    }
    const wordStart = i
    const ident = readIdent()
    if (ident === 'true' || ident === 'false') {
      recordSpan(keyStack, wordStart, i, ident === 'true', 'boolean')
    } else if (ident === 'null') {
      recordSpan(keyStack, wordStart, i, null, 'null')
    }
  }

  let inSelection = false
  let braceDepth = 0
  while (i < len) {
    const ch = doc[i]!
    if (ch === '#') {
      while (i < len && doc[i] !== '\n') i += 1
      continue
    }
    if (ch === '"') {
      readStringSpan()
      continue
    }
    if (ch === '{') {
      braceDepth += 1
      inSelection = true
      i += 1
      continue
    }
    if (ch === '}') {
      braceDepth = Math.max(0, braceDepth - 1)
      i += 1
      continue
    }
    if (ch === '(') {
      i += 1
      if (!inSelection && braceDepth === 0) {
        // Skip operation variable definitions `query Foo($id: ID!)`
        let parenDepth = 1
        while (i < len && parenDepth > 0) {
          if (doc[i] === '"') { readStringSpan(); continue }
          if (doc[i] === '#') { while (i < len && doc[i] !== '\n') i += 1; continue }
          if (doc[i] === '(') parenDepth += 1
          else if (doc[i] === ')') parenDepth -= 1
          i += 1
        }
        continue
      }
      // Inside selection set argument list `(arg1: ..., arg2: ...)`
      while (i < len) {
        skipWsAndComments()
        if (i >= len || doc[i] === ')') {
          if (i < len) i += 1
          break
        }
        const argName = readIdent()
        if (!argName) {
          i += 1
          continue
        }
        skipWsAndComments()
        if (doc[i] === ':') {
          i += 1
          parseValue([argName], 1)
        }
      }
      continue
    }
    i += 1
  }

  return spans
}

function formatGraphqlLiteral(nextValue: SlotValue, originalKind: GraphqlLiteralSpan['valueKind']): string {
  if (typeof nextValue === 'string') return JSON.stringify(nextValue)
  if (typeof nextValue === 'number') return originalKind === 'string' ? JSON.stringify(String(nextValue)) : String(nextValue)
  if (typeof nextValue === 'boolean') return originalKind === 'string' ? JSON.stringify(String(nextValue)) : (nextValue ? 'true' : 'false')
  return 'null'
}

function setJsonAtPath(root: unknown, jsonPath: readonly (string | number)[], nextValue: SlotValue): unknown {
  if (jsonPath.length === 0) return nextValue
  const [head, ...rest] = jsonPath
  if (Array.isArray(root)) {
    const idx = typeof head === 'number' ? head : Number(head)
    if (!Number.isInteger(idx) || idx < 0 || idx >= root.length) {
      throw new Error(`slot-codec: array index out of bounds at "${String(head)}"`)
    }
    const copy = [...root]
    copy[idx] = setJsonAtPath(copy[idx], rest, nextValue)
    return copy
  }
  if (isPlainObj(root)) {
    const key = String(head)
    if (rest.length > 0 && !(key in root)) {
      throw new Error(`slot-codec: missing intermediate object key "${key}"`)
    }
    const copy: Record<string, unknown> = {}
    let replaced = false
    for (const [k, v] of Object.entries(root)) {
      if (k === key) {
        copy[k] = setJsonAtPath(v, rest, nextValue)
        replaced = true
      } else {
        copy[k] = v
      }
    }
    if (!replaced) copy[key] = setJsonAtPath(undefined, rest, nextValue)
    return copy
  }
  throw new Error(`slot-codec: cannot traverse non-container at "${String(head)}"`)
}

function getJsonAtPath(root: unknown, jsonPath: readonly (string | number)[]): unknown {
  let cur: unknown = root
  for (const seg of jsonPath) {
    if (Array.isArray(cur)) {
      const idx = typeof seg === 'number' ? seg : Number(seg)
      if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return undefined
      cur = cur[idx]
    } else if (isPlainObj(cur)) {
      const key = String(seg)
      if (!(key in cur)) return undefined
      cur = cur[key]
    } else {
      return undefined
    }
  }
  return cur
}

function unescapeSegment(raw: string): string {
  return raw.replace(/\\(.)/g, '$1')
}

function splitLastSegment(slotPath: string): { parent: string; key: string } | null {
  for (let i = slotPath.length - 1; i >= 0; i -= 1) {
    if (slotPath[i] === '.') {
      let backslashes = 0
      for (let j = i - 1; j >= 0 && slotPath[j] === '\\'; j -= 1) backslashes += 1
      if (backslashes % 2 === 0) {
        return { parent: slotPath.slice(0, i), key: unescapeSegment(slotPath.slice(i + 1)) }
      }
    }
  }
  return null
}

function detectFormat(input: WireEnvelopeInput, pathOnly: string, queryEntries: readonly RawKeyValueEntry[]): WireEnvelopeFormat {
  const ct = (headerCI(input.headers, 'content-type') ?? '').toLowerCase()
  const hasNextAction = Boolean(headerCI(input.headers, 'next-action')?.trim()) || input.transport === 'next-action'
  const isMultipart = ct.includes('multipart/form-data') || (!ct && Boolean(input.body?.trimStart().startsWith('--')) && extractMultipartBoundary(ct, input.body) !== null)

  if (hasNextAction) {
    return isMultipart ? 'next-flight-multipart' : 'next-flight-array'
  }

  const isTrpc = input.transport === 'trpc' || TRPC_PREFIX_RE.test(pathOnly)
  if (isTrpc) {
    const method = input.method.toUpperCase()
    const rawPayload = method === 'GET'
      ? parseJsonSafe(queryEntries.find(e => e.key === 'input')?.value)
      : parseJsonSafe(input.body)
    const batchQuery = queryEntries.some(e => e.key === 'batch' && (e.value === '1' || e.value === 'true'))
    const segs = pathOnly.split('/').filter(Boolean)
    const commaBatch = (segs[segs.length - 1] ?? '').includes(',')
    if (rawPayload.ok) {
      if (batchQuery || commaBatch || Array.isArray(rawPayload.value) || isNumericBatchObj(rawPayload.value)) {
        return 'trpc-batch'
      }
      if (isSuperJsonEnvelope(rawPayload.value)) return 'trpc-superjson'
      return 'trpc-json'
    }
    return batchQuery || commaBatch ? 'trpc-batch' : 'trpc-json'
  }

  if (isMultipart) return 'multipart'
  if (ct.includes('application/x-www-form-urlencoded')) return 'form-urlencoded'

  const parsedBody = parseJsonSafe(input.body)
  const isGqlCt = ct.includes('application/graphql')
  const isGqlHint = input.transport === 'graphql' || GQL_PATH_RE.test(pathOnly)
  const bodyLooksGqlJson = parsedBody.ok && (
    (isPlainObj(parsedBody.value) && typeof parsedBody.value.query === 'string') ||
    (Array.isArray(parsedBody.value) && parsedBody.value.length > 0 && isPlainObj(parsedBody.value[0]) && typeof parsedBody.value[0].query === 'string')
  )
  const queryLooksGql = input.method.toUpperCase() === 'GET' && queryEntries.some(e => e.key === 'query' || e.key === 'variables')

  if (isGqlCt) return 'graphql-raw'
  if (bodyLooksGqlJson) return 'graphql-json'
  if (isGqlHint) {
    if (input.body?.trim()) {
      if (parsedBody.ok) return 'graphql-json'
      if (GQL_RAW_START_RE.test(input.body)) return 'graphql-raw'
    }
    if (queryLooksGql) return 'graphql-json'
    return 'graphql-json'
  }

  if (parsedBody.ok) return 'json'
  if (ct.includes('application/json') || ct.includes('+json')) return 'json'
  return 'empty'
}

interface BuildIndexCtx {
  readonly nodes: Map<string, SlotNode>
  readonly leaves: SlotNode[]
  readonly targets: Map<string, SlotTarget>
}

function buildJsonSubtree(
  value: unknown,
  slotPath: string,
  name: string,
  location: SlotLocation,
  jsonPath: readonly (string | number)[],
  makeTarget: (jp: readonly (string | number)[]) => SlotTarget,
  ctx: BuildIndexCtx,
  extraMeta?: Readonly<Record<string, unknown>>,
  opts?: { readonly skipKeys?: ReadonlySet<string>; readonly markFlightSentinels?: boolean; readonly depth?: number },
): SlotNode {
  const depth = opts?.depth ?? 0
  if (isScalar(value) || depth >= MAX_JSON_DEPTH) {
    const flightSentinel = Boolean(opts?.markFlightSentinels && typeof value === 'string' && FLIGHT_SENTINEL_RE.test(value))
    const meta = extraMeta || flightSentinel
      ? { ...(extraMeta ?? {}), ...(flightSentinel ? { flightSentinel: true } : {}) }
      : undefined
    const node: SlotNode = {
      path: slotPath,
      name,
      location,
      kind: 'scalar',
      value: isScalar(value) ? value : String(value),
      mutable: true,
      ...(meta ? { meta } : {}),
    }
    ctx.nodes.set(slotPath, node)
    ctx.targets.set(slotPath, makeTarget(jsonPath))
    ctx.leaves.push(node)
    return node
  }

  if (Array.isArray(value)) {
    const children: SlotNode[] = []
    for (let i = 0; i < value.length; i += 1) {
      children.push(
        buildJsonSubtree(
          value[i],
          joinSlotPath(slotPath, i),
          String(i),
          location,
          [...jsonPath, i],
          makeTarget,
          ctx,
          extraMeta,
          { ...opts, depth: depth + 1 },
        ),
      )
    }
    const node: SlotNode = {
      path: slotPath,
      name,
      location,
      kind: 'array',
      mutable: false,
      children,
      ...(extraMeta ? { meta: extraMeta } : {}),
    }
    ctx.nodes.set(slotPath, node)
    ctx.targets.set(slotPath, makeTarget(jsonPath))
    return node
  }

  const children: SlotNode[] = []
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (opts?.skipKeys?.has(k)) continue
    children.push(
      buildJsonSubtree(
        v,
        joinSlotPath(slotPath, k),
        k,
        location,
        [...jsonPath, k],
        makeTarget,
        ctx,
        extraMeta,
        { ...opts, depth: depth + 1 },
      ),
    )
  }
  const node: SlotNode = {
    path: slotPath,
    name,
    location,
    kind: 'object',
    mutable: false,
    children,
    ...(extraMeta ? { meta: extraMeta } : {}),
  }
  ctx.nodes.set(slotPath, node)
  ctx.targets.set(slotPath, makeTarget(jsonPath))
  return node
}

function buildTrpcPayloadNode(
  value: unknown,
  slotPath: string,
  name: string,
  location: SlotLocation,
  jsonPath: readonly (string | number)[],
  makeTarget: (jp: readonly (string | number)[]) => SlotTarget,
  ctx: BuildIndexCtx,
  isBatch: boolean,
  batchIndex?: string,
): SlotNode {
  if (isBatch && batchIndex === undefined) {
    if (Array.isArray(value)) {
      const children = value.map((item, idx) =>
        buildTrpcPayloadNode(item, joinSlotPath(slotPath, idx), String(idx), location, [...jsonPath, idx], makeTarget, ctx, true, String(idx)),
      )
      const node: SlotNode = { path: slotPath, name, location, kind: 'array', mutable: false, children, meta: { trpc: true, batch: true } }
      ctx.nodes.set(slotPath, node)
      ctx.targets.set(slotPath, makeTarget(jsonPath))
      return node
    }
    if (isNumericBatchObj(value)) {
      const children = Object.keys(value).map(k =>
        buildTrpcPayloadNode(value[k], joinSlotPath(slotPath, k), k, location, [...jsonPath, k], makeTarget, ctx, true, k),
      )
      const node: SlotNode = { path: slotPath, name, location, kind: 'object', mutable: false, children, meta: { trpc: true, batch: true } }
      ctx.nodes.set(slotPath, node)
      ctx.targets.set(slotPath, makeTarget(jsonPath))
      return node
    }
  }

  if (isSuperJsonEnvelope(value)) {
    const metaInfo: Record<string, unknown> = { trpc: true, superjson: true, ...(batchIndex !== undefined ? { batchIndex } : {}) }
    const inner = buildJsonSubtree(
      value.json,
      joinSlotPath(slotPath, 'json'),
      isScalar(value.json) ? 'input' : 'json',
      location,
      [...jsonPath, 'json'],
      makeTarget,
      ctx,
      metaInfo,
    )
    const node: SlotNode = {
      path: slotPath,
      name,
      location,
      kind: 'object',
      mutable: false,
      children: [inner],
      meta: metaInfo,
    }
    ctx.nodes.set(slotPath, node)
    ctx.targets.set(slotPath, makeTarget(jsonPath))
    return node
  }

  const metaInfo: Record<string, unknown> = { trpc: true, superjson: false, ...(batchIndex !== undefined ? { batchIndex } : {}) }
  return buildJsonSubtree(value, slotPath, isScalar(value) ? 'input' : name, location, jsonPath, makeTarget, ctx, metaInfo)
}

function buildGraphqlOpNode(
  env: Record<string, unknown>,
  slotPath: string,
  name: string,
  jsonPath: readonly (string | number)[],
  batchIndex: number | null,
  inlineSpans: readonly GraphqlLiteralSpan[],
  ctx: BuildIndexCtx,
): SlotNode {
  const children: SlotNode[] = []
  const baseMeta: Record<string, unknown> = { graphql: true, ...(batchIndex !== null ? { batchIndex } : {}) }
  if (isPlainObj(env.variables)) {
    children.push(
      buildJsonSubtree(
        env.variables,
        joinSlotPath(slotPath, 'variables'),
        'variables',
        'body',
        [...jsonPath, 'variables'],
        jp => ({ kind: 'body_json', jsonPath: jp }),
        ctx,
        { ...baseMeta, graphqlVariable: true },
      ),
    )
  }
  if (inlineSpans.length > 0) {
    const argChildren: SlotNode[] = []
    inlineSpans.forEach((sp, spanIdx) => {
      const p = `${slotPath}.query.arg.${sp.argPath}`
      const leaf: SlotNode = {
        path: p,
        name: sp.name,
        location: 'body',
        kind: 'scalar',
        value: sp.value,
        mutable: true,
        meta: { ...baseMeta, graphqlInlineArg: true },
      }
      ctx.nodes.set(p, leaf)
      ctx.targets.set(p, { kind: 'body_graphql_json_inline_arg', batchIndex, spanIndex: spanIdx })
      ctx.leaves.push(leaf)
      argChildren.push(leaf)
    })
    const argGroupPath = `${slotPath}.query.arg`
    const argGroup: SlotNode = {
      path: argGroupPath,
      name: 'arg',
      location: 'body',
      kind: 'object',
      mutable: false,
      children: argChildren,
      meta: { ...baseMeta, graphqlInlineArg: true },
    }
    ctx.nodes.set(argGroupPath, argGroup)
    children.push(argGroup)
  }
  const node: SlotNode = {
    path: slotPath,
    name,
    location: 'body',
    kind: 'object',
    mutable: false,
    children,
    meta: baseMeta,
  }
  ctx.nodes.set(slotPath, node)
  ctx.targets.set(slotPath, { kind: 'body_json', jsonPath })
  return node
}

function buildTreeFromFraming(
  method: string,
  pathTemplate: string | undefined,
  headers: Readonly<Record<string, string>>,
  baseFraming: Omit<WireFramingState, 'targets'>,
): SlotTree {
  const ctx: BuildIndexCtx = { nodes: new Map(), leaves: [], targets: new Map() }
  const rootChildren: SlotNode[] = []

  // 1. Path segment slots
  const tplSegs = pathTemplate ? (stripLeadingMethod(pathTemplate).split('?')[0] ?? '').split('/').filter(Boolean) : []
  if (baseFraming.pathSegments.length > 0) {
    const pathChildren: SlotNode[] = []
    baseFraming.pathSegments.forEach((seg, idx) => {
      const tplMatch = tplSegs.length === baseFraming.pathSegments.length ? PARAM_TOKEN_RE.exec(tplSegs[idx] ?? '') : null
      const paramName = tplMatch ? (tplMatch[1] ?? tplMatch[2] ?? tplMatch[3] ?? String(idx)) : undefined
      const p = `path.${idx}`
      const node: SlotNode = {
        path: p,
        name: paramName ?? String(idx),
        location: 'path',
        kind: 'scalar',
        value: seg,
        mutable: true,
        meta: { pathSegmentIndex: idx, ...(paramName ? { paramName, isTemplateParam: true } : {}) },
      }
      ctx.nodes.set(p, node)
      ctx.targets.set(p, { kind: 'path_segment', index: idx })
      ctx.leaves.push(node)
      pathChildren.push(node)
    })
    const pathNode: SlotNode = { path: 'path', name: 'path', location: 'path', kind: 'array', mutable: false, children: pathChildren }
    ctx.nodes.set('path', pathNode)
    rootChildren.push(pathNode)
  }

  // 2. Query parameter slots
  if (baseFraming.queryEntries.length > 0) {
    const queryChildren: SlotNode[] = []
    const seenKeys = new Map<string, number>()
    baseFraming.queryEntries.forEach((entry, idx) => {
      const occ = seenKeys.get(entry.key) ?? 0
      seenKeys.set(entry.key, occ + 1)
      const basePath = joinSlotPath('query', entry.key)
      const slotPath = occ === 0 ? basePath : `${basePath}[${occ}]`

      if (entry.jsonKind === 'trpc' && entry.jsonRoot !== undefined) {
        const isBatch = Boolean(baseFraming.trpc?.isBatch)
        queryChildren.push(
          buildTrpcPayloadNode(
            entry.jsonRoot,
            slotPath,
            entry.key,
            'query',
            [],
            jp => ({ kind: 'query_json', entryIndex: idx, jsonPath: jp }),
            ctx,
            isBatch,
          ),
        )
        return
      }
      if (entry.jsonKind === 'graphql_vars' && isPlainObj(entry.jsonRoot)) {
        queryChildren.push(
          buildJsonSubtree(
            entry.jsonRoot,
            slotPath,
            entry.key,
            'query',
            [],
            jp => ({ kind: 'query_json', entryIndex: idx, jsonPath: jp }),
            ctx,
            { graphql: true, graphqlVariable: true },
          ),
        )
        return
      }
      if (entry.graphqlSpans && entry.graphqlSpans.length > 0) {
        const argChildren: SlotNode[] = []
        entry.graphqlSpans.forEach((sp, spanIdx) => {
          const p = `${slotPath}.arg.${sp.argPath}`
          const leaf: SlotNode = {
            path: p,
            name: sp.name,
            location: 'query',
            kind: 'scalar',
            value: sp.value,
            mutable: true,
            meta: { graphql: true, graphqlInlineArg: true },
          }
          ctx.nodes.set(p, leaf)
          ctx.targets.set(p, { kind: 'query_graphql_inline_arg', entryIndex: idx, spanIndex: spanIdx })
          ctx.leaves.push(leaf)
          argChildren.push(leaf)
        })
        const qNode: SlotNode = { path: slotPath, name: entry.key, location: 'query', kind: 'object', mutable: false, children: argChildren, meta: { graphql: true } }
        ctx.nodes.set(slotPath, qNode)
        queryChildren.push(qNode)
        return
      }

      const leaf: SlotNode = {
        path: slotPath,
        name: entry.key,
        location: 'query',
        kind: 'scalar',
        value: entry.value,
        mutable: true,
      }
      ctx.nodes.set(slotPath, leaf)
      ctx.targets.set(slotPath, { kind: 'query_param', entryIndex: idx })
      ctx.leaves.push(leaf)
      queryChildren.push(leaf)
    })
    const queryNode: SlotNode = { path: 'query', name: 'query', location: 'query', kind: 'object', mutable: false, children: queryChildren }
    ctx.nodes.set('query', queryNode)
    rootChildren.push(queryNode)
  }

  // 3. Body slots according to detected format
  const fmt = baseFraming.format
  if (fmt === 'json' && baseFraming.jsonRoot !== undefined) {
    rootChildren.push(
      buildJsonSubtree(baseFraming.jsonRoot, 'body', 'body', 'body', [], jp => ({ kind: 'body_json', jsonPath: jp }), ctx),
    )
  } else if (fmt === 'next-flight-array' && baseFraming.jsonRoot !== undefined) {
    rootChildren.push(
      buildJsonSubtree(
        baseFraming.jsonRoot,
        'body',
        'body',
        'body',
        [],
        jp => ({ kind: 'body_json', jsonPath: jp }),
        ctx,
        { nextFlight: true },
        { markFlightSentinels: true },
      ),
    )
  } else if ((fmt === 'trpc-json' || fmt === 'trpc-superjson' || fmt === 'trpc-batch') && baseFraming.jsonRoot !== undefined) {
    rootChildren.push(
      buildTrpcPayloadNode(
        baseFraming.jsonRoot,
        'body',
        'body',
        'body',
        [],
        jp => ({ kind: 'body_json', jsonPath: jp }),
        ctx,
        Boolean(baseFraming.trpc?.isBatch),
      ),
    )
  } else if (fmt === 'graphql-json' && baseFraming.jsonRoot !== undefined) {
    const spansMap = baseFraming.graphqlJsonInlineSpans
    if (Array.isArray(baseFraming.jsonRoot)) {
      const children: SlotNode[] = []
      baseFraming.jsonRoot.forEach((item, idx) => {
        if (isPlainObj(item)) {
          children.push(buildGraphqlOpNode(item, joinSlotPath('body', idx), String(idx), [idx], idx, spansMap?.get(idx) ?? [], ctx))
        }
      })
      const bodyNode: SlotNode = { path: 'body', name: 'body', location: 'body', kind: 'array', mutable: false, children, meta: { graphql: true, batch: true } }
      ctx.nodes.set('body', bodyNode)
      ctx.targets.set('body', { kind: 'body_json', jsonPath: [] })
      rootChildren.push(bodyNode)
    } else if (isPlainObj(baseFraming.jsonRoot)) {
      rootChildren.push(buildGraphqlOpNode(baseFraming.jsonRoot, 'body', 'body', [], null, spansMap?.get(0) ?? [], ctx))
    }
  } else if (fmt === 'graphql-raw' && baseFraming.graphqlRaw) {
    const argChildren: SlotNode[] = []
    baseFraming.graphqlRaw.spans.forEach((sp, spanIdx) => {
      const p = `body.args.${sp.argPath}`
      const leaf: SlotNode = {
        path: p,
        name: sp.name,
        location: 'body',
        kind: 'scalar',
        value: sp.value,
        mutable: true,
        meta: { graphql: true, graphqlRaw: true, graphqlInlineArg: true },
      }
      ctx.nodes.set(p, leaf)
      ctx.targets.set(p, { kind: 'body_graphql_raw_arg', spanIndex: spanIdx })
      ctx.leaves.push(leaf)
      argChildren.push(leaf)
    })
    const argsNode: SlotNode = { path: 'body.args', name: 'args', location: 'body', kind: 'object', mutable: false, children: argChildren, meta: { graphql: true, graphqlRaw: true } }
    ctx.nodes.set('body.args', argsNode)
    const bodyNode: SlotNode = { path: 'body', name: 'body', location: 'body', kind: 'object', mutable: false, children: [argsNode], meta: { graphql: true, graphqlRaw: true } }
    ctx.nodes.set('body', bodyNode)
    rootChildren.push(bodyNode)
  } else if (fmt === 'form-urlencoded' && baseFraming.formEntries) {
    const formChildren: SlotNode[] = []
    const seenKeys = new Map<string, number>()
    baseFraming.formEntries.forEach((entry, idx) => {
      const occ = seenKeys.get(entry.key) ?? 0
      seenKeys.set(entry.key, occ + 1)
      const basePath = joinSlotPath('body', entry.key)
      const slotPath = occ === 0 ? basePath : `${basePath}[${occ}]`
      const leaf: SlotNode = {
        path: slotPath,
        name: entry.key,
        location: 'body',
        kind: 'scalar',
        value: entry.value,
        mutable: true,
        meta: { formUrlencoded: true },
      }
      ctx.nodes.set(slotPath, leaf)
      ctx.targets.set(slotPath, { kind: 'body_form', entryIndex: idx })
      ctx.leaves.push(leaf)
      formChildren.push(leaf)
    })
    const bodyNode: SlotNode = { path: 'body', name: 'body', location: 'body', kind: 'object', mutable: false, children: formChildren, meta: { formUrlencoded: true } }
    ctx.nodes.set('body', bodyNode)
    rootChildren.push(bodyNode)
  } else if ((fmt === 'multipart' || fmt === 'next-flight-multipart') && baseFraming.multipart) {
    const isFlight = fmt === 'next-flight-multipart'
    const partChildren: SlotNode[] = []
    const seenNames = new Map<string, number>()
    baseFraming.multipart.parts.forEach((part, idx) => {
      const occ = seenNames.get(part.name) ?? 0
      seenNames.set(part.name, occ + 1)
      const basePath = joinSlotPath('body', part.name)
      const slotPath = occ === 0 ? basePath : `${basePath}[${occ}]`

      const flightPrefixMatch = isFlight ? FLIGHT_FORM_PREFIX_RE.exec(part.name) : null
      const basePartMeta: Record<string, unknown> = {
        multipart: true,
        partName: part.name,
        ...(part.partContentType ? { partContentType: part.partContentType } : {}),
        ...(part.filename !== undefined ? { filename: part.filename } : {}),
        ...(isFlight ? { nextFlight: true } : {}),
        ...(part.isFlightControl ? { flightControlPart: true } : {}),
        ...(flightPrefixMatch ? { flightFieldPrefix: `${flightPrefixMatch[1]}_`, logicalFieldName: flightPrefixMatch[2] } : {}),
      }

      if (part.isFile) {
        const fileNode: SlotNode = {
          path: slotPath,
          name: part.name,
          location: 'body',
          kind: 'file',
          mutable: false,
          meta: basePartMeta,
        }
        ctx.nodes.set(slotPath, fileNode)
        partChildren.push(fileNode)
        return
      }

      if (part.isFlightControl) {
        const ctrlNode: SlotNode = {
          path: slotPath,
          name: part.name,
          location: 'body',
          kind: 'scalar',
          value: part.rawBody,
          mutable: false,
          meta: basePartMeta,
        }
        ctx.nodes.set(slotPath, ctrlNode)
        partChildren.push(ctrlNode)
        return
      }

      if (part.jsonRoot !== undefined) {
        partChildren.push(
          buildJsonSubtree(
            part.jsonRoot,
            slotPath,
            part.name,
            'body',
            [],
            jp => ({ kind: 'body_multipart_json', partIndex: idx, jsonPath: jp }),
            ctx,
            basePartMeta,
            { markFlightSentinels: isFlight },
          ),
        )
        return
      }

      const leaf: SlotNode = {
        path: slotPath,
        name: part.name,
        location: 'body',
        kind: 'scalar',
        value: part.rawBody,
        mutable: true,
        meta: basePartMeta,
      }
      ctx.nodes.set(slotPath, leaf)
      ctx.targets.set(slotPath, { kind: 'body_multipart_text', partIndex: idx })
      ctx.leaves.push(leaf)
      partChildren.push(leaf)
    })
    const bodyNode: SlotNode = {
      path: 'body',
      name: 'body',
      location: 'body',
      kind: 'object',
      mutable: false,
      children: partChildren,
      meta: { multipart: true, boundary: baseFraming.multipart.boundary, ...(isFlight ? { nextFlight: true } : {}) },
    }
    ctx.nodes.set('body', bodyNode)
    rootChildren.push(bodyNode)
  }

  const root: SlotNode = {
    path: '',
    name: 'root',
    location: 'body',
    kind: 'object',
    mutable: false,
    children: rootChildren,
  }
  const framing: WireFramingState = { ...baseFraming, targets: ctx.targets }
  const encodedPath = serializePathFromFraming(framing)

  return {
    format: fmt,
    method: method.toUpperCase(),
    path: encodedPath,
    ...(pathTemplate !== undefined ? { pathTemplate } : {}),
    headers,
    root,
    nodes: ctx.nodes,
    leaves: ctx.leaves,
    framing,
  }
}

function serializePathFromFraming(framing: Omit<WireFramingState, 'targets'>): string {
  if (!framing.pathDirty && !framing.queryDirty) return framing.rawPath
  const pathPart = framing.pathDirty
    ? (framing.rawPathSegments.length > 0 ? `/${framing.rawPathSegments.join('/')}` : '/')
    : framing.pathOnly
  if (framing.queryEntries.length === 0) return framing.hasQueryMark && !framing.queryDirty ? `${pathPart}?` : pathPart
  const qs = framing.queryEntries.map(e => (e.hasEquals ? `${e.rawKey}=${e.rawValue}` : e.rawKey)).join('&')
  return `${pathPart}?${qs}`
}

function computeGraphqlJsonInlineSpans(jsonRoot: unknown): Map<number, readonly GraphqlLiteralSpan[]> {
  const map = new Map<number, readonly GraphqlLiteralSpan[]>()
  if (Array.isArray(jsonRoot)) {
    jsonRoot.forEach((item, idx) => {
      if (isPlainObj(item) && typeof item.query === 'string') {
        const spans = scanGraphqlInlineLiteralSpans(item.query)
        if (spans.length > 0) map.set(idx, spans)
      }
    })
  } else if (isPlainObj(jsonRoot) && typeof jsonRoot.query === 'string') {
    const spans = scanGraphqlInlineLiteralSpans(jsonRoot.query)
    if (spans.length > 0) map.set(0, spans)
  }
  return map
}

/**
 * Decode an HTTP wire request into a structured, bidirectional `SlotTree` preserving exact
 * media-type and protocol envelope framing (multipart boundaries, Next.js Flight, GraphQL,
 * tRPC SuperJSON/batch, form-urlencoded, JSON, path segments, and query parameters).
 */
export function decodeWireEnvelope(req: WireEnvelopeInput): SlotTree {
  const method = req.method.toUpperCase()
  const headers: Record<string, string> = req.headers ? { ...req.headers } : {}
  const qIdx = req.path.indexOf('?')
  const pathOnly = qIdx >= 0 ? req.path.slice(0, qIdx) : req.path
  const rawQs = qIdx >= 0 ? req.path.slice(qIdx + 1) : ''
  const rawPathSegments = pathOnly.split('/').filter(Boolean)
  const pathSegments = rawPathSegments.map(decodeUriSafe)
  const queryEntries = parseRawKvList(rawQs, false)
  const format = detectFormat(req, pathOnly, queryEntries)

  let jsonRoot: unknown
  let formEntries: RawKeyValueEntry[] | undefined
  let multipart: WireFramingState['multipart']
  let graphqlRaw: WireFramingState['graphqlRaw']
  let graphqlJsonInlineSpans: Map<number, readonly GraphqlLiteralSpan[]> | undefined
  let trpcMeta: WireFramingState['trpc']

  if (format === 'trpc-json' || format === 'trpc-superjson' || format === 'trpc-batch') {
    const isBatch = format === 'trpc-batch'
    if (method === 'GET') {
      const idx = queryEntries.findIndex(e => e.key === 'input')
      if (idx >= 0) {
        const parsed = parseJsonSafe(queryEntries[idx]!.value)
        if (parsed.ok) {
          const val = parsed.value
          const unwrapped = isNumericBatchObj(val) ? val['0'] : Array.isArray(val) ? val[0] : val
          trpcMeta = {
            isBatch,
            ...(isBatch ? { batchKind: Array.isArray(val) ? 'array' : 'object' } : {}),
            superjson: isSuperJsonEnvelope(unwrapped),
          }
          queryEntries[idx] = { ...queryEntries[idx]!, jsonRoot: val, jsonKind: 'trpc' }
        }
      }
    } else {
      const parsed = parseJsonSafe(req.body)
      if (parsed.ok) {
        jsonRoot = parsed.value
        const unwrapped = isNumericBatchObj(jsonRoot) ? jsonRoot['0'] : Array.isArray(jsonRoot) ? jsonRoot[0] : jsonRoot
        trpcMeta = {
          isBatch,
          ...(isBatch ? { batchKind: Array.isArray(jsonRoot) ? 'array' : 'object' } : {}),
          superjson: isSuperJsonEnvelope(unwrapped),
        }
      }
    }
  } else if (format === 'graphql-json') {
    const parsed = parseJsonSafe(req.body)
    if (parsed.ok) {
      jsonRoot = parsed.value
      graphqlJsonInlineSpans = computeGraphqlJsonInlineSpans(jsonRoot)
    }
    if (method === 'GET') {
      const varIdx = queryEntries.findIndex(e => e.key === 'variables')
      if (varIdx >= 0) {
        const parsedVars = parseJsonSafe(queryEntries[varIdx]!.value)
        if (parsedVars.ok && isPlainObj(parsedVars.value)) {
          queryEntries[varIdx] = { ...queryEntries[varIdx]!, jsonRoot: parsedVars.value, jsonKind: 'graphql_vars' }
        }
      }
      const qParamIdx = queryEntries.findIndex(e => e.key === 'query')
      if (qParamIdx >= 0 && queryEntries[qParamIdx]!.value.trim()) {
        const spans = scanGraphqlInlineLiteralSpans(queryEntries[qParamIdx]!.value)
        if (spans.length > 0) {
          queryEntries[qParamIdx] = { ...queryEntries[qParamIdx]!, graphqlQueryText: queryEntries[qParamIdx]!.value, graphqlSpans: spans }
        }
      }
    }
  } else if (format === 'graphql-raw') {
    const doc = req.body ?? ''
    graphqlRaw = { document: doc, spans: scanGraphqlInlineLiteralSpans(doc) }
  } else if (format === 'form-urlencoded') {
    formEntries = parseRawKvList(req.body ?? '', true)
  } else if (format === 'multipart' || format === 'next-flight-multipart') {
    const ct = headerCI(headers, 'content-type')
    const boundary = extractMultipartBoundary(ct, req.body)
    if (boundary && req.body !== undefined) {
      const parsedMp = parseMultipartEnvelope(req.body, boundary, format === 'next-flight-multipart')
      if (parsedMp) multipart = parsedMp
    }
  } else if (format === 'json' || format === 'next-flight-array') {
    const parsed = parseJsonSafe(req.body)
    if (parsed.ok) jsonRoot = parsed.value
  }

  return buildTreeFromFraming(method, req.pathTemplate, headers, {
    format,
    rawPath: req.path,
    pathOnly,
    pathSegments,
    rawPathSegments,
    pathDirty: false,
    hasQueryMark: qIdx >= 0,
    queryEntries,
    queryDirty: false,
    ...(req.body !== undefined ? { rawBody: req.body } : {}),
    bodyDirty: false,
    ...(jsonRoot !== undefined ? { jsonRoot } : {}),
    ...(formEntries !== undefined ? { formEntries } : {}),
    ...(multipart !== undefined ? { multipart } : {}),
    ...(graphqlRaw !== undefined ? { graphqlRaw } : {}),
    ...(graphqlJsonInlineSpans !== undefined ? { graphqlJsonInlineSpans } : {}),
    ...(trpcMeta !== undefined ? { trpc: trpcMeta } : {}),
  })
}

/**
 * Pure, immutable slot patch: returns a new `SlotTree` with `slotPath` updated to `nextValue`
 * while preserving every sibling slot and all wire framing metadata.
 */
export function patchWireSlot(tree: SlotTree, slotPath: string, nextValue: SlotValue): SlotTree {
  const f = tree.framing
  let target = f.targets.get(slotPath)

  // Allow upserting a key onto an existing JSON object container (e.g. empty tRPC `{ json: {} }`)
  // or appending a new field onto a form-urlencoded body.
  if (!target) {
    const split = splitLastSegment(slotPath)
    if (split) {
      const parentTarget = f.targets.get(split.parent)
      if (parentTarget?.kind === 'body_json') {
        const parentVal = getJsonAtPath(f.jsonRoot, parentTarget.jsonPath)
        if (isPlainObj(parentVal)) {
          target = { kind: 'body_json', jsonPath: [...parentTarget.jsonPath, split.key] }
        }
      } else if (parentTarget?.kind === 'query_json') {
        const entry = f.queryEntries[parentTarget.entryIndex]
        const parentVal = entry ? getJsonAtPath(entry.jsonRoot, parentTarget.jsonPath) : undefined
        if (isPlainObj(parentVal)) {
          target = { kind: 'query_json', entryIndex: parentTarget.entryIndex, jsonPath: [...parentTarget.jsonPath, split.key] }
        }
      } else if (parentTarget?.kind === 'body_multipart_json') {
        const part = f.multipart?.parts[parentTarget.partIndex]
        const parentVal = part ? getJsonAtPath(part.jsonRoot, parentTarget.jsonPath) : undefined
        if (isPlainObj(parentVal)) {
          target = { kind: 'body_multipart_json', partIndex: parentTarget.partIndex, jsonPath: [...parentTarget.jsonPath, split.key] }
        }
      } else if (split.parent === 'body' && f.format === 'form-urlencoded' && f.formEntries) {
        const strVal = String(nextValue ?? '')
        const nextFormEntries: RawKeyValueEntry[] = [
          ...f.formEntries,
          {
            rawKey: encodeFormComponent(split.key),
            key: split.key,
            rawValue: encodeFormComponent(strVal),
            value: strVal,
            hasEquals: true,
            dirty: true,
          },
        ]
        return buildTreeFromFraming(tree.method, tree.pathTemplate, tree.headers, {
          ...f,
          formEntries: nextFormEntries,
          bodyDirty: true,
        })
      }
    }
  }

  if (!target) {
    throw new Error(`slot-codec: unknown or non-patchable slot path "${slotPath}" in ${tree.format} envelope`)
  }

  if (target.kind === 'path_segment') {
    const strVal = String(nextValue ?? '')
    const nextSegs = [...f.pathSegments]
    const nextRawSegs = [...f.rawPathSegments]
    nextSegs[target.index] = strVal
    nextRawSegs[target.index] = encodeURIComponent(strVal)
    return buildTreeFromFraming(tree.method, tree.pathTemplate, tree.headers, {
      ...f,
      pathSegments: nextSegs,
      rawPathSegments: nextRawSegs,
      pathDirty: true,
    })
  }

  if (target.kind === 'query_param') {
    const strVal = String(nextValue ?? '')
    const nextEntries = f.queryEntries.map((e, i) =>
      i === target.entryIndex ? { ...e, value: strVal, rawValue: encodeURIComponent(strVal), hasEquals: true, dirty: true } : e,
    )
    return buildTreeFromFraming(tree.method, tree.pathTemplate, tree.headers, {
      ...f,
      queryEntries: nextEntries,
      queryDirty: true,
    })
  }

  if (target.kind === 'query_json') {
    const orig = f.queryEntries[target.entryIndex]
    if (!orig || orig.jsonRoot === undefined) {
      throw new Error(`slot-codec: missing query JSON entry at index ${target.entryIndex}`)
    }
    const nextJson = setJsonAtPath(orig.jsonRoot, target.jsonPath, nextValue)
    const serialized = JSON.stringify(nextJson)
    const nextEntries = f.queryEntries.map((e, i) =>
      i === target.entryIndex
        ? { ...e, jsonRoot: nextJson, value: serialized, rawValue: encodeURIComponent(serialized), hasEquals: true, dirty: true }
        : e,
    )
    return buildTreeFromFraming(tree.method, tree.pathTemplate, tree.headers, {
      ...f,
      queryEntries: nextEntries,
      queryDirty: true,
    })
  }

  if (target.kind === 'query_graphql_inline_arg') {
    const orig = f.queryEntries[target.entryIndex]
    const span = orig?.graphqlSpans?.[target.spanIndex]
    if (!orig || !span || orig.graphqlQueryText === undefined) {
      throw new Error(`slot-codec: missing GraphQL query inline arg at "${slotPath}"`)
    }
    const lit = formatGraphqlLiteral(nextValue, span.valueKind)
    const nextDoc = orig.graphqlQueryText.slice(0, span.start) + lit + orig.graphqlQueryText.slice(span.end)
    const nextSpans = scanGraphqlInlineLiteralSpans(nextDoc)
    const nextEntries = f.queryEntries.map((e, i) =>
      i === target.entryIndex
        ? { ...e, graphqlQueryText: nextDoc, graphqlSpans: nextSpans, value: nextDoc, rawValue: encodeURIComponent(nextDoc), hasEquals: true, dirty: true }
        : e,
    )
    return buildTreeFromFraming(tree.method, tree.pathTemplate, tree.headers, {
      ...f,
      queryEntries: nextEntries,
      queryDirty: true,
    })
  }

  if (target.kind === 'body_json') {
    const nextJson = setJsonAtPath(f.jsonRoot, target.jsonPath, nextValue)
    return buildTreeFromFraming(tree.method, tree.pathTemplate, tree.headers, {
      ...f,
      jsonRoot: nextJson,
      ...(f.format === 'graphql-json' ? { graphqlJsonInlineSpans: computeGraphqlJsonInlineSpans(nextJson) } : {}),
      bodyDirty: true,
    })
  }

  if (target.kind === 'body_form') {
    if (!f.formEntries) throw new Error(`slot-codec: missing form entries for "${slotPath}"`)
    const strVal = String(nextValue ?? '')
    const nextEntries = f.formEntries.map((e, i) =>
      i === target.entryIndex ? { ...e, value: strVal, rawValue: encodeFormComponent(strVal), hasEquals: true, dirty: true } : e,
    )
    return buildTreeFromFraming(tree.method, tree.pathTemplate, tree.headers, {
      ...f,
      formEntries: nextEntries,
      bodyDirty: true,
    })
  }

  if (target.kind === 'body_multipart_text') {
    if (!f.multipart) throw new Error(`slot-codec: missing multipart framing for "${slotPath}"`)
    const strVal = String(nextValue ?? '')
    const nextParts = f.multipart.parts.map((p, i) =>
      i === target.partIndex ? { ...p, rawBody: strVal, dirty: true } : p,
    )
    return buildTreeFromFraming(tree.method, tree.pathTemplate, tree.headers, {
      ...f,
      multipart: { ...f.multipart, parts: nextParts },
      bodyDirty: true,
    })
  }

  if (target.kind === 'body_multipart_json') {
    if (!f.multipart) throw new Error(`slot-codec: missing multipart framing for "${slotPath}"`)
    const origPart = f.multipart.parts[target.partIndex]
    if (!origPart || origPart.jsonRoot === undefined) {
      throw new Error(`slot-codec: missing multipart JSON part for "${slotPath}"`)
    }
    const nextPartJson = setJsonAtPath(origPart.jsonRoot, target.jsonPath, nextValue)
    const nextParts = f.multipart.parts.map((p, i) =>
      i === target.partIndex ? { ...p, jsonRoot: nextPartJson, rawBody: JSON.stringify(nextPartJson), dirty: true } : p,
    )
    return buildTreeFromFraming(tree.method, tree.pathTemplate, tree.headers, {
      ...f,
      multipart: { ...f.multipart, parts: nextParts },
      bodyDirty: true,
    })
  }

  if (target.kind === 'body_graphql_raw_arg') {
    const raw = f.graphqlRaw
    const span = raw?.spans[target.spanIndex]
    if (!raw || !span) throw new Error(`slot-codec: missing GraphQL raw arg span for "${slotPath}"`)
    const lit = formatGraphqlLiteral(nextValue, span.valueKind)
    const nextDoc = raw.document.slice(0, span.start) + lit + raw.document.slice(span.end)
    return buildTreeFromFraming(tree.method, tree.pathTemplate, tree.headers, {
      ...f,
      graphqlRaw: { document: nextDoc, spans: scanGraphqlInlineLiteralSpans(nextDoc) },
      bodyDirty: true,
    })
  }

  // body_graphql_json_inline_arg
  const spanList = f.graphqlJsonInlineSpans?.get(target.batchIndex ?? 0)
  const span = spanList?.[target.spanIndex]
  if (!span) throw new Error(`slot-codec: missing GraphQL JSON inline arg span for "${slotPath}"`)
  const queryPath: readonly (string | number)[] = target.batchIndex !== null ? [target.batchIndex, 'query'] : ['query']
  const curQuery = getJsonAtPath(f.jsonRoot, queryPath)
  if (typeof curQuery !== 'string') throw new Error(`slot-codec: GraphQL envelope query is not a string at "${slotPath}"`)
  const lit = formatGraphqlLiteral(nextValue, span.valueKind)
  const nextQuery = curQuery.slice(0, span.start) + lit + curQuery.slice(span.end)
  const nextJson = setJsonAtPath(f.jsonRoot, queryPath, nextQuery)
  return buildTreeFromFraming(tree.method, tree.pathTemplate, tree.headers, {
    ...f,
    jsonRoot: nextJson,
    graphqlJsonInlineSpans: computeGraphqlJsonInlineSpans(nextJson),
    bodyDirty: true,
  })
}

/**
 * Re-encode a `SlotTree` back onto the HTTP wire, preserving original framing verbatim when
 * unmodified (GetPut) and preserving multipart boundaries, Next.js Flight framing, GraphQL
 * documents/extensions, and tRPC SuperJSON/batch structures across patches (PutGet).
 */
export function encodeWireEnvelope(tree: SlotTree): WireEnvelopeOutput {
  const f = tree.framing
  const path = serializePathFromFraming(f)
  let body: string | undefined = f.rawBody

  if (f.bodyDirty) {
    if (f.format === 'multipart' || f.format === 'next-flight-multipart') {
      if (f.multipart) body = serializeMultipartEnvelope(f.multipart)
    } else if (f.format === 'form-urlencoded') {
      if (f.formEntries) {
        body = f.formEntries.map(e => (e.hasEquals ? `${e.rawKey}=${e.rawValue}` : e.rawKey)).join('&')
      }
    } else if (f.format === 'graphql-raw') {
      if (f.graphqlRaw) body = f.graphqlRaw.document
    } else if (f.jsonRoot !== undefined) {
      body = JSON.stringify(f.jsonRoot)
    }
  }

  let headers: Record<string, string> = { ...tree.headers }
  if (f.bodyDirty && body !== undefined) {
    const clKey = Object.keys(headers).find(k => k.toLowerCase() === 'content-length')
    if (clKey) {
      headers = { ...headers, [clKey]: String(new TextEncoder().encode(body).byteLength) }
    }
  }

  return {
    method: tree.method,
    path,
    headers,
    ...(body !== undefined ? { body } : {}),
    format: tree.format,
  }
}

/**
 * Bidirectional Media-Type + Protocol Envelope `SlotTree` Codec facade.
 * Stateless, pure, and non-kernel.
 */
export class BidirectionalSlotCodec {
  decode(req: WireEnvelopeInput): SlotTree {
    return decodeWireEnvelope(req)
  }

  patchSlot(tree: SlotTree, slotPath: string, nextValue: SlotValue): SlotTree {
    return patchWireSlot(tree, slotPath, nextValue)
  }

  encode(tree: SlotTree): WireEnvelopeOutput {
    return encodeWireEnvelope(tree)
  }
}

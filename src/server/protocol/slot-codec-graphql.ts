/**
 * `SlotTree` codec — GraphQL envelopes: JSON (`{ query, variables }`, batched arrays, GET query
 * params) and raw `application/graphql` documents. Owns the lexer-accurate inline-literal scanner,
 * the GraphQL slot-tree builders, and byte-preserving literal patchers.
 *
 * Strictly non-kernel: imports only types from `./slot-codec.ts` and shared primitives from
 * `./slot-codec-framings.ts` (no runtime import cycle). Pure, synchronous, zero I/O.
 */
import type {
  BuildIndexCtx,
  FramingInput,
  GraphqlLiteralSpan,
  RawKeyValueEntry,
  SlotNode,
  SlotTarget,
  SlotValue,
  WireEnvelopeFormat,
  WireEnvelopeInput,
  WireFramingState,
} from './slot-codec.ts'
import {
  buildJsonSubtree,
  escapePathSegment,
  getJsonAtPath,
  isPlainObj,
  joinSlotPath,
  MAX_JSON_DEPTH,
  parseJsonSafe,
  patchQueryEntry,
  registerGroup,
  registerLeaf,
  setJsonAtPath,
} from './slot-codec-framings.ts'

/** Path segments that mark a GraphQL endpoint anywhere in the path (parity with `codecs/graphql.ts`). */
const GQL_PATH_SEGMENTS: ReadonlySet<string> = new Set(['graphql', 'gql', 'graphiql', 'graphql-api'])
/** Hasura-style `/metadata` endpoints only count when every preceding segment is an `api` / `v<n>` prefix. */
const GQL_METADATA_PREFIX_SEG_RE = /^(?:api|v\d+)$/
const GQL_RAW_MEDIA_TYPE = 'application/graphql'
const GQL_JSON_MEDIA_TYPES: ReadonlySet<string> = new Set(['application/graphql+json', 'application/graphql-response+json'])
/** GraphQL-over-HTTP GET params are form-encoded (`+` = space). */
const GQL_FORM_DECODED_PARAMS: ReadonlySet<string> = new Set(['query', 'variables', 'operationName', 'extensions'])
const GQL_OPERATION_KEYWORDS: ReadonlySet<string> = new Set(['query', 'mutation', 'subscription'])
const GQL_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/
const GQL_INT_LEXEME_RE = /^-?(?:0|[1-9]\d*)$/
const GQL_TOKEN_RE = /#[^\n\r]*|[\s,\uFEFF]+|"""(?:\\"""|(?!""")[\s\S])*"""|"(?:\\.|[^"\\\n\r])*"|\.\.\.|[A-Za-z_]\w*|-?\d[\w.+-]*|[\s\S]/g
const GQL_SIMPLE_ESCAPES: ReadonlyMap<string, string> = new Map(Object.entries({ b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' }))
const GQL_ESCAPE_RE = /\\(?:u\{([0-9A-Fa-f]{1,6})\}|u([0-9A-Fa-f]{4})|(["\\/bfnrt]))/g
const GQL_RAW_START_RE = /^(?:#[^\n]*\n|\s)*(?:query|mutation|subscription|fragment|\{)/i
const GQL_IDENT_CHAR_RE = /[A-Za-z0-9_]/
const GQL_IDENT_START_RE = /[A-Za-z_]/
const GQL_NUM_CHAR_RE = /[0-9eE.+\-]/

/**
 * Bounded, lexer-accurate GraphQL inline argument literal scanner.
 * Captures exact `[start, end)` spans of string, number, boolean, and null literals inside
 * field argument lists `( ... )` (including nested input objects & lists), skipping comments
 * and `$variable` references.
 */
export function scanGraphqlInlineLiteralSpans(doc: string): GraphqlLiteralSpan[] {
  const scanner = new GraphqlLiteralScanner(doc)
  const spans = scanner.scan()
  if (scanner.truncated) TRUNCATED_SCANS.add(spans)
  return spans
}

/** Span arrays whose scan skipped an over-deep (`> MAX_JSON_DEPTH`) argument value. */
const TRUNCATED_SCANS = new WeakSet<readonly GraphqlLiteralSpan[]>()

function isTruncatedScan(spans: readonly GraphqlLiteralSpan[] | undefined): boolean {
  return spans !== undefined && TRUNCATED_SCANS.has(spans)
}

/** Slot meta flag surfaced when a document's literal scan was depth-truncated. */
function truncationMeta(spans: readonly GraphqlLiteralSpan[] | undefined): Record<string, unknown> {
  return isTruncatedScan(spans) ? { graphqlTruncated: true } : {}
}

class GraphqlLiteralScanner {
  private readonly spans: GraphqlLiteralSpan[] = []
  private readonly seenArgPaths = new Map<string, number>()
  private readonly doc: string
  private readonly len: number
  private i = 0
  truncated = false

  constructor(doc: string) {
    this.doc = doc
    this.len = doc.length
  }

  scan(): GraphqlLiteralSpan[] {
    const { doc, len } = this
    let braceDepth = 0
    while (this.i < len) {
      const ch = doc[this.i]!
      if (ch === '#') {
        this.skipComment()
      } else if (ch === '"') {
        this.readStringSpan()
      } else if (ch === '{') {
        braceDepth += 1
        this.i += 1
      } else if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1)
        this.i += 1
      } else if (ch === '(') {
        this.i += 1
        // Every `(` outside a selection set (each operation / fragment header) opens variable definitions.
        if (braceDepth === 0) this.skipVariableDefinitions()
        else this.parseArgumentList()
      } else {
        this.i += 1
      }
    }
    return this.spans
  }

  private skipComment(): void {
    while (this.i < this.len && this.doc[this.i] !== '\n') this.i += 1
  }

  private skipWsAndComments(): void {
    while (this.i < this.len) {
      const ch = this.doc[this.i]!
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === ',') {
        this.i += 1
      } else if (ch === '#') {
        this.skipComment()
      } else {
        break
      }
    }
  }

  private readIdent(): string | null {
    const { doc, len } = this
    if (this.i >= len || !GQL_IDENT_START_RE.test(doc[this.i]!)) return null
    const start = this.i
    this.i += 1
    while (this.i < len && GQL_IDENT_CHAR_RE.test(doc[this.i]!)) this.i += 1
    return doc.slice(start, this.i)
  }

  private readStringSpan(): { start: number; end: number; value: string } | null {
    const { doc, len } = this
    if (doc[this.i] !== '"') return null
    const start = this.i
    if (doc.startsWith('"""', this.i)) {
      this.i += 3
      while (this.i < len) {
        if (doc[this.i] === '\\' && doc.startsWith('"""', this.i + 1)) {
          this.i += 4
          continue
        }
        if (doc.startsWith('"""', this.i)) {
          const rawInner = doc.slice(start + 3, this.i)
          this.i += 3
          return { start, end: this.i, value: decodeGraphqlBlockString(rawInner) }
        }
        this.i += 1
      }
      return null
    }
    this.i += 1
    while (this.i < len) {
      const ch = doc[this.i]!
      if (ch === '\\') {
        this.i += 2
        continue
      }
      if (ch === '"') {
        this.i += 1
        return { start, end: this.i, value: decodeGraphqlStringBody(doc.slice(start + 1, this.i - 1)) }
      }
      if (ch === '\n' || ch === '\r') return null
      this.i += 1
    }
    return null
  }

  private recordSpan(keyStack: readonly string[], start: number, end: number, value: SlotValue, valueKind: GraphqlLiteralSpan['valueKind']): void {
    const base = keyStack.map(escapePathSegment).join('.')
    const count = this.seenArgPaths.get(base) ?? 0
    this.seenArgPaths.set(base, count + 1)
    const argPath = count === 0 ? base : `${base}[${count}]`
    this.spans.push({ argPath, name: keyStack[keyStack.length - 1] ?? 'arg', start, end, value, valueKind })
  }

  /** Operation variable definitions `query Foo($id: ID!)` carry no inline literals; skip them whole. */
  private skipVariableDefinitions(): void {
    const { doc, len } = this
    let parenDepth = 1
    while (this.i < len && parenDepth > 0) {
      if (doc[this.i] === '"') { this.readStringSpan(); continue }
      if (doc[this.i] === '#') { this.skipComment(); continue }
      if (doc[this.i] === '(') parenDepth += 1
      else if (doc[this.i] === ')') parenDepth -= 1
      this.i += 1
    }
  }

  /** Selection-set argument list `(arg1: ..., arg2: ...)`; the opening `(` is already consumed. */
  private parseArgumentList(): void {
    while (this.i < this.len) {
      this.skipWsAndComments()
      if (this.i >= this.len || this.doc[this.i] === ')') {
        if (this.i < this.len) this.i += 1
        return
      }
      const argName = this.readIdent()
      if (!argName) {
        this.i += 1
        continue
      }
      this.skipWsAndComments()
      if (this.doc[this.i] === ':') {
        this.i += 1
        this.parseValue([argName], 1)
      }
    }
  }

  private parseValue(keyStack: readonly string[], depth: number): void {
    if (depth > MAX_JSON_DEPTH) {
      this.truncated = true
      this.skipValue()
      return
    }
    this.skipWsAndComments()
    if (this.i >= this.len) return
    const ch = this.doc[this.i]!
    if (ch === '"') {
      const str = this.readStringSpan()
      if (str) this.recordSpan(keyStack, str.start, str.end, str.value, 'string')
    } else if (ch === '$') {
      this.i += 1
      this.readIdent()
    } else if (ch === '{') {
      this.i += 1
      this.parseObjectValue(keyStack, depth)
    } else if (ch === '[') {
      this.i += 1
      this.parseListValue(keyStack, depth)
    } else {
      this.parseScalarValue(keyStack, ch)
    }
  }

  private parseObjectValue(keyStack: readonly string[], depth: number): void {
    while (this.i < this.len) {
      this.skipWsAndComments()
      if (this.i >= this.len || this.doc[this.i] === '}') {
        if (this.i < this.len) this.i += 1
        return
      }
      const field = this.readIdent()
      if (!field) {
        this.i += 1
        continue
      }
      this.skipWsAndComments()
      if (this.doc[this.i] === ':') {
        this.i += 1
        this.parseValue([...keyStack, field], depth + 1)
      }
    }
  }

  private parseListValue(keyStack: readonly string[], depth: number): void {
    let idx = 0
    while (this.i < this.len) {
      this.skipWsAndComments()
      if (this.i >= this.len || this.doc[this.i] === ']') {
        if (this.i < this.len) this.i += 1
        return
      }
      const before = this.i
      this.parseValue([...keyStack, String(idx)], depth + 1)
      idx += 1
      if (this.i === before) this.i += 1
    }
  }

  /** Over-deep value: consume a whole `{...}` / `[...]` (string/comment-aware) or string so the scanner stays in sync. */
  private skipValue(): void {
    this.skipWsAndComments()
    if (this.doc[this.i] === '"') return void this.readStringSpan()
    if (this.doc[this.i] !== '{' && this.doc[this.i] !== '[') return
    let depth = 0
    while (this.i < this.len) {
      const ch = this.doc[this.i]!
      if (ch === '"') { this.readStringSpan(); continue }
      if (ch === '#') { this.skipComment(); continue }
      this.i += 1
      if (ch === '{' || ch === '[') depth += 1
      else if ((ch === '}' || ch === ']') && --depth <= 0) return
    }
  }

  private parseScalarValue(keyStack: readonly string[], ch: string): void {
    const start = this.i
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      this.i += 1
      while (this.i < this.len && GQL_NUM_CHAR_RE.test(this.doc[this.i]!)) this.i += 1
      const lexeme = this.doc.slice(start, this.i)
      const parsed = Number(lexeme)
      if (Number.isNaN(parsed)) return
      // Unsafe integers (> 2^53) and overflowing floats keep their exact lexeme instead of silently rounding.
      const exact = GQL_INT_LEXEME_RE.test(lexeme) ? Number.isSafeInteger(parsed) : Number.isFinite(parsed)
      this.recordSpan(keyStack, start, this.i, exact ? parsed : lexeme, 'number')
      return
    }
    const ident = this.readIdent()
    if (ident === 'true' || ident === 'false') {
      this.recordSpan(keyStack, start, this.i, ident === 'true', 'boolean')
    } else if (ident === 'null') {
      this.recordSpan(keyStack, start, this.i, null, 'null')
    }
  }
}

/** Decode a GraphQL `"..."` string body: standard escapes, `\\uXXXX`, `\\u{...}`; raw tabs kept; bad escapes verbatim. */
function decodeGraphqlStringBody(inner: string): string {
  return inner.replace(GQL_ESCAPE_RE, (match, braced: string | undefined, hex: string | undefined, simple: string | undefined) => {
    if (simple !== undefined) return GQL_SIMPLE_ESCAPES.get(simple) ?? simple
    if (hex !== undefined) return String.fromCharCode(Number.parseInt(hex, 16))
    const codePoint = Number.parseInt(braced!, 16)
    return codePoint <= 0x10ffff ? String.fromCodePoint(codePoint) : match
  })
}

function leadingWhitespace(line: string): number {
  let n = 0
  while (n < line.length && (line[n] === ' ' || line[n] === '\t')) n += 1
  return n
}

/** GraphQL `BlockStringValue`: unescape `\\"""`, strip common indent (lines 2+), trim blank head/tail lines. */
function decodeGraphqlBlockString(rawInner: string): string {
  const lines = rawInner.replace(/\\"""/g, '"""').split(/\r\n|[\n\r]/)
  let common: number | null = null
  for (const line of lines.slice(1)) {
    const indent = leadingWhitespace(line)
    if (indent < line.length && (common === null || indent < common)) common = indent
  }
  const dedented = lines.map((line, idx) => (idx > 0 && common ? line.slice(common) : line))
  const isBlank = (line: string | undefined): boolean => line !== undefined && leadingWhitespace(line) === line.length
  while (dedented.length > 0 && isBlank(dedented[0])) dedented.shift()
  while (dedented.length > 0 && isBlank(dedented[dedented.length - 1])) dedented.pop()
  return dedented.join('\n')
}

/** Significant GraphQL tokens (names, punctuators, `...`; strings -> `"`, numbers -> `0`); `null` on an unterminated string. */
function lexGraphqlTokens(doc: string): string[] | null {
  const tokens: string[] = []
  for (const [tok] of doc.matchAll(GQL_TOKEN_RE)) {
    if (tok === '"') return null
    if (tok.startsWith('"')) tokens.push('"')
    else if (/^-?\d/.test(tok)) tokens.push('0')
    else if (!/^[#\s,\uFEFF]/.test(tok)) tokens.push(tok)
  }
  return tokens
}

/** Index just past the `)` matching the `(` at `idx`, or -1 when unbalanced. */
function skipParenTokens(tokens: readonly string[], idx: number): number {
  let depth = 0
  for (let k = idx; k < tokens.length; k += 1) {
    if (tokens[k] === '(') depth += 1
    else if (tokens[k] === ')' && --depth === 0) return k + 1
  }
  return -1
}

/**
 * True when `text` is a plausible executable GraphQL document: balanced selection sets and a first
 * definition that is a shorthand `{ field }`, an operation header, or a fragment header whose
 * selection set opens with a field or spread. Plain search strings never qualify.
 */
function looksLikeGraphqlDocument(text: string): boolean {
  const tokens = lexGraphqlTokens(text)
  let depth = 0
  for (const tok of tokens ?? []) if ((depth += tok === '{' ? 1 : tok === '}' ? -1 : 0) < 0) return false
  if (!tokens || tokens.length < 3 || depth !== 0) return false
  const head = tokens[0]!
  let i = 1
  if (head === 'fragment') {
    if (!GQL_NAME_RE.test(tokens[1] ?? '') || tokens[2] !== 'on' || !GQL_NAME_RE.test(tokens[3] ?? '')) return false
    i = 4
  } else if (GQL_OPERATION_KEYWORDS.has(head)) {
    if (GQL_NAME_RE.test(tokens[i] ?? '')) i += 1
    if (tokens[i] === '(') i = skipParenTokens(tokens, i)
  } else if (head === '{') i = 0
  else return false
  while (i > 0 && tokens[i] === '@' && GQL_NAME_RE.test(tokens[i + 1] ?? '')) {
    i += 2
    if (tokens[i] === '(') i = skipParenTokens(tokens, i)
  }
  if (i < 0 || tokens[i] !== '{') return false
  const first = tokens[i + 1] ?? ''
  return first === '...' || GQL_NAME_RE.test(first)
}

const GQL_NUMERIC_TEXT_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/

/** Numeric literal slots (`Int`/`Float`) keep a bare literal when the replacement text is a valid GraphQL number lexeme. */
function formatGraphqlLiteral(nextValue: SlotValue, originalKind: GraphqlLiteralSpan['valueKind']): string {
  if (typeof nextValue === 'string') {
    const text = nextValue.trim()
    if (originalKind === 'number' && GQL_NUMERIC_TEXT_RE.test(text)) return text
    return JSON.stringify(nextValue)
  }
  if (typeof nextValue === 'number') {
    // A bare `NaN` / `Infinity` would re-parse as an enum name; there is no GraphQL literal for them.
    if (!Number.isFinite(nextValue)) throw new Error(`slot-codec: non-finite number ${String(nextValue)} has no GraphQL literal form`)
    return originalKind === 'string' ? JSON.stringify(String(nextValue)) : String(nextValue)
  }
  if (typeof nextValue === 'boolean') return originalKind === 'string' ? JSON.stringify(String(nextValue)) : (nextValue ? 'true' : 'false')
  return 'null'
}

/** Splice a GraphQL literal over `span` inside `doc`, preserving every other byte of the document. */
function spliceGraphqlLiteral(doc: string, span: GraphqlLiteralSpan, nextValue: SlotValue): string {
  return doc.slice(0, span.start) + formatGraphqlLiteral(nextValue, span.valueKind) + doc.slice(span.end)
}

export function computeGraphqlJsonInlineSpans(jsonRoot: unknown): Map<number, readonly GraphqlLiteralSpan[]> {
  const map = new Map<number, readonly GraphqlLiteralSpan[]>()
  if (Array.isArray(jsonRoot)) {
    jsonRoot.forEach((item, idx) => {
      if (isPlainObj(item) && typeof item.query === 'string') {
        const spans = scanGraphqlInlineLiteralSpans(item.query)
        if (spans.length > 0 || isTruncatedScan(spans)) map.set(idx, spans)
      }
    })
  } else if (isPlainObj(jsonRoot) && typeof jsonRoot.query === 'string') {
    const spans = scanGraphqlInlineLiteralSpans(jsonRoot.query)
    if (spans.length > 0 || isTruncatedScan(spans)) map.set(0, spans)
  }
  return map
}

// ---------------------------------------------------------------------------
// Format detection + decode
// ---------------------------------------------------------------------------

/**
 * GraphQL format detection for non-tRPC, non-multipart, non-form requests; `null` when the
 * request is not GraphQL. `parsedBody` is the already-parsed JSON body probe.
 */
export function detectGraphqlFormat(
  input: WireEnvelopeInput,
  ct: string,
  pathOnly: string,
  parsedBody: { ok: true; value: unknown } | { ok: false },
): WireEnvelopeFormat | null {
  // Exact media type: `application/graphql+json` / `application/graphql-response+json` are JSON envelopes, not raw documents.
  const mediaType = ct.split(';')[0]!.trim()
  if (mediaType === GQL_RAW_MEDIA_TYPE) return 'graphql-raw'
  const isGqlHint = input.transport === 'graphql' || GQL_JSON_MEDIA_TYPES.has(mediaType) || isGraphqlPath(pathOnly)
  if (isGqlHint) {
    if (input.body?.trim() && !parsedBody.ok && GQL_RAW_START_RE.test(input.body)) return 'graphql-raw'
    return 'graphql-json'
  }
  // No endpoint hint: a JSON `{ query }` body only counts when `query` really is a GraphQL document (REST search bodies don't).
  if (parsedBody.ok && isGraphqlJsonEnvelopeBody(parsedBody.value)) return 'graphql-json'
  if (input.method.toUpperCase() === 'GET' && !input.body?.trim() && getParamsLookGraphql(input.path)) return 'graphql-json'
  return null
}

/** GraphQL endpoint by path segment (`/v1/graphql`, `/api/v1/graphql`, `/graphql/`, `/metadata`, `/api/graphql`). */
function isGraphqlPath(pathOnly: string): boolean {
  const segs = pathOnly.toLowerCase().split('/').filter(Boolean)
  if (segs.some(seg => GQL_PATH_SEGMENTS.has(seg))) return true
  return segs[segs.length - 1] === 'metadata' && segs.slice(0, -1).every(seg => GQL_METADATA_PREFIX_SEG_RE.test(seg))
}

function isPersistedQueryExtensions(extensions: unknown): boolean {
  return isPlainObj(extensions) && isPlainObj(extensions.persistedQuery) && typeof extensions.persistedQuery.sha256Hash === 'string'
}

function isGraphqlEnvelope(item: unknown): boolean {
  if (!isPlainObj(item)) return false
  if (typeof item.query === 'string') return looksLikeGraphqlDocument(item.query)
  return item.query === undefined && isPersistedQueryExtensions(item.extensions)
}

function isGraphqlJsonEnvelopeBody(value: unknown): boolean {
  if (Array.isArray(value)) return value.length > 0 && isGraphqlEnvelope(value[0])
  return isGraphqlEnvelope(value)
}

/** GET `?query=<document>` or `?extensions=<persisted query>` (form-decoded) without an endpoint hint. */
function getParamsLookGraphql(path: string): boolean {
  const qIdx = path.indexOf('?')
  if (qIdx < 0) return false
  const params = new URLSearchParams(path.slice(qIdx + 1))
  const query = params.get('query')
  if (query !== null) return looksLikeGraphqlDocument(query)
  const extensions = parseJsonSafe(params.get('extensions') ?? undefined)
  return extensions.ok && isPersistedQueryExtensions(extensions.value)
}

/** Percent-decode a form-encoded GET param value (`+` = space); malformed escapes keep the raw text. */
function decodeFormValue(raw: string): string {
  try {
    return decodeURIComponent(raw.replace(/\+/g, ' '))
  } catch {
    return raw
  }
}

/**
 * Decode `graphql-json` framing: JSON body envelope(s) plus, for GET, the `variables` JSON and
 * `query` document query entries (annotated in place on `queryEntries`).
 */
export function decodeGraphqlJsonFraming(
  method: string,
  queryEntries: RawKeyValueEntry[],
  body: string | undefined,
): { jsonRoot?: unknown; graphqlJsonInlineSpans?: Map<number, readonly GraphqlLiteralSpan[]> } {
  const out: { jsonRoot?: unknown; graphqlJsonInlineSpans?: Map<number, readonly GraphqlLiteralSpan[]> } = {}
  const parsed = parseJsonSafe(body)
  if (parsed.ok) {
    out.jsonRoot = parsed.value
    out.graphqlJsonInlineSpans = computeGraphqlJsonInlineSpans(parsed.value)
  }
  if (method !== 'GET') return out
  queryEntries.forEach((entry, idx) => {
    if (GQL_FORM_DECODED_PARAMS.has(entry.key) && entry.rawValue.includes('+')) {
      queryEntries[idx] = { ...entry, value: decodeFormValue(entry.rawValue) }
    }
  })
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
    if (spans.length > 0 || isTruncatedScan(spans)) {
      queryEntries[qParamIdx] = { ...queryEntries[qParamIdx]!, graphqlQueryText: queryEntries[qParamIdx]!.value, graphqlSpans: spans }
    }
  }
  return out
}

// ---------------------------------------------------------------------------
// Slot-tree builders
// ---------------------------------------------------------------------------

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
  const baseMeta: Record<string, unknown> = {
    graphql: true,
    ...(batchIndex !== null ? { batchIndex } : {}),
    ...truncationMeta(inlineSpans),
  }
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
    const argMeta = { ...baseMeta, graphqlInlineArg: true }
    const argChildren = inlineSpans.map((sp, spanIdx) =>
      registerLeaf(ctx, {
        path: `${slotPath}.query.arg.${sp.argPath}`,
        name: sp.name,
        location: 'body',
        kind: 'scalar',
        value: sp.value,
        mutable: true,
        meta: { ...argMeta },
      }, { kind: 'body_graphql_json_inline_arg', batchIndex, spanIndex: spanIdx }),
    )
    children.push(registerGroup(ctx, {
      path: `${slotPath}.query.arg`,
      name: 'arg',
      location: 'body',
      kind: 'object',
      mutable: false,
      children: argChildren,
      meta: argMeta,
    }))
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

export function buildGraphqlJsonBody(
  jsonRoot: unknown,
  spansMap: FramingInput['graphqlJsonInlineSpans'],
  ctx: BuildIndexCtx,
): SlotNode | null {
  if (Array.isArray(jsonRoot)) {
    const children: SlotNode[] = []
    jsonRoot.forEach((item, idx) => {
      if (isPlainObj(item)) {
        children.push(buildGraphqlOpNode(item, joinSlotPath('body', idx), String(idx), [idx], idx, spansMap?.get(idx) ?? [], ctx))
      }
    })
    const bodyNode = registerGroup(ctx, { path: 'body', name: 'body', location: 'body', kind: 'array', mutable: false, children, meta: { graphql: true, batch: true } })
    ctx.targets.set('body', { kind: 'body_json', jsonPath: [] })
    return bodyNode
  }
  if (isPlainObj(jsonRoot)) {
    return buildGraphqlOpNode(jsonRoot, 'body', 'body', [], null, spansMap?.get(0) ?? [], ctx)
  }
  return null
}

export function buildGraphqlRawBody(graphqlRaw: NonNullable<FramingInput['graphqlRaw']>, ctx: BuildIndexCtx): SlotNode {
  const argChildren = graphqlRaw.spans.map((sp, spanIdx) =>
    registerLeaf(ctx, {
      path: `body.args.${sp.argPath}`,
      name: sp.name,
      location: 'body',
      kind: 'scalar',
      value: sp.value,
      mutable: true,
      meta: { graphql: true, graphqlRaw: true, graphqlInlineArg: true },
    }, { kind: 'body_graphql_raw_arg', spanIndex: spanIdx }),
  )
  const meta = { graphql: true, graphqlRaw: true, ...truncationMeta(graphqlRaw.spans) }
  const group = { location: 'body', kind: 'object', mutable: false } as const
  const argsNode = registerGroup(ctx, { ...group, path: 'body.args', name: 'args', children: argChildren, meta })
  return registerGroup(ctx, { ...group, path: 'body', name: 'body', children: [argsNode], meta: { ...meta } })
}

/** GET `?query=` document entry: one mutable slot per inline argument literal. */
export function buildGraphqlQueryArgsNode(
  entry: RawKeyValueEntry,
  spans: readonly GraphqlLiteralSpan[],
  entryIndex: number,
  slotPath: string,
  ctx: BuildIndexCtx,
): SlotNode {
  const argChildren = spans.map((sp, spanIdx) =>
    registerLeaf(ctx, {
      path: `${slotPath}.arg.${sp.argPath}`,
      name: sp.name,
      location: 'query',
      kind: 'scalar',
      value: sp.value,
      mutable: true,
      meta: { graphql: true, graphqlInlineArg: true },
    }, { kind: 'query_graphql_inline_arg', entryIndex, spanIndex: spanIdx }),
  )
  const meta = { graphql: true, ...truncationMeta(spans) }
  const name = entry.key
  return registerGroup(ctx, { path: slotPath, name, location: 'query', kind: 'object', mutable: false, children: argChildren, meta })
}

// ---------------------------------------------------------------------------
// Patchers
// ---------------------------------------------------------------------------

function patchGraphqlJsonInlineArg(
  f: WireFramingState,
  target: Extract<SlotTarget, { kind: 'body_graphql_json_inline_arg' }>,
  slotPath: string,
  nextValue: SlotValue,
): FramingInput {
  const span = f.graphqlJsonInlineSpans?.get(target.batchIndex ?? 0)?.[target.spanIndex]
  if (!span) throw new Error(`slot-codec: missing GraphQL JSON inline arg span for "${slotPath}"`)
  const queryPath: readonly (string | number)[] = target.batchIndex !== null ? [target.batchIndex, 'query'] : ['query']
  const curQuery = getJsonAtPath(f.jsonRoot, queryPath)
  if (typeof curQuery !== 'string') throw new Error(`slot-codec: GraphQL envelope query is not a string at "${slotPath}"`)
  const nextJson = setJsonAtPath(f.jsonRoot, queryPath, spliceGraphqlLiteral(curQuery, span, nextValue))
  return { ...f, jsonRoot: nextJson, graphqlJsonInlineSpans: computeGraphqlJsonInlineSpans(nextJson), bodyDirty: true }
}

/**
 * Patch a GraphQL inline-literal slot (GET `?query=` arg, raw document arg, or JSON-envelope
 * `query` arg) byte-preservingly; `null` for non-GraphQL-literal targets.
 */
export function patchGraphqlFraming(f: WireFramingState, target: SlotTarget, slotPath: string, nextValue: SlotValue): FramingInput | null {
  if (target.kind === 'query_graphql_inline_arg') {
    const orig = f.queryEntries[target.entryIndex]
    const span = orig?.graphqlSpans?.[target.spanIndex]
    if (!orig || !span || orig.graphqlQueryText === undefined) {
      throw new Error(`slot-codec: missing GraphQL query inline arg at "${slotPath}"`)
    }
    const nextDoc = spliceGraphqlLiteral(orig.graphqlQueryText, span, nextValue)
    const nextSpans = scanGraphqlInlineLiteralSpans(nextDoc)
    // Keep the request's form style: a `+`-encoded document re-encodes spaces as `+` (never a literal `%2B`).
    const encoded = encodeURIComponent(nextDoc)
    const rawValue = orig.rawValue.includes('+') ? encoded.replace(/%20/g, '+') : encoded
    return patchQueryEntry(f, target.entryIndex, e => ({
      ...e, graphqlQueryText: nextDoc, graphqlSpans: nextSpans, value: nextDoc, rawValue,
    }))
  }
  if (target.kind === 'body_graphql_raw_arg') {
    const raw = f.graphqlRaw
    const span = raw?.spans[target.spanIndex]
    if (!raw || !span) throw new Error(`slot-codec: missing GraphQL raw arg span for "${slotPath}"`)
    const nextDoc = spliceGraphqlLiteral(raw.document, span, nextValue)
    return { ...f, graphqlRaw: { document: nextDoc, spans: scanGraphqlInlineLiteralSpans(nextDoc) }, bodyDirty: true }
  }
  if (target.kind === 'body_graphql_json_inline_arg') return patchGraphqlJsonInlineArg(f, target, slotPath, nextValue)
  return null
}

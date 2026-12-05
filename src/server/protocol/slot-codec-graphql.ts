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

const GQL_PATH_RE = /^\/(?:api\/)?(?:graphql|gql|graphiql|graphql-api|metadata)$/i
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
  return new GraphqlLiteralScanner(doc).scan()
}

class GraphqlLiteralScanner {
  private readonly spans: GraphqlLiteralSpan[] = []
  private readonly seenArgPaths = new Map<string, number>()
  private readonly doc: string
  private readonly len: number
  private i = 0

  constructor(doc: string) {
    this.doc = doc
    this.len = doc.length
  }

  scan(): GraphqlLiteralSpan[] {
    const { doc, len } = this
    let inSelection = false
    let braceDepth = 0
    while (this.i < len) {
      const ch = doc[this.i]!
      if (ch === '#') {
        this.skipComment()
      } else if (ch === '"') {
        this.readStringSpan()
      } else if (ch === '{') {
        braceDepth += 1
        inSelection = true
        this.i += 1
      } else if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1)
        this.i += 1
      } else if (ch === '(') {
        this.i += 1
        if (!inSelection && braceDepth === 0) this.skipVariableDefinitions()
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
          return { start, end: this.i, value: rawInner }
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
        const rawLit = doc.slice(start, this.i)
        try {
          return { start, end: this.i, value: String(JSON.parse(rawLit)) }
        } catch {
          return { start, end: this.i, value: rawLit.slice(1, -1) }
        }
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
    if (depth > MAX_JSON_DEPTH) return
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

  private parseScalarValue(keyStack: readonly string[], ch: string): void {
    const start = this.i
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      this.i += 1
      while (this.i < this.len && GQL_NUM_CHAR_RE.test(this.doc[this.i]!)) this.i += 1
      const parsed = Number(this.doc.slice(start, this.i))
      if (!Number.isNaN(parsed)) this.recordSpan(keyStack, start, this.i, parsed, 'number')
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

const GQL_NUMERIC_TEXT_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?$/

/** Numeric literal slots (`Int`/`Float`) keep a bare literal when the replacement text is a clean finite number. */
function formatGraphqlLiteral(nextValue: SlotValue, originalKind: GraphqlLiteralSpan['valueKind']): string {
  if (typeof nextValue === 'string') {
    const text = nextValue.trim()
    if (originalKind === 'number' && GQL_NUMERIC_TEXT_RE.test(text) && Number.isFinite(Number(text))) return text
    return JSON.stringify(nextValue)
  }
  if (typeof nextValue === 'number') return originalKind === 'string' ? JSON.stringify(String(nextValue)) : String(nextValue)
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
        if (spans.length > 0) map.set(idx, spans)
      }
    })
  } else if (isPlainObj(jsonRoot) && typeof jsonRoot.query === 'string') {
    const spans = scanGraphqlInlineLiteralSpans(jsonRoot.query)
    if (spans.length > 0) map.set(0, spans)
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
  const isGqlHint = input.transport === 'graphql' || GQL_PATH_RE.test(pathOnly)
  const bodyLooksGqlJson = parsedBody.ok && (
    (isPlainObj(parsedBody.value) && typeof parsedBody.value.query === 'string') ||
    (Array.isArray(parsedBody.value) && parsedBody.value.length > 0 && isPlainObj(parsedBody.value[0]) && typeof parsedBody.value[0].query === 'string')
  )
  if (ct.includes('application/graphql')) return 'graphql-raw'
  if (bodyLooksGqlJson) return 'graphql-json'
  if (isGqlHint) {
    if (input.body?.trim() && !parsedBody.ok && GQL_RAW_START_RE.test(input.body)) return 'graphql-raw'
    return 'graphql-json'
  }
  return null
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
  const argsNode = registerGroup(ctx, { path: 'body.args', name: 'args', location: 'body', kind: 'object', mutable: false, children: argChildren, meta: { graphql: true, graphqlRaw: true } })
  return registerGroup(ctx, { path: 'body', name: 'body', location: 'body', kind: 'object', mutable: false, children: [argsNode], meta: { graphql: true, graphqlRaw: true } })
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
  return registerGroup(ctx, { path: slotPath, name: entry.key, location: 'query', kind: 'object', mutable: false, children: argChildren, meta: { graphql: true } })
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
    return patchQueryEntry(f, target.entryIndex, e => ({ ...e, graphqlQueryText: nextDoc, graphqlSpans: nextSpans, value: nextDoc, rawValue: encodeURIComponent(nextDoc) }))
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

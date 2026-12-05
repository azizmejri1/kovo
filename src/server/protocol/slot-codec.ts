/**
 * Bidirectional Media-Type + Protocol Envelope `SlotTree` Codec (Council 8 Wave 2) — public facade.
 *
 * Strictly non-kernel: never imported by `src/server/kernel/*` or `src/server/protocol/operation-ir.ts`.
 * Pure, synchronous, zero I/O, zero external dependencies, static regex literals only. This module owns
 * the public types + REST core (path, query, JSON / Next-Flight array / form bodies); GraphQL lives in
 * `slot-codec-graphql.ts`, and shared JSON-tree primitives + multipart / tRPC in `slot-codec-framings.ts`
 * (runtime imports stay acyclic: facade -> graphql -> framings; siblings import only types from here).
 *
 * Satisfies bidirectional lens laws across all supported HTTP wire envelopes:
 *  - GetPut: `encodeWireEnvelope(decodeWireEnvelope(req))` preserves exact wire framing (multipart
 *    boundaries/EOL/preamble/epilogue, raw form-urlencoded & query encoding, GraphQL document/extensions,
 *    Next.js Flight `$ACTION_*` / `$K*` / `$undefined` framing, tRPC SuperJSON `meta` and batch indices).
 *  - PutGet: `decodeWireEnvelope(encodeWireEnvelope(patchWireSlot(tree, path, v)))` yields `v` at `path`
 *    while leaving every sibling slot and all wire framing unchanged.
 *  - PutPut: `patchWireSlot` is pure/immutable; sequential patches compose deterministically.
 */
import {
  buildGraphqlJsonBody,
  buildGraphqlQueryArgsNode,
  buildGraphqlRawBody,
  computeGraphqlJsonInlineSpans,
  decodeGraphqlJsonFraming,
  detectGraphqlFormat,
  patchGraphqlFraming,
  scanGraphqlInlineLiteralSpans,
} from './slot-codec-graphql.ts'
import {
  buildHeaderSlots, buildJsonRpcBody, buildJsonSubtree, buildMultipartBody, buildTrpcPayloadNode, cloneJsonTree,
  decodeMultipartFraming, decodeTrpcFraming, detectJsonRpcFormat, detectTrpcFormat, extractMultipartBoundary,
  getJsonAtPath, isImmutableProtocolControlSlot, isMutableHeaderSlot, isPlainObj, MAX_SLOT_BODY_BYTES,
  normalizeHeaderNameSet, normalizeSlotPath, occurrenceSlotPath, parseJsonSafe, patchMultipartFraming, patchQueryEntry,
  projectBatchToEnvelopeInput, registerGroup, registerLeaf, serializeMultipartEnvelope, writeJsonSlot,
  type JsonSlotWriteMode,
} from './slot-codec-framings.ts'

export type WireEnvelopeFormat =
  | 'json'
  | 'jsonrpc'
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

export type SlotLocation = 'path' | 'query' | 'body' | 'header'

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
  /** Explicit non-RFC header names allowed as mutable header slots (default: none). */
  readonly allowHeaderNames?: ReadonlySet<string>
  /** Caller-declared credential header names forced immutable alongside RFC auth headers. */
  readonly credentialHeaders?: ReadonlySet<string>
}

export interface WireEnvelopeOutput {
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
  readonly format: WireEnvelopeFormat
}

export interface RawKeyValueEntry {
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

export interface MultipartPartFrame {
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

export interface GraphqlLiteralSpan {
  readonly argPath: string
  readonly name: string
  readonly start: number
  readonly end: number
  readonly value: SlotValue
  readonly valueKind: 'string' | 'number' | 'boolean' | 'null'
}

export type SlotTarget =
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
  | { readonly kind: 'header'; readonly headerKey: string }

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
  readonly jsonrpc?: {
    readonly isBatch: boolean
  }
  readonly allowHeaderNames?: ReadonlySet<string>
  readonly credentialHeaders?: ReadonlySet<string>
  /** Caller transport hint (`trpc` / `jsonrpc` / ...) carried across re-decodes. */
  readonly transport?: string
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

/** Slot-tree build index shared by every envelope builder (facade, GraphQL, framings). */
export interface BuildIndexCtx {
  readonly nodes: Map<string, SlotNode>
  readonly leaves: SlotNode[]
  readonly targets: Map<string, SlotTarget>
}

/** Framing state before slot targets are (re)indexed. */
export type FramingInput = Omit<WireFramingState, 'targets'>

const LEADING_METHOD_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/.*)$/i
const PARAM_TOKEN_RE = /^(?::([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\}|\[(?:\.\.\.)?([A-Za-z_][A-Za-z0-9_]*)\])$/
const ABSOLUTE_URL_PREFIX_RE = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i

function headerCI(headers: Readonly<Record<string, string>> | undefined, name: string): string | undefined {
  const target = name.toLowerCase()
  return Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === target)?.[1]
}

/** Percent-decode one URI/form component; malformed escapes keep the raw text (never throws). */
function decodeComponentSafe(raw: string, plusAsSpace = false): string {
  try { return decodeURIComponent(plusAsSpace ? raw.replace(/\+/g, ' ') : raw) } catch { return raw }
}

function encodeFormComponent(val: string): string {
  return encodeURIComponent(val).replace(/%20/g, '+')
}

function stripLeadingMethod(template: string): string {
  const t = template.trim()
  const m = LEADING_METHOD_RE.exec(t)
  return m ? m[1]!.trim() : (t || '/')
}

/** Raw `k=v&...` entries; values decode with WHATWG `+`-as-space while `rawKey`/`rawValue` stay verbatim (GetPut). */
function parseRawKvList(raw: string, plusAsSpace: boolean): RawKeyValueEntry[] {
  if (!raw) return []
  return raw.split('&').map(part => {
    const eq = part.indexOf('=')
    const rawKey = eq >= 0 ? part.slice(0, eq) : part
    const rawValue = eq >= 0 ? part.slice(eq + 1) : ''
    const [key, value] = [decodeComponentSafe(rawKey, plusAsSpace), decodeComponentSafe(rawValue, plusAsSpace)]
    return { rawKey, key, rawValue, value, hasEquals: eq >= 0, dirty: false }
  })
}

function splitLastSegment(slotPath: string): { parent: string; key: string } | null {
  for (let i = slotPath.length - 1; i >= 0; i -= 1) {
    if (slotPath[i] === '.') {
      let backslashes = 0
      for (let j = i - 1; j >= 0 && slotPath[j] === '\\'; j -= 1) backslashes += 1
      if (backslashes % 2 === 0) {
        return { parent: slotPath.slice(0, i), key: slotPath.slice(i + 1).replace(/\\(.)/g, '$1') }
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

  const trpcFormat = detectTrpcFormat(input, pathOnly, queryEntries)
  if (trpcFormat) return trpcFormat

  if (isMultipart) return 'multipart'
  if (ct.includes('application/x-www-form-urlencoded')) return 'form-urlencoded'

  const parsedBody = parseJsonSafe(input.body)
  const graphqlFormat = detectGraphqlFormat(input, ct, pathOnly, parsedBody)
  if (graphqlFormat) return graphqlFormat

  const jsonrpcFormat = detectJsonRpcFormat(input, parsedBody)
  if (jsonrpcFormat) return jsonrpcFormat

  if (parsedBody.ok) return 'json'
  if (ct.includes('application/json') || ct.includes('+json')) return 'json'
  return 'empty'
}

function buildPathSlots(pathTemplate: string | undefined, framing: FramingInput, ctx: BuildIndexCtx): SlotNode | null {
  const segs = framing.pathSegments
  if (segs.length === 0) return null
  const tplSegs = pathTemplate ? (stripLeadingMethod(pathTemplate).split('?')[0] ?? '').split('/').filter(Boolean) : []
  const pathChildren = segs.map((seg, idx) => {
    const tplMatch = tplSegs.length === segs.length ? PARAM_TOKEN_RE.exec(tplSegs[idx] ?? '') : null
    const paramName = tplMatch ? (tplMatch[1] ?? tplMatch[2] ?? tplMatch[3] ?? String(idx)) : undefined
    return registerLeaf(ctx, {
      path: `path.${idx}`,
      name: paramName ?? String(idx),
      location: 'path',
      kind: 'scalar',
      value: seg,
      mutable: true,
      meta: { pathSegmentIndex: idx, ...(paramName ? { paramName, isTemplateParam: true } : {}) },
    }, { kind: 'path_segment', index: idx })
  })
  return registerGroup(ctx, { path: 'path', name: 'path', location: 'path', kind: 'array', mutable: false, children: pathChildren })
}

function buildQueryEntryNode(
  entry: RawKeyValueEntry,
  idx: number,
  slotPath: string,
  isTrpcBatch: boolean,
  ctx: BuildIndexCtx,
): SlotNode {
  const toTarget = (jp: readonly (string | number)[]): SlotTarget => ({ kind: 'query_json', entryIndex: idx, jsonPath: jp })
  if (entry.jsonKind === 'trpc' && entry.jsonRoot !== undefined) {
    return buildTrpcPayloadNode(entry.jsonRoot, slotPath, entry.key, 'query', [], toTarget, ctx, isTrpcBatch)
  }
  if (entry.jsonKind === 'graphql_vars' && isPlainObj(entry.jsonRoot)) {
    return buildJsonSubtree(entry.jsonRoot, slotPath, entry.key, 'query', [], toTarget, ctx, { graphql: true, graphqlVariable: true })
  }
  if (entry.graphqlSpans && entry.graphqlSpans.length > 0) {
    return buildGraphqlQueryArgsNode(entry, entry.graphqlSpans, idx, slotPath, ctx)
  }
  return registerLeaf(ctx, {
    path: slotPath,
    name: entry.key,
    location: 'query',
    kind: 'scalar',
    value: entry.value,
    mutable: true,
  }, { kind: 'query_param', entryIndex: idx })
}

function buildQuerySlots(framing: FramingInput, ctx: BuildIndexCtx): SlotNode | null {
  if (framing.queryEntries.length === 0) return null
  const seenKeys = new Map<string, number>()
  const isTrpcBatch = Boolean(framing.trpc?.isBatch)
  const queryChildren = framing.queryEntries.map((entry, idx) =>
    buildQueryEntryNode(entry, idx, occurrenceSlotPath(seenKeys, 'query', entry.key), isTrpcBatch, ctx),
  )
  return registerGroup(ctx, { path: 'query', name: 'query', location: 'query', kind: 'object', mutable: false, children: queryChildren })
}

function buildFormBody(formEntries: readonly RawKeyValueEntry[], ctx: BuildIndexCtx): SlotNode {
  const seenKeys = new Map<string, number>()
  const formChildren = formEntries.map((entry, idx) =>
    registerLeaf(ctx, {
      path: occurrenceSlotPath(seenKeys, 'body', entry.key),
      name: entry.key,
      location: 'body',
      kind: 'scalar',
      value: entry.value,
      mutable: true,
      meta: { formUrlencoded: true },
    }, { kind: 'body_form', entryIndex: idx }),
  )
  return registerGroup(ctx, { path: 'body', name: 'body', location: 'body', kind: 'object', mutable: false, children: formChildren, meta: { formUrlencoded: true } })
}

function buildBodySlots(framing: FramingInput, ctx: BuildIndexCtx): SlotNode | null {
  const fmt = framing.format
  const jsonRoot = framing.jsonRoot
  const bodyJsonTarget = (jp: readonly (string | number)[]): SlotTarget => ({ kind: 'body_json', jsonPath: jp })
  if (fmt === 'json' && jsonRoot !== undefined) {
    return buildJsonSubtree(jsonRoot, 'body', 'body', 'body', [], bodyJsonTarget, ctx)
  }
  if (fmt === 'jsonrpc' && jsonRoot !== undefined) {
    return buildJsonRpcBody(jsonRoot, ctx)
  }
  if (fmt === 'next-flight-array' && jsonRoot !== undefined) {
    return buildJsonSubtree(jsonRoot, 'body', 'body', 'body', [], bodyJsonTarget, ctx, { nextFlight: true }, { markFlightSentinels: true })
  }
  if ((fmt === 'trpc-json' || fmt === 'trpc-superjson' || fmt === 'trpc-batch') && jsonRoot !== undefined) {
    return buildTrpcPayloadNode(jsonRoot, 'body', 'body', 'body', [], bodyJsonTarget, ctx, Boolean(framing.trpc?.isBatch))
  }
  if (fmt === 'graphql-json' && jsonRoot !== undefined) return buildGraphqlJsonBody(jsonRoot, framing.graphqlJsonInlineSpans, ctx)
  if (fmt === 'graphql-raw' && framing.graphqlRaw) return buildGraphqlRawBody(framing.graphqlRaw, ctx)
  if (fmt === 'form-urlencoded' && framing.formEntries) return buildFormBody(framing.formEntries, ctx)
  if ((fmt === 'multipart' || fmt === 'next-flight-multipart') && framing.multipart) {
    return buildMultipartBody(framing.multipart, fmt === 'next-flight-multipart', ctx)
  }
  return null
}

function buildTreeFromFraming(
  method: string,
  pathTemplate: string | undefined,
  headers: Readonly<Record<string, string>>,
  baseFraming: FramingInput,
): SlotTree {
  const ctx: BuildIndexCtx = { nodes: new Map(), leaves: [], targets: new Map() }
  // Order matters: path, query, body, then header slots (RFC/default immutable unless explicitly allowed).
  const rootChildren = [
    buildPathSlots(pathTemplate, baseFraming, ctx),
    buildQuerySlots(baseFraming, ctx),
    buildBodySlots(baseFraming, ctx),
    buildHeaderSlots(headers, baseFraming.allowHeaderNames, baseFraming.credentialHeaders, ctx),
  ].filter((n): n is SlotNode => n !== null)

  const root: SlotNode = { path: '', name: 'root', location: 'body', kind: 'object', mutable: false, children: rootChildren }
  const framing: WireFramingState = { ...baseFraming, targets: ctx.targets }
  const encodedPath = serializePathFromFraming(framing)

  return {
    format: baseFraming.format, method: method.toUpperCase(), path: encodedPath, ...(pathTemplate !== undefined ? { pathTemplate } : {}),
    headers, root, nodes: ctx.nodes, leaves: ctx.leaves, framing,
  }
}

function serializePathFromFraming(framing: FramingInput): string {
  if (!framing.pathDirty && !framing.queryDirty) return framing.rawPath
  // Re-thread patched segments through the original split so empty segments and the trailing slash survive.
  let k = 0
  const rebuilt = framing.pathOnly.split('/').map(seg => (seg ? (framing.rawPathSegments[k++] ?? seg) : seg)).join('/')
  const pathPart = framing.pathDirty ? (rebuilt.startsWith('/') ? rebuilt : `/${rebuilt}`) : framing.pathOnly
  if (framing.queryEntries.length === 0) return framing.hasQueryMark && !framing.queryDirty ? `${pathPart}?` : pathPart
  const qs = framing.queryEntries.map(e => (e.hasEquals ? `${e.rawKey}=${e.rawValue}` : e.rawKey)).join('&')
  return `${pathPart}?${qs}`
}

/** Format-specific body framing (and in-place query-entry annotations for GET tRPC / GraphQL). */
function decodeBodyFraming(
  format: WireEnvelopeFormat,
  method: string,
  headers: Readonly<Record<string, string>>,
  queryEntries: RawKeyValueEntry[],
  body: string | undefined,
): Partial<FramingInput> {
  // Physical bound: an oversized body stays opaque (no slots, verbatim on re-encode), never partially indexed.
  if (body !== undefined && body.length > MAX_SLOT_BODY_BYTES) return {}
  if (format === 'trpc-json' || format === 'trpc-superjson' || format === 'trpc-batch') {
    return decodeTrpcFraming(method, format, queryEntries, body)
  }
  if (format === 'graphql-json') return decodeGraphqlJsonFraming(method, queryEntries, body)
  if (format === 'graphql-raw') {
    const doc = body ?? ''
    return { graphqlRaw: { document: doc, spans: scanGraphqlInlineLiteralSpans(doc) } }
  }
  if (format === 'form-urlencoded') return { formEntries: parseRawKvList(body ?? '', true) }
  if (format === 'multipart' || format === 'next-flight-multipart') {
    const multipart = decodeMultipartFraming(headerCI(headers, 'content-type'), body, format === 'next-flight-multipart')
    return multipart !== undefined ? { multipart } : {}
  }
  if (format === 'jsonrpc') {
    const parsed = parseJsonSafe(body)
    if (parsed.ok) return { jsonRoot: parsed.value, jsonrpc: { isBatch: Array.isArray(parsed.value) } }
  }
  if (format === 'json' || format === 'next-flight-array') {
    const parsed = parseJsonSafe(body)
    if (parsed.ok) return { jsonRoot: parsed.value }
  }
  return {}
}

/**
 * Decode an HTTP wire request into a structured, bidirectional `SlotTree` preserving exact
 * media-type and protocol envelope framing (multipart boundaries, Next.js Flight, GraphQL,
 * tRPC SuperJSON/batch, form-urlencoded, JSON, path segments, and query parameters).
 */
export function decodeWireEnvelope(req: WireEnvelopeInput): SlotTree {
  const method = req.method.toUpperCase()
  const headers: Record<string, string> = req.headers ? { ...req.headers } : {}
  // An absolute URL contributes only its path + query: the origin is never a slot.
  const stripped = req.path.replace(ABSOLUTE_URL_PREFIX_RE, '')
  const rawPath = stripped === req.path || stripped.startsWith('/') ? stripped : `/${stripped}`
  const qIdx = rawPath.indexOf('?')
  const pathOnly = qIdx >= 0 ? rawPath.slice(0, qIdx) : rawPath
  const rawPathSegments = pathOnly.split('/').filter(Boolean)
  const pathSegments = rawPathSegments.map(seg => decodeComponentSafe(seg))
  const queryEntries = parseRawKvList(qIdx >= 0 ? rawPath.slice(qIdx + 1) : '', true)
  const format = detectFormat(req, pathOnly, queryEntries)
  const bodyFraming = decodeBodyFraming(format, method, headers, queryEntries, req.body)
  const allowHeaderNames = normalizeHeaderNameSet(req.allowHeaderNames)
  const credentialHeaders = normalizeHeaderNameSet(req.credentialHeaders)
  return buildTreeFromFraming(method, req.pathTemplate, headers, {
    format, rawPath, pathOnly, pathSegments, rawPathSegments, pathDirty: false, hasQueryMark: qIdx >= 0, queryEntries, queryDirty: false,
    ...(req.transport !== undefined ? { transport: req.transport } : {}),
    ...(req.body !== undefined ? { rawBody: req.body } : {}),
    bodyDirty: false,
    ...(allowHeaderNames ? { allowHeaderNames } : {}),
    ...(credentialHeaders ? { credentialHeaders } : {}),
    ...bodyFraming,
  })
}

/**
 * Resolve an upsert target for a slot path that does not exist yet: a new key on an existing JSON
 * object container (e.g. empty tRPC `{ json: {} }`), or `'append_form'` for a new form-urlencoded field.
 */
function resolveUpsertTarget(f: WireFramingState, slotPath: string): SlotTarget | 'append_form' | undefined {
  const split = splitLastSegment(slotPath)
  if (!split) return undefined
  const parentTarget = f.targets.get(split.parent)
  if (parentTarget?.kind === 'body_json') {
    return isPlainObj(getJsonAtPath(f.jsonRoot, parentTarget.jsonPath))
      ? { kind: 'body_json', jsonPath: [...parentTarget.jsonPath, split.key] }
      : undefined
  }
  if (parentTarget?.kind === 'query_json') {
    const entry = f.queryEntries[parentTarget.entryIndex]
    const parentVal = entry ? getJsonAtPath(entry.jsonRoot, parentTarget.jsonPath) : undefined
    return isPlainObj(parentVal)
      ? { kind: 'query_json', entryIndex: parentTarget.entryIndex, jsonPath: [...parentTarget.jsonPath, split.key] }
      : undefined
  }
  if (parentTarget?.kind === 'body_multipart_json') {
    const part = f.multipart?.parts[parentTarget.partIndex]
    const parentVal = part ? getJsonAtPath(part.jsonRoot, parentTarget.jsonPath) : undefined
    return isPlainObj(parentVal)
      ? { kind: 'body_multipart_json', partIndex: parentTarget.partIndex, jsonPath: [...parentTarget.jsonPath, split.key] }
      : undefined
  }
  if (split.parent === 'body' && f.format === 'form-urlencoded' && f.formEntries) return 'append_form'
  return undefined
}

function appendFormField(f: WireFramingState, slotPath: string, nextValue: SlotValue): FramingInput {
  const key = splitLastSegment(slotPath)!.key
  const strVal = String(nextValue ?? '')
  const appended: RawKeyValueEntry = {
    rawKey: encodeFormComponent(key),
    key,
    rawValue: encodeFormComponent(strVal),
    value: strVal,
    hasEquals: true,
    dirty: true,
  }
  return { ...f, formEntries: [...(f.formEntries ?? []), appended], bodyDirty: true }
}

function patchQueryFraming(f: WireFramingState, target: SlotTarget, nextValue: SlotValue): FramingInput | null {
  if (target.kind === 'query_param') {
    const strVal = String(nextValue ?? '')
    return patchQueryEntry(f, target.entryIndex, e => ({ ...e, value: strVal, rawValue: encodeURIComponent(strVal) }))
  }
  if (target.kind === 'query_json') {
    const orig = f.queryEntries[target.entryIndex]
    if (!orig || orig.jsonRoot === undefined) {
      throw new Error(`slot-codec: missing query JSON entry at index ${target.entryIndex}`)
    }
    const nextJson = writeJsonSlot(orig.jsonRoot, target.jsonPath, nextValue, { superjson: orig.jsonKind === 'trpc' })
    const serialized = JSON.stringify(nextJson)
    return patchQueryEntry(f, target.entryIndex, e => ({ ...e, jsonRoot: nextJson, value: serialized, rawValue: encodeURIComponent(serialized) }))
  }
  return null
}

/** Body-JSON write framing: Flight `$` escaping for Flight arrays, SuperJSON `meta` hygiene for tRPC. */
function bodyJsonWriteMode(format: WireEnvelopeFormat): JsonSlotWriteMode {
  return { flight: format === 'next-flight-array', superjson: format.startsWith('trpc-') }
}

function withBodyJson(f: FramingInput, nextJson: unknown): FramingInput {
  const spans = f.format === 'graphql-json' ? { graphqlJsonInlineSpans: computeGraphqlJsonInlineSpans(nextJson) } : {}
  return { ...f, jsonRoot: nextJson, ...spans, bodyDirty: true }
}

function patchBodyFraming(f: WireFramingState, target: SlotTarget, slotPath: string, nextValue: SlotValue): FramingInput {
  if (target.kind === 'body_json') {
    return withBodyJson(f, writeJsonSlot(f.jsonRoot, target.jsonPath, nextValue, bodyJsonWriteMode(f.format)))
  }
  if (target.kind !== 'body_form') {
    throw new Error(`slot-codec: unsupported body slot target "${target.kind}" at "${slotPath}"`)
  }
  if (!f.formEntries) throw new Error(`slot-codec: missing form entries for "${slotPath}"`)
  const strVal = String(nextValue ?? '')
  const nextEntries = f.formEntries.map((e, i) =>
    i === target.entryIndex ? { ...e, value: strVal, rawValue: encodeFormComponent(strVal), hasEquals: true, dirty: true } : e,
  )
  return { ...f, formEntries: nextEntries, bodyDirty: true }
}

function patchFramingAtTarget(f: WireFramingState, target: SlotTarget, slotPath: string, nextValue: SlotValue): FramingInput {
  if (target.kind === 'path_segment') {
    const strVal = String(nextValue ?? '')
    const nextSegs = [...f.pathSegments]
    const nextRawSegs = [...f.rawPathSegments]
    nextSegs[target.index] = strVal
    // `.` / `..` are dot-segments routers normalize away: emit `%2E` so a patch can never escape its route.
    nextRawSegs[target.index] = strVal === '.' || strVal === '..' ? strVal.replace(/\./g, '%2E') : encodeURIComponent(strVal)
    return { ...f, pathSegments: nextSegs, rawPathSegments: nextRawSegs, pathDirty: true }
  }
  return patchQueryFraming(f, target, nextValue)
    ?? patchGraphqlFraming(f, target, slotPath, nextValue)
    ?? patchMultipartFraming(f, target, slotPath, nextValue)
    ?? patchBodyFraming(f, target, slotPath, nextValue)
}

/**
 * Pure, immutable slot patch: returns a new `SlotTree` with `slotPath` updated to `nextValue`
 * while preserving every sibling slot and all wire framing metadata.
 */
export function patchWireSlot(tree: SlotTree, rawSlotPath: string, nextValue: SlotValue): SlotTree {
  const slotPath = normalizeSlotPath(rawSlotPath)
  if (isImmutableProtocolControlSlot(tree, slotPath)) {
    throw new Error(
      `slot-codec: immutable_control_slot (non-patchable) "${slotPath}" in ${tree.format} envelope`,
    )
  }
  const f = tree.framing
  const target = f.targets.get(slotPath) ?? resolveUpsertTarget(f, slotPath)
  if (!target) {
    throw new Error(`slot-codec: unknown or non-patchable slot path "${slotPath}" in ${tree.format} envelope`)
  }
  if (target !== 'append_form' && target.kind === 'header') {
    const strVal = String(nextValue ?? '')
    if (/[\r\n]/.test(strVal) || !isMutableHeaderSlot(target.headerKey, f.allowHeaderNames, f.credentialHeaders)) {
      throw new Error(`slot-codec: invalid or immutable header slot "${slotPath}"`)
    }
    const nextHeaders = { ...tree.headers, [target.headerKey]: strVal }
    return buildTreeFromFraming(tree.method, tree.pathTemplate, nextHeaders, f)
  }
  const nextFraming = target === 'append_form'
    ? appendFormField(f, slotPath, nextValue)
    : patchFramingAtTarget(f, target, slotPath, nextValue)
  return buildTreeFromFraming(tree.method, tree.pathTemplate, tree.headers, nextFraming)
}

/** One slot patch of a {@link patchWireSlots} batch. */
export interface SlotPatch {
  readonly slotPath: string
  readonly value: SlotValue
}

/**
 * Apply many slot patches with ONE final tree rebuild: existing body-JSON leaves are written in place on a
 * single private clone (linear in the batch, never O(N^2) on large arrays); every other patch (headers,
 * query, form, multipart, upserts) takes the per-slot {@link patchWireSlot} path. Same fail-closed contract.
 */
export function patchWireSlots(tree: SlotTree, patches: readonly SlotPatch[]): SlotTree {
  let cur = tree
  let f: FramingInput = tree.framing
  let draft: unknown
  for (const p of patches) {
    const slotPath = normalizeSlotPath(p.slotPath)
    const target = cur.framing.targets.get(slotPath)
    if (target?.kind !== 'body_json' || isImmutableProtocolControlSlot(cur, slotPath)) {
      const settled = draft === undefined ? cur : buildTreeFromFraming(cur.method, cur.pathTemplate, cur.headers, withBodyJson(f, draft))
      cur = patchWireSlot(settled, slotPath, p.value)
      f = cur.framing
      draft = undefined
      continue
    }
    draft = writeJsonSlot(draft ?? cloneJsonTree(f.jsonRoot), target.jsonPath, p.value, { ...bodyJsonWriteMode(f.format), inPlace: true })
  }
  return draft === undefined ? cur : buildTreeFromFraming(cur.method, cur.pathTemplate, cur.headers, withBodyJson(f, draft))
}

/**
 * Project a batched tRPC, GraphQL, or JSON-RPC `SlotTree` onto one atomic operation at `idx`
 * (Invariant I5: adjacent batch items cannot spoof substantive data on differential arms).
 */
export function projectBatchIndex(tree: SlotTree, idx: number): SlotTree {
  const projected = projectBatchToEnvelopeInput(tree, idx)
  if (!projected) return tree
  return decodeWireEnvelope({
    ...projected,
    ...(tree.pathTemplate !== undefined ? { pathTemplate: tree.pathTemplate } : {}),
    ...(tree.framing.allowHeaderNames ? { allowHeaderNames: tree.framing.allowHeaderNames } : {}),
    ...(tree.framing.credentialHeaders ? { credentialHeaders: tree.framing.credentialHeaders } : {}),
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

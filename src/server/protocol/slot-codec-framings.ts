/**
 * `SlotTree` codec — shared JSON-tree primitives plus multipart/form-data, Next.js Flight, and
 * tRPC (SuperJSON / batch) envelope framing (decode, slot-tree build, patch, serialize).
 *
 * Strictly non-kernel and a leaf of the slot-codec module group: imports only types from
 * `./slot-codec.ts` (no runtime import cycle). Pure, synchronous, zero I/O, static regex literals only.
 */
import type {
  BuildIndexCtx,
  FramingInput,
  MultipartPartFrame,
  RawKeyValueEntry,
  SlotLocation,
  SlotNode,
  SlotTarget,
  SlotTree,
  SlotValue,
  WireEnvelopeFormat,
  WireEnvelopeInput,
  WireFramingState,
} from './slot-codec.ts'

const TRPC_PREFIX_RE = /^\/(?:api\/)?trpc\//i
const BOUNDARY_QUOTED_RE = /;\s*boundary="([^"]+)"/i
const BOUNDARY_PLAIN_RE = /;\s*boundary=([^;\s]+)/i
const CD_NAME_RE = /\bname="([^"]*)"|\bname=([^;\s]+)/i
const CD_FILENAME_RE = /\bfilename="([^"]*)"|\bfilename=([^;\s]+)/i
const FLIGHT_SENTINEL_RE = /^\$(?:undefined|Infinity|-Infinity|NaN|-0|[A-Za-z@][0-9A-Za-z_:-]*)$/
const FLIGHT_CONTROL_PART_RE = /(?:^|_)\$ACTION_/
const FLIGHT_FORM_PREFIX_RE = /^(\d+)_(.+)$/
const NUMERIC_KEY_RE = /^\d+$/
const JSONRPC_METHOD_RE = /^[A-Za-z_][\w.:/-]{0,127}$/
const JSONRPC_CONTROL_KEYS: ReadonlySet<string> = new Set(['jsonrpc', 'method', 'id'])
const GQL_CONTROL_KEYS: ReadonlySet<string> = new Set(['query', 'operationName', 'extensions'])
/** Exact RFC / HTTP / Next.js wire-grammar headers that are always immutable protocol controls. */
const RFC_IMMUTABLE_HEADERS: ReadonlySet<string> = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'set-cookie', 'www-authenticate', 'x-api-key',
  'host', 'content-type', 'content-length', 'transfer-encoding', 'connection', 'origin', 'referer',
  'accept', 'accept-encoding', 'accept-language', 'user-agent', 'cache-control', 'pragma',
  'next-action', 'next-router-state-tree', 'rsc',
])
export const MAX_JSON_DEPTH = 16

type JsonPath = readonly (string | number)[]

// ---------------------------------------------------------------------------
// Shared JSON-tree primitives (used by the facade, GraphQL, and framing modules)
// ---------------------------------------------------------------------------

export function isPlainObj(v: unknown): v is Record<string, unknown> {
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

export function parseJsonSafe(raw: string | undefined): { ok: true; value: unknown } | { ok: false } {
  if (raw === undefined) return { ok: false }
  const t = raw.trim()
  if (!t) return { ok: false }
  try {
    return { ok: true, value: JSON.parse(t) }
  } catch {
    return { ok: false }
  }
}

export function escapePathSegment(seg: string): string {
  return seg.replace(/\\/g, '\\\\').replace(/\./g, '\\.')
}

export function joinSlotPath(parent: string, segment: string | number): string {
  const s = typeof segment === 'number' ? String(segment) : escapePathSegment(segment)
  return parent ? `${parent}.${s}` : s
}

function isScalar(v: unknown): v is SlotValue {
  return v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'
}

export function setJsonAtPath(root: unknown, jsonPath: JsonPath, nextValue: SlotValue): unknown {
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

export function getJsonAtPath(root: unknown, jsonPath: JsonPath): unknown {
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

export function registerLeaf(ctx: BuildIndexCtx, node: SlotNode, target: SlotTarget): SlotNode {
  ctx.nodes.set(node.path, node)
  ctx.targets.set(node.path, target)
  ctx.leaves.push(node)
  return node
}

export function registerGroup(ctx: BuildIndexCtx, node: SlotNode): SlotNode {
  ctx.nodes.set(node.path, node)
  return node
}

/** Slot path for a repeated key: first occurrence is `parent.key`, later ones `parent.key[n]`. */
export function occurrenceSlotPath(seen: Map<string, number>, parent: string, key: string): string {
  const occ = seen.get(key) ?? 0
  seen.set(key, occ + 1)
  const basePath = joinSlotPath(parent, key)
  return occ === 0 ? basePath : `${basePath}[${occ}]`
}

/** Immutably rewrite one query entry (marking it dirty and `key=value` framed). */
export function patchQueryEntry(
  f: WireFramingState,
  entryIndex: number,
  fn: (e: RawKeyValueEntry) => RawKeyValueEntry,
): FramingInput {
  return {
    ...f,
    queryEntries: f.queryEntries.map((e, i) => (i === entryIndex ? { ...fn(e), hasEquals: true, dirty: true } : e)),
    queryDirty: true,
  }
}

export function buildJsonSubtree(
  value: unknown,
  slotPath: string,
  name: string,
  location: SlotLocation,
  jsonPath: JsonPath,
  makeTarget: (jp: JsonPath) => SlotTarget,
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
    return registerLeaf(ctx, node, makeTarget(jsonPath))
  }

  const childOpts = { ...opts, depth: depth + 1 }
  const isArr = Array.isArray(value)
  const entries: [string | number, unknown][] = isArr
    ? Array.from(value, (v, i): [number, unknown] => [i, v])
    : Object.entries(value as Record<string, unknown>).filter(([k]) => !opts?.skipKeys?.has(k))
  const children = entries.map(([k, v]) =>
    buildJsonSubtree(v, joinSlotPath(slotPath, k), String(k), location, [...jsonPath, k], makeTarget, ctx, extraMeta, childOpts),
  )
  const node: SlotNode = {
    path: slotPath,
    name,
    location,
    kind: isArr ? 'array' : 'object',
    mutable: false,
    children,
    ...(extraMeta ? { meta: extraMeta } : {}),
  }
  ctx.nodes.set(slotPath, node)
  ctx.targets.set(slotPath, makeTarget(jsonPath))
  return node
}

// ---------------------------------------------------------------------------
// multipart/form-data + Next.js Flight multipart
// ---------------------------------------------------------------------------

export function extractMultipartBoundary(contentType: string | undefined, body: string | undefined): string | null {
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

function splitPartHeaders(chunk: string, eol: '\r\n' | '\n'): { rawHeaders: string; headerSeparator: string; partBody: string } | null {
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
  return { rawHeaders: chunk.slice(0, sepIdx), headerSeparator, partBody: chunk.slice(sepIdx + headerSeparator.length) }
}

function parseMultipartPart(
  rawHeaders: string,
  headerSeparator: string,
  partBody: string,
  partIndex: number,
  isNextFlight: boolean,
): MultipartPartFrame {
  let partName = `part_${partIndex}`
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

  return {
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
  }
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

    const split = splitPartHeaders(chunk, eol)
    if (!split) return null
    parts.push(parseMultipartPart(split.rawHeaders, split.headerSeparator, split.partBody, parts.length, isNextFlight))
  }

  return { boundary, eol, preamble, epilogue, parts }
}

/** Decode multipart (and Next-Flight multipart) body framing; `undefined` when unparseable. */
export function decodeMultipartFraming(
  contentType: string | undefined,
  body: string | undefined,
  isNextFlight: boolean,
): WireFramingState['multipart'] {
  const boundary = extractMultipartBoundary(contentType, body)
  if (!boundary || body === undefined) return undefined
  return parseMultipartEnvelope(body, boundary, isNextFlight) ?? undefined
}

export function serializeMultipartEnvelope(mp: NonNullable<WireFramingState['multipart']>): string {
  const { boundary, eol, preamble, epilogue, parts } = mp
  let out = preamble
  for (const part of parts) {
    const body = part.dirty && part.jsonRoot !== undefined ? JSON.stringify(part.jsonRoot) : part.rawBody
    out += `--${boundary}${eol}${part.rawHeaders}${part.headerSeparator}${body}${eol}`
  }
  out += `--${boundary}--${epilogue}`
  return out
}

function buildMultipartPartNode(
  part: MultipartPartFrame,
  idx: number,
  slotPath: string,
  isFlight: boolean,
  ctx: BuildIndexCtx,
): SlotNode {
  const flightPrefixMatch = isFlight ? FLIGHT_FORM_PREFIX_RE.exec(part.name) : null
  const meta: Record<string, unknown> = {
    multipart: true,
    partName: part.name,
    ...(part.partContentType ? { partContentType: part.partContentType } : {}),
    ...(part.filename !== undefined ? { filename: part.filename } : {}),
    ...(isFlight ? { nextFlight: true } : {}),
    ...(part.isFlightControl ? { flightControlPart: true } : {}),
    ...(flightPrefixMatch ? { flightFieldPrefix: `${flightPrefixMatch[1]}_`, logicalFieldName: flightPrefixMatch[2] } : {}),
  }
  // File parts and Next-Flight `$ACTION_*` control parts are framing, never mutable slots.
  if (part.isFile) {
    return registerGroup(ctx, { path: slotPath, name: part.name, location: 'body', kind: 'file', mutable: false, meta })
  }
  if (part.isFlightControl) {
    return registerGroup(ctx, { path: slotPath, name: part.name, location: 'body', kind: 'scalar', value: part.rawBody, mutable: false, meta })
  }
  if (part.jsonRoot !== undefined) {
    return buildJsonSubtree(
      part.jsonRoot,
      slotPath,
      part.name,
      'body',
      [],
      jp => ({ kind: 'body_multipart_json', partIndex: idx, jsonPath: jp }),
      ctx,
      meta,
      { markFlightSentinels: isFlight },
    )
  }
  return registerLeaf(ctx, {
    path: slotPath,
    name: part.name,
    location: 'body',
    kind: 'scalar',
    value: part.rawBody,
    mutable: true,
    meta,
  }, { kind: 'body_multipart_text', partIndex: idx })
}

export function buildMultipartBody(multipart: NonNullable<FramingInput['multipart']>, isFlight: boolean, ctx: BuildIndexCtx): SlotNode {
  const seenNames = new Map<string, number>()
  const partChildren = multipart.parts.map((part, idx) =>
    buildMultipartPartNode(part, idx, occurrenceSlotPath(seenNames, 'body', part.name), isFlight, ctx),
  )
  return registerGroup(ctx, {
    path: 'body',
    name: 'body',
    location: 'body',
    kind: 'object',
    mutable: false,
    children: partChildren,
    meta: { multipart: true, boundary: multipart.boundary, ...(isFlight ? { nextFlight: true } : {}) },
  })
}

export function patchMultipartFraming(f: WireFramingState, target: SlotTarget, slotPath: string, nextValue: SlotValue): FramingInput | null {
  if (target.kind !== 'body_multipart_text' && target.kind !== 'body_multipart_json') return null
  const mp = f.multipart
  if (!mp) throw new Error(`slot-codec: missing multipart framing for "${slotPath}"`)
  let patchPart: (p: MultipartPartFrame) => MultipartPartFrame
  if (target.kind === 'body_multipart_text') {
    const strVal = String(nextValue ?? '')
    patchPart = p => ({ ...p, rawBody: strVal, dirty: true })
  } else {
    const origPart = mp.parts[target.partIndex]
    if (!origPart || origPart.jsonRoot === undefined) {
      throw new Error(`slot-codec: missing multipart JSON part for "${slotPath}"`)
    }
    const nextPartJson = setJsonAtPath(origPart.jsonRoot, target.jsonPath, nextValue)
    patchPart = p => ({ ...p, jsonRoot: nextPartJson, rawBody: JSON.stringify(nextPartJson), dirty: true })
  }
  const nextParts = mp.parts.map((p, i) => (i === target.partIndex ? patchPart(p) : p))
  return { ...f, multipart: { ...mp, parts: nextParts }, bodyDirty: true }
}

// ---------------------------------------------------------------------------
// tRPC (plain JSON / SuperJSON / batch)
// ---------------------------------------------------------------------------

/** tRPC format detection; `null` when the request is not a tRPC call. */
export function detectTrpcFormat(
  input: WireEnvelopeInput,
  pathOnly: string,
  queryEntries: readonly RawKeyValueEntry[],
): WireEnvelopeFormat | null {
  const isTrpc = input.transport === 'trpc' || TRPC_PREFIX_RE.test(pathOnly)
  if (!isTrpc) return null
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

function trpcMetaFor(val: unknown, isBatch: boolean): NonNullable<WireFramingState['trpc']> {
  const unwrapped = isNumericBatchObj(val) ? val['0'] : Array.isArray(val) ? val[0] : val
  return {
    isBatch,
    ...(isBatch ? { batchKind: Array.isArray(val) ? 'array' : 'object' } : {}),
    superjson: isSuperJsonEnvelope(unwrapped),
  }
}

/**
 * Decode tRPC framing. GET calls carry the payload in the `input` query entry (annotated in place
 * on `queryEntries`); other methods carry it in the JSON body (returned as `jsonRoot`).
 */
export function decodeTrpcFraming(
  method: string,
  format: WireEnvelopeFormat,
  queryEntries: RawKeyValueEntry[],
  body: string | undefined,
): { jsonRoot?: unknown; trpc?: WireFramingState['trpc'] } {
  const isBatch = format === 'trpc-batch'
  if (method === 'GET') {
    const idx = queryEntries.findIndex(e => e.key === 'input')
    if (idx < 0) return {}
    const parsed = parseJsonSafe(queryEntries[idx]!.value)
    if (!parsed.ok) return {}
    queryEntries[idx] = { ...queryEntries[idx]!, jsonRoot: parsed.value, jsonKind: 'trpc' }
    return { trpc: trpcMetaFor(parsed.value, isBatch) }
  }
  const parsed = parseJsonSafe(body)
  if (!parsed.ok) return {}
  return { jsonRoot: parsed.value, trpc: trpcMetaFor(parsed.value, isBatch) }
}

export function buildTrpcPayloadNode(
  value: unknown,
  slotPath: string,
  name: string,
  location: SlotLocation,
  jsonPath: JsonPath,
  makeTarget: (jp: JsonPath) => SlotTarget,
  ctx: BuildIndexCtx,
  isBatch: boolean,
  batchIndex?: string,
): SlotNode {
  if (isBatch && batchIndex === undefined && (Array.isArray(value) || isNumericBatchObj(value))) {
    const keys: (string | number)[] = Array.isArray(value) ? Array.from(value, (_, i) => i) : Object.keys(value)
    const children = keys.map(k =>
      buildTrpcPayloadNode((value as Record<string | number, unknown>)[k], joinSlotPath(slotPath, k), String(k), location, [...jsonPath, k], makeTarget, ctx, true, String(k)),
    )
    const node: SlotNode = {
      path: slotPath, name, location, kind: Array.isArray(value) ? 'array' : 'object', mutable: false, children, meta: { trpc: true, batch: true },
    }
    ctx.nodes.set(slotPath, node)
    ctx.targets.set(slotPath, makeTarget(jsonPath))
    return node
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

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 (single + batch), allowlisted headers, control guards & batch projection
// ---------------------------------------------------------------------------

function isJsonRpcCallObj(v: unknown): v is Record<string, unknown> {
  return (
    isPlainObj(v) && typeof v.method === 'string' && JSONRPC_METHOD_RE.test(v.method) &&
    (v.jsonrpc === '2.0' || ('id' in v && 'params' in v))
  )
}

export function detectJsonRpcFormat(
  input: WireEnvelopeInput,
  parsedBody: { ok: true; value: unknown } | { ok: false },
): WireEnvelopeFormat | null {
  if (!parsedBody.ok) return null
  const val = parsedBody.value
  if ((Array.isArray(val) && val.length > 0 && val.every(isJsonRpcCallObj)) || isJsonRpcCallObj(val)) return 'jsonrpc'
  return input.transport === 'jsonrpc' && (isPlainObj(val) || Array.isArray(val)) ? 'jsonrpc' : null
}

function buildJsonRpcCallNode(
  call: Record<string, unknown>, slotPath: string, name: string,
  jsonPath: JsonPath, batchIndex: number | undefined, ctx: BuildIndexCtx,
): SlotNode {
  const baseMeta: Record<string, unknown> = { jsonrpc: true, ...(batchIndex !== undefined ? { batchIndex } : {}) }
  const children: SlotNode[] = []
  for (const key of ['jsonrpc', 'method', 'id'] as const) {
    if (!(key in call)) continue
    const v = call[key]
    children.push(registerGroup(ctx, {
      path: joinSlotPath(slotPath, key), name: key, location: 'body', kind: isScalar(v) ? 'scalar' : 'object',
      ...(isScalar(v) ? { value: v } : {}), mutable: false, meta: { ...baseMeta, protocolControl: true },
    }))
  }
  if ('params' in call && call.params !== undefined) {
    const pPath = joinSlotPath(slotPath, 'params'), jpBase = [...jsonPath, 'params']
    const mk = (jp: JsonPath): SlotTarget => ({ kind: 'body_json', jsonPath: jp })
    children.push(buildJsonSubtree(call.params, pPath, 'params', 'body', jpBase, mk, ctx, baseMeta))
  }
  return registerGroup(ctx, { path: slotPath, name, location: 'body', kind: 'object', mutable: false, children, meta: baseMeta })
}

export function buildJsonRpcBody(jsonRoot: unknown, ctx: BuildIndexCtx): SlotNode | null {
  if (Array.isArray(jsonRoot)) {
    const children: SlotNode[] = []
    jsonRoot.forEach((item, idx) => {
      if (isPlainObj(item)) children.push(buildJsonRpcCallNode(item, joinSlotPath('body', idx), String(idx), [idx], idx, ctx))
    })
    return registerGroup(ctx, {
      path: 'body', name: 'body', location: 'body', kind: 'array', mutable: false, children,
      meta: { jsonrpc: true, batch: true },
    })
  }
  return isPlainObj(jsonRoot) ? buildJsonRpcCallNode(jsonRoot, 'body', 'body', [], undefined, ctx) : null
}

export function normalizeHeaderNameSet(names: Iterable<string> | undefined): ReadonlySet<string> | undefined {
  if (!names) return undefined
  const out = new Set<string>()
  for (const n of names) { const t = n.trim().toLowerCase(); if (t) out.add(t) }
  return out.size > 0 ? out : undefined
}
export function isRfcImmutableHeader(name: string): boolean {
  const lower = name.trim().toLowerCase()
  return RFC_IMMUTABLE_HEADERS.has(lower) || lower.startsWith('sec-')
}
export function isMutableHeaderSlot(name: string, allow?: ReadonlySet<string>, cred?: ReadonlySet<string>): boolean {
  const lower = name.trim().toLowerCase()
  return !isRfcImmutableHeader(lower) && !cred?.has(lower) && Boolean(allow?.has(lower))
}
export function buildHeaderSlots(
  headers: Readonly<Record<string, string>>, allow: ReadonlySet<string> | undefined,
  cred: ReadonlySet<string> | undefined, ctx: BuildIndexCtx,
): SlotNode | null {
  const seen = new Set<string>(), children: SlotNode[] = []
  for (const [rawKey, val] of Object.entries(headers)) {
    const lower = rawKey.trim().toLowerCase()
    if (!lower || seen.has(lower)) continue
    seen.add(lower)
    const base = { path: joinSlotPath('header', lower), name: lower, location: 'header' as const, kind: 'scalar' as const }
    if (isRfcImmutableHeader(lower) || cred?.has(lower)) {
      children.push(registerGroup(ctx, { ...base, mutable: false, meta: { headerName: rawKey, protocolControl: true } }))
    } else if (allow?.has(lower)) {
      const n = { ...base, value: val, mutable: true, meta: { headerName: rawKey } }
      children.push(registerLeaf(ctx, n, { kind: 'header', headerKey: rawKey }))
    } else {
      children.push(registerGroup(ctx, { ...base, value: val, mutable: false, meta: { headerName: rawKey } }))
    }
  }
  const grp = { path: 'header', name: 'header', location: 'header' as const, kind: 'object' as const, mutable: false, children }
  return children.length === 0 ? null : registerGroup(ctx, grp)
}
export function isImmutableProtocolControlSlot(tree: SlotTree, slotPath: string): boolean {
  const existing = tree.nodes.get(slotPath)
  if (existing && (!existing.mutable || existing.meta?.protocolControl === true || existing.meta?.flightControlPart === true)) return true
  if (slotPath.startsWith('header.')) {
    return !isMutableHeaderSlot(slotPath.slice(7), tree.framing.allowHeaderNames, tree.framing.credentialHeaders)
  }
  const parts = slotPath.split('.')
  const key = parts.length === 2 ? parts[1] : parts.length === 3 && NUMERIC_KEY_RE.test(parts[1] ?? '') ? parts[2] : ''
  const isRpcCtrl = tree.format === 'jsonrpc' && JSONRPC_CONTROL_KEYS.has(key ?? '')
  const isGqlCtrl = tree.format === 'graphql-json' && GQL_CONTROL_KEYS.has(key ?? '')
  if (isRpcCtrl || isGqlCtrl) return true
  return (tree.format === 'trpc-superjson' || tree.format === 'trpc-batch') && parts[parts.length - 1] === 'meta' && !existing?.mutable
}

function updateContentLengthHeader(headers: Readonly<Record<string, string>>, body: string | undefined): Record<string, string> {
  const out: Record<string, string> = { ...headers }
  if (body === undefined) return out
  const clKey = Object.keys(out).find(k => k.toLowerCase() === 'content-length')
  if (clKey) out[clKey] = String(new TextEncoder().encode(body).byteLength)
  return out
}

function extractBatchElement(root: unknown, idx: number): { found: boolean; item: unknown } {
  if (Array.isArray(root)) {
    return idx < root.length ? { found: true, item: root[idx] } : { found: false, item: undefined }
  }
  if (isNumericBatchObj(root)) {
    const k = String(idx)
    return k in root ? { found: true, item: root[k] } : { found: false, item: undefined }
  }
  return { found: false, item: undefined }
}

/** Project a batched tRPC / GraphQL / JSON-RPC envelope onto a single operation index (Invariant I5). */
export function projectBatchToEnvelopeInput(tree: SlotTree, idx: number): WireEnvelopeInput | null {
  if (!Number.isInteger(idx) || idx < 0) throw new Error(`slot-codec: batch_index_out_of_bounds (${String(idx)})`)
  const f = tree.framing
  if (tree.format === 'trpc-batch') {
    const segs = [...f.rawPathSegments], procs = (segs[segs.length - 1] ?? '').split(',').filter(Boolean)
    const proc = procs.length > 1 ? procs[idx] : idx === 0 ? procs[0] : undefined
    if (!proc) throw new Error(`slot-codec: batch_index_out_of_bounds (${idx}) for tRPC batch`)
    segs[segs.length - 1] = proc
    const nextPathOnly = `/${segs.join('/')}`, keptQuery = f.queryEntries.filter(e => e.key !== 'batch')
    if (tree.method === 'GET') {
      const nextEntries = keptQuery.map(e => {
        if (e.key !== 'input' || e.jsonKind !== 'trpc' || e.jsonRoot === undefined) return e
        const picked = extractBatchElement(e.jsonRoot, idx)
        if (!picked.found) throw new Error(`slot-codec: batch_index_out_of_bounds (${idx}) for tRPC GET input`)
        const serialized = JSON.stringify(picked.item)
        return { ...e, value: serialized, rawValue: encodeURIComponent(serialized), hasEquals: true }
      })
      const qs = nextEntries.map(e => (e.hasEquals ? `${e.rawKey}=${e.rawValue}` : e.rawKey)).join('&')
      return { method: 'GET', path: qs ? `${nextPathOnly}?${qs}` : nextPathOnly, headers: { ...tree.headers }, transport: 'trpc' }
    }
    const picked = extractBatchElement(f.jsonRoot, idx)
    if (!picked.found && f.jsonRoot !== undefined) throw new Error(`slot-codec: batch_index_out_of_bounds (${idx}) for tRPC POST batch`)
    const body = picked.found ? JSON.stringify(picked.item) : undefined
    const qs = keptQuery.map(e => (e.hasEquals ? `${e.rawKey}=${e.rawValue}` : e.rawKey)).join('&')
    return {
      method: tree.method, path: qs ? `${nextPathOnly}?${qs}` : nextPathOnly,
      headers: updateContentLengthHeader(tree.headers, body), ...(body !== undefined ? { body } : {}), transport: 'trpc',
    }
  }
  if ((tree.format === 'graphql-json' || tree.format === 'jsonrpc') && Array.isArray(f.jsonRoot)) {
    const item = f.jsonRoot[idx]
    if (idx >= f.jsonRoot.length || !isPlainObj(item)) throw new Error(`slot-codec: batch_index_out_of_bounds (${idx}) for ${tree.format} batch`)
    const body = JSON.stringify(item)
    return {
      method: tree.method, path: tree.path, headers: updateContentLengthHeader(tree.headers, body), body,
      transport: tree.format === 'jsonrpc' ? 'jsonrpc' : 'graphql',
    }
  }
  if (idx === 0) return null
  throw new Error(`slot-codec: batch_index_out_of_bounds (${idx}) on non-batch ${tree.format} envelope`)
}

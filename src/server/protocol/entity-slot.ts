/**
 * Protocol-Agnostic `EntitySlot` Resolver & Envelope Entity-ID Extractor (`layer: core`, non-kernel).
 * Pure, synchronous, zero I/O, static regexes. Priority: explicit -> ledger -> template -> attested -> key.
 */
import { decodeProtocolRequest } from './operation-ir.ts'
import { isRfcImmutableHeader, normalizeHeaderNameSet } from './slot-codec-framings.ts'
import {
  decodeWireEnvelope,
  type SlotLocation,
  type SlotNode,
  type SlotTree,
  type WireEnvelopeInput,
} from './slot-codec.ts'

export type EntitySlotResolutionSource =
  | 'explicit_slot_path'
  | 'ledger_value_match'
  | 'template_param'
  | 'attested_reflection'
  | 'protocol_id_key'

export interface EntitySlot {
  readonly slotPath: string
  readonly fieldName: string
  readonly location: SlotLocation
  readonly value: string
  readonly source: EntitySlotResolutionSource
  readonly priority: 1 | 2 | 3 | 4 | 5
  readonly pathSegmentIndex?: number
  readonly batchIndex?: number
  readonly superjson?: boolean
  /** Caller-declared tenant-selector key: ranked below entity IDs, never swept by `patchAllMatches`. */
  readonly tenantSelector?: boolean
}

export interface ResolveEntitySlotsContext {
  readonly explicitSlotPath?: string
  readonly ledgerValues?: Iterable<string>
  readonly originalValue?: string
  readonly attestedValues?: Iterable<string>
  readonly fieldName?: string
  readonly preferredLocation?: SlotLocation
  readonly batchIndex?: number
  /** Caller-declared credential header names excluded from attested header value matching. */
  readonly credentialHeaders?: ReadonlySet<string>
  /**
   * Caller-declared tenant-selector field names (from the program / schema model, never a hardcoded vocabulary):
   * matching ID keys rank below entity IDs and are flagged `tenantSelector`.
   */
  readonly tenantSelectorKeys?: Iterable<string>
}

export interface EnvelopeEntityIdInput extends WireEnvelopeInput {
  readonly explicitEntityId?: string
}

const ID_KEY_RE = /^(?:id|_id|uuid|guid|uid|cuid|ulid|[a-z][a-z0-9]*(?:Id|_id|Uuid|_uuid))$/
const TEMPLATE_TOKEN_RE = /^(?:\{id\}|\{\{id\}\}|\{\{fk\}\}|:[A-Za-z_][A-Za-z0-9_]*)$/
const DYNAMIC_PARAM_RE = /^:[A-Za-z_][A-Za-z0-9_]*$/
const VERSION_SEG_RE = /^(?:v\d+|2fa|oauth2)$/i
// Linear-time entity segment shapes (no nested quantifiers); callers bound the input to 256 chars first.
const ENTITY_SEG_SHAPE_RE = /^\d+$|(?:^|[-_.])\d|^[0-9a-f]{8,}$|^[a-z]{2,10}_[A-Za-z0-9_-]{4,}$/i
const ID_CHARSET_RE = /^[A-Za-z0-9_-]+$/
const DIGIT_RE = /\d/
// ID keys need a word boundary before `id`: `userId` / `user_id` / `USER_ID` / `entityid`, never `paid` / `android` / `grid`.
const BODY_ID_KEY_RE =
  /^(?:id|ID|Id|_id|uuid|UUID|guid|GUID|uid|UID|cuid|ulid|entity_?id|[A-Za-z][A-Za-z0-9_]*(?:_id|_ID|-id|[a-z0-9]Id|[a-z0-9]ID|_uuid|Uuid|UUID))$/
const FORM_BODY_RE = /^[A-Za-z0-9_%.+-]+=[^&]*(?:&[A-Za-z0-9_%.+-]+=[^&]*)*$/
const GQL_RAW_PREFIX_RE = /^(?:#[^\n]*\n|\s)*(?:query|mutation|subscription|\{)/i

const normKey = (raw: string): string => raw.trim().toLowerCase().replace(/[_-]/g, '')
const isPatchableLeaf = (n: SlotNode | undefined): n is SlotNode =>
  Boolean(
    n?.mutable &&
    n.kind === 'scalar' &&
    !n.meta?.protocolControl &&
    !n.meta?.flightSentinel &&
    !n.meta?.flightControlPart,
  )
const leafName = (l: SlotNode): string =>
  (typeof l.meta?.logicalFieldName === 'string' && l.meta.logicalFieldName) ||
  (typeof l.meta?.paramName === 'string' && l.meta.paramName) ||
  l.name
const scalarText = (v: SlotNode['value']): string | null =>
  typeof v === 'string' ? v : typeof v === 'number' && Number.isFinite(v) ? String(v) : null
const isEntitySeg = (val: string): boolean =>
  val.length <= 256 &&
  (ENTITY_SEG_SHAPE_RE.test(val) || (ID_CHARSET_RE.test(val) && DIGIT_RE.test(val)))
const isTenantSelector = (l: SlotNode, keys: ReadonlySet<string>): boolean =>
  keys.size > 0 && (keys.has(normKey(l.name)) || keys.has(normKey(leafName(l))))
const isRpcFmt = (fmt: SlotTree['format']): boolean =>
  fmt === 'graphql-json' ||
  fmt === 'graphql-raw' ||
  fmt === 'jsonrpc' ||
  fmt.startsWith('trpc-') ||
  fmt.startsWith('next-flight-')

function leafOrderScore(l: SlotNode, tree: SlotTree, pref?: SlotLocation): number {
  const b = pref && l.location === pref ? -50 : 0
  if (tree.format === 'graphql-json' || tree.format === 'graphql-raw') {
    return b + (l.meta?.graphqlVariable ? 1 : l.meta?.graphqlInlineArg ? 2 : 20)
  }
  if (tree.format.startsWith('trpc-')) {
    return b + (l.meta?.trpc && l.location === (tree.method === 'GET' ? 'query' : 'body') ? 1 : 20)
  }
  if (tree.format === 'jsonrpc') return b + (l.meta?.jsonrpc && l.location === 'body' ? 1 : 20)
  if (tree.format.startsWith('next-flight-')) return b + (l.location === 'body' ? 1 : 20)
  const rank =
    l.location === 'path' ? 1 : l.location === 'query' ? 2 : l.location === 'body' ? 3 : 4
  return b + rank
}

function toEntitySlot(
  l: SlotNode,
  tree: SlotTree,
  source: EntitySlotResolutionSource,
  priority: 1 | 2 | 3 | 4 | 5,
  tenantKeys: ReadonlySet<string>,
): EntitySlot {
  const pathIdx = typeof l.meta?.pathSegmentIndex === 'number' ? l.meta.pathSegmentIndex : undefined
  const rb = l.meta?.batchIndex
  const batchIdx =
    typeof rb === 'number'
      ? rb
      : typeof rb === 'string' && /^\d+$/.test(rb)
        ? Number(rb)
        : undefined
  return {
    slotPath: l.path,
    fieldName: leafName(l),
    location: l.location,
    value: scalarText(l.value) ?? '',
    source,
    priority,
    ...(pathIdx !== undefined ? { pathSegmentIndex: pathIdx } : {}),
    ...(batchIdx !== undefined ? { batchIndex: batchIdx } : {}),
    ...(tree.format.startsWith('trpc-')
      ? { superjson: Boolean(l.meta?.superjson || tree.framing.trpc?.superjson) }
      : {}),
    ...(isTenantSelector(l, tenantKeys) ? { tenantSelector: true } : {}),
  }
}

function toValueSet(values: Iterable<string> | undefined, extra?: string): Set<string> {
  const out = new Set<string>()
  if (extra?.trim()) out.add(extra.trim())
  if (values) for (const v of values) if (v.trim()) out.add(v.trim())
  return out
}

function dynamicPathIndices(tree: SlotTree): Set<number> {
  const out = new Set<number>()
  if (isRpcFmt(tree.format)) return out
  const norm = decodeProtocolRequest({ method: tree.method, path: tree.path })
    .key.pathTemplate.split('/')
    .filter(Boolean)
  if (norm.length === tree.framing.pathSegments.length) {
    norm.forEach((s, i) => {
      if (DYNAMIC_PARAM_RE.test(s)) out.add(i)
    })
  }
  return out
}

/**
 * Resolve entity-carrying `EntitySlot`s from `tree` in strict deterministic priority:
 * `explicit_slot_path` -> `ledger_value_match` -> `template_param` -> `attested_reflection` ->
 * `protocol_id_key`. Immutable protocol-control nodes are never emitted.
 */
export function resolveEntitySlots(tree: SlotTree, ctx?: ResolveEntitySlotsContext): EntitySlot[] {
  const out: EntitySlot[] = []
  const seen = new Set<string>()
  const tenantKeys = new Set([...(ctx?.tenantSelectorKeys ?? [])].map(normKey).filter(Boolean))
  const push = (l: SlotNode, src: EntitySlotResolutionSource, prio: 1 | 2 | 3 | 4 | 5): void => {
    if (seen.has(l.path)) return
    seen.add(l.path)
    out.push(toEntitySlot(l, tree, src, prio, tenantKeys))
  }

  if (ctx?.explicitSlotPath) {
    const node = tree.nodes.get(ctx.explicitSlotPath)
    if (isPatchableLeaf(node)) push(node, 'explicit_slot_path', 1)
  }

  const patchable = tree.leaves.filter(
    l =>
      isPatchableLeaf(l) &&
      (ctx?.batchIndex === undefined ||
        l.meta?.batchIndex === undefined ||
        Number(l.meta.batchIndex) === ctx.batchIndex),
  )
  const ordered = [
    ...patchable.filter(l => l.location === 'path').reverse(),
    ...patchable.filter(l => l.location !== 'path'),
  ].sort(
    (a, b) =>
      leafOrderScore(a, tree, ctx?.preferredLocation) -
      leafOrderScore(b, tree, ctx?.preferredLocation),
  )

  const credSet = normalizeHeaderNameSet([
    ...(tree.framing.credentialHeaders ?? []),
    ...(ctx?.credentialHeaders ?? []),
  ])
  const attestableHeaders = [...tree.nodes.values()].filter(
    n =>
      n.location === 'header' &&
      n.kind === 'scalar' &&
      !n.mutable &&
      n.meta?.protocolControl !== true &&
      !isRfcImmutableHeader(n.name) &&
      !credSet?.has(n.name.toLowerCase()),
  )
  const exactPool = [...ordered, ...attestableHeaders]
  const pushExact = (vals: Set<string>, src: EntitySlotResolutionSource, p: 2 | 4): void => {
    if (vals.size === 0) return
    for (const l of exactPool) {
      const s = scalarText(l.value)
      if (s !== null && vals.has(s)) push(l, src, p)
    }
  }
  pushExact(toValueSet(ctx?.ledgerValues, ctx?.originalValue), 'ledger_value_match', 2)

  const wantNorm = ctx?.fieldName ? normKey(ctx.fieldName) : ''
  const tplLeaves = ordered.filter(l => {
    const s = scalarText(l.value)
    return l.meta?.isTemplateParam === true || (s !== null && TEMPLATE_TOKEN_RE.test(s.trim()))
  })
  if (wantNorm)
    for (const l of tplLeaves) if (normKey(leafName(l)) === wantNorm) push(l, 'template_param', 3)
  for (const l of tplLeaves) push(l, 'template_param', 3)
  // Dynamic REST path segments are template params (priority 3): they rank above every priority-4/5 slot.
  const dynIdxs = dynamicPathIndices(tree)
  for (const l of ordered) {
    const idx = l.meta?.pathSegmentIndex
    if (l.location === 'path' && typeof idx === 'number' && dynIdxs.has(idx))
      push(l, 'template_param', 3)
  }

  pushExact(toValueSet(ctx?.attestedValues), 'attested_reflection', 4)

  const keyPool = isRpcFmt(tree.format)
    ? ordered.filter(l => l.location !== 'path' && l.location !== 'header')
    : ordered.filter(l => l.location !== 'header')
  for (const l of keyPool) {
    const s = scalarText(l.value)
    const matched = wantNorm && (normKey(l.name) === wantNorm || normKey(leafName(l)) === wantNorm)
    if (matched && ((s !== null && s.trim().length > 0) || l.value === null))
      push(l, 'protocol_id_key', 5)
  }
  // Entity IDs first, then caller-declared tenant selectors: a tenant key is never the default target.
  const idKeyLeaves = keyPool.filter(l => {
    const s = scalarText(l.value)
    return (
      (ID_KEY_RE.test(l.name) || ID_KEY_RE.test(leafName(l))) && s !== null && s.trim().length > 0
    )
  })
  for (const l of idKeyLeaves) if (!isTenantSelector(l, tenantKeys)) push(l, 'protocol_id_key', 5)
  for (const l of idKeyLeaves) push(l, 'protocol_id_key', 5)
  if (tree.format.startsWith('trpc-') || tree.format === 'jsonrpc') {
    for (const l of keyPool) {
      const s = scalarText(l.value)
      const prim = (l.meta?.trpc && l.name === 'input') || (l.meta?.jsonrpc && /^\d+$/.test(l.name))
      if (prim && s !== null && s.trim().length > 0) push(l, 'protocol_id_key', 5)
    }
  }
  // Stable: push order within a priority is preserved; output is always sorted by priority.
  return out.sort((a, b) => a.priority - b.priority)
}

function decodeForExtraction(req: WireEnvelopeInput): SlotTree {
  const tree = decodeWireEnvelope(req)
  const trimmed = req.body?.trim() ?? ''
  if (tree.format !== 'empty' || !trimmed) return tree
  const ct = FORM_BODY_RE.test(trimmed)
    ? 'application/x-www-form-urlencoded'
    : GQL_RAW_PREFIX_RE.test(trimmed) && trimmed.includes('(')
      ? 'application/graphql'
      : ''
  return ct
    ? decodeWireEnvelope({ ...req, headers: { ...(req.headers ?? {}), 'content-type': ct } })
    : tree
}

/**
 * Extract entity IDs carried across path, query-JSON, GraphQL vars/inline args/raw, tRPC
 * SuperJSON/batch, JSON-RPC `params.*`, form-urlencoded, multipart, Next-Flight, and headers.
 */
export function extractEnvelopeEntityIds(req: EnvelopeEntityIdInput): string[] {
  const ids = new Set<string>()
  const addId = (raw: string): void => {
    if (raw.trim()) ids.add(raw.trim().slice(0, 256))
  }
  if (req.explicitEntityId) addId(req.explicitEntityId)
  const tree = decodeForExtraction(req)
  const isTrpc = tree.format.startsWith('trpc-')
  for (const l of tree.leaves) {
    if (!isPatchableLeaf(l)) continue
    const val = scalarText(l.value)
    if (val === null || !val.trim()) continue
    if (l.location === 'path') {
      const okSeg = /^\d+$/.test(val) || val.length >= 4 || /^[a-z]\d{1,3}$/i.test(val)
      if (!isTrpc && !VERSION_SEG_RE.test(val) && isEntitySeg(val) && okSeg) addId(val)
      continue
    }
    if (l.location === 'header') continue
    const logical = leafName(l)
    const isId =
      BODY_ID_KEY_RE.test(l.name) ||
      BODY_ID_KEY_RE.test(logical) ||
      (l.meta?.trpc === true && l.name === 'input') ||
      (l.meta?.jsonrpc === true && /^\d+$/.test(l.name) && isEntitySeg(val))
    if (isId) addId(val)
  }
  return [...ids]
}

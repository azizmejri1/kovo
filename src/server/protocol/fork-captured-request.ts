/**
 * Universal captured-request fork (`forkCapturedRequest`): the ONE authoritative, non-kernel primitive that turns a
 * concrete captured wire frame into a new outbound request for differential QA probes (control vs. variant).
 *
 * Composition: `decodeWireEnvelope` -> `patchWireSlots` -> `encodeWireEnvelope` (the shared `BidirectionalSlotCodec`
 * path), so every framing survives an edit: REST path segments (template params / App Router dynamic segments),
 * query params, JSON bodies (optional keys absent from the exemplar are upserted into the DTO container), GraphQL
 * `variables[.input]`, tRPC single / batched SuperJSON inputs (body or `?input=`), Next.js Server Action Flight
 * positional arrays, form-urlencoded and multipart bodies.
 *
 * - Headers: credential / CSRF / hop-by-hop / persona-credential headers are ALWAYS stripped (the broker re-injects a
 *   fresh persona binding); protocol and non-credential tenant-context headers (`content-type`, `accept`,
 *   `next-action`, `next-router-state-tree`, `x-trpc-source`, `rsc`, `x-*` tenant headers, ...) are preserved.
 * - `swapEntityId`: the single authoritative entity-id rebinding engine (path, query, JSON, GraphQL, SuperJSON,
 *   Flight leaves carrying `from` -- or, when omitted, the frame's classified `entityIds`).
 * - SuperJSON `meta.values` stay in sync: type-preserving edits keep the exemplar annotations (`SuperJsonMetaPort`),
 *   deleted keys (`unset`) prune their annotations.
 *
 * The SuperJSON meta restorers live above the core layer, so callers bind them through `SuperJsonMetaPort`.
 * Structured live-trace counters: `fork.captured_frame_resolved` (every fork), `fork.autorize_entity_rebound`
 * (Autorize rebinds). Pure structural logic: zero app-specific vocabulary.
 */
import { isSensitiveHttpHeaderName } from '../../secret-redaction.ts'
import {
  decodeWireEnvelope,
  encodeWireEnvelope,
  patchWireSlots,
  type SlotNode,
  type SlotPatch,
  type SlotTree,
  type SlotValue,
  type WireEnvelopeFormat,
} from './slot-codec.ts'
import {
  decodeComponentSafe,
  escapePathSegment,
  isPlainObj,
  parseJsonSafe,
} from './slot-codec-framings.ts'

export const FORK_CAPTURED_FRAME_RESOLVED = 'fork.captured_frame_resolved'
export const FORK_AUTORIZE_ENTITY_REBOUND = 'fork.autorize_entity_rebound'
// kovo-cap: render:leaf slot paths echoed in an unresolved fork patch error
const MAX_HINT_SLOTS = 24
// kovo-cap: physical:nested fork patch flatten depth guard
const MAX_PATCH_DEPTH = 16
/** Transport-managed headers the broker recomputes (never replayed verbatim). */
const HOP_BY_HOP_HEADERS: ReadonlySet<string> = new Set([
  'host',
  'content-length',
  'connection',
  'transfer-encoding',
  'keep-alive',
  'te',
  'upgrade',
  'accept-encoding',
])
const JSON_CONTAINER_TARGETS: ReadonlySet<string> = new Set([
  'body_json',
  'query_json',
  'body_multipart_json',
])

const forkCounters = new Map<string, number>()

/** Bump a structured fork live-trace counter (process-level; read via `forkTelemetryCounters`). */
export function bumpForkCounter(name: string, by = 1): void {
  forkCounters.set(name, (forkCounters.get(name) ?? 0) + by)
}

/** Snapshot of the fork live-trace counters (REPL seam events report per-script deltas). */
export function forkTelemetryCounters(): Record<string, number> {
  return Object.fromEntries(forkCounters)
}

/** Minimal concrete captured frame a fork starts from (vault frames, REPL templates, host exchanges). */
export interface ForkSourceFrame {
  readonly method: string
  readonly pathAndQuery: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string | null
  readonly pathTemplate?: string
  /** Vault-classified entity ids in the request (default `swapEntityId.from` set). */
  readonly entityIds?: readonly string[]
}

export interface ForkCapturedRequestOptions {
  /** Acting persona for the fork (echoed back; the broker binds its credentials). `null` = anonymous. */
  readonly asPersona?: string | null
  /**
   * Slot writes: exact slot path, template param name, or dotted leaf suffix. A parent-qualified key absent from the
   * exemplar (`body.flag`, `json.flag`, `input.flag`, `1.flag`) upserts an optional key into that object container;
   * a bare unknown key fails closed (typo guard).
   */
  readonly patch?: Readonly<Record<string, unknown>>
  /** Path segment writes keyed by template param name (`id`) or segment index (`3`). */
  readonly pathPatch?: Readonly<Record<string, SlotValue>>
  /** Query param writes (absent keys are appended; `null` removes the param). */
  readonly queryPatch?: Readonly<Record<string, SlotValue>>
  /** Header writes applied after credential stripping (explicit caller headers win). */
  readonly headerPatch?: Readonly<Record<string, string>>
  /** Rebind every slot carrying the entity id `from` (default: the frame's `entityIds`) to `to`. */
  readonly swapEntityId?: { readonly from?: string; readonly to: string }
  /** JSON keys (slot paths / suffixes) removed from the body or `?input=`; SuperJSON annotations are pruned. */
  readonly unset?: readonly string[]
  /** Replacement body (string or JSON value) applied before any slot patch. */
  readonly body?: unknown
  readonly method?: string
  readonly pathOverride?: string
  /** Persona credential header names (stripped alongside RFC credential headers). */
  readonly credentialHeaders?: ReadonlySet<string>
}

/** SuperJSON `meta` restorers (verify layer) bound by callers: original + re-encoded -> synced meta. */
export interface SuperJsonMetaPort {
  readonly restoreBody: (original: string, encoded: string) => string
  readonly restoreQuery: (originalPathAndQuery: string, encodedPathAndQuery: string) => string
}

export interface ForkedCapturedRequest {
  readonly method: string
  readonly pathAndQuery: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
  readonly format: WireEnvelopeFormat
  readonly persona?: string | null
  /** Slot paths written by `patch` / `pathPatch` / `queryPatch` (and appended / removed query keys). */
  readonly patched: readonly string[]
  /** Slot paths rebound by `swapEntityId` (empty when the frame carries no matching entity id). */
  readonly rebound: readonly string[]
}

/** True when a header must never be shown or replayed verbatim (credential, CSRF, hop-by-hop, persona credential). */
export function isForkDroppedHeader(
  name: string,
  credentialHeaders?: ReadonlySet<string>,
): boolean {
  const lc = name.trim().toLowerCase()
  return (
    !lc ||
    lc.startsWith(':') ||
    HOP_BY_HOP_HEADERS.has(lc) ||
    isSensitiveHttpHeaderName(lc) ||
    credentialHeaders?.has(lc) === true ||
    lc.includes('csrf') ||
    lc.includes('xsrf')
  )
}

/** Replay-safe captured headers (lower-cased names); values pass `scrub` and scrubbed-to-placeholder values drop. */
export function forkReplayHeaders(
  headers: Readonly<Record<string, string>>,
  credentialHeaders?: ReadonlySet<string>,
  scrub: (text: string) => string = t => t,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [name, raw] of Object.entries(headers)) {
    if (typeof raw !== 'string' || isForkDroppedHeader(name, credentialHeaders)) continue
    const value = scrub(raw)
    if (value.includes('[redacted')) continue
    out[name.trim().toLowerCase()] = value
  }
  return out
}

/** Flatten a nested patch object into `dotted.key -> scalar` writes (arrays index as `key.0`). */
function flattenPatch(value: unknown, prefix: string, out: Map<string, SlotValue>, depth: number) {
  if (depth > MAX_PATCH_DEPTH) throw new Error('fork patch nests too deeply.')
  const container = Array.isArray(value) ? value : isPlainObj(value) ? value : undefined
  if (container && Object.keys(container).length > 0) {
    for (const [k, v] of Object.entries(container))
      flattenPatch(v, prefix ? `${prefix}.${k}` : k, out, depth + 1)
    return
  }
  const t = typeof value
  if (value === null || t === 'string' || t === 'number' || t === 'boolean')
    out.set(prefix, value as SlotValue)
  else throw new Error(`fork patch "${prefix}" must be a scalar or a nested object.`)
}

const isPathParam = (l: SlotNode, key: string): boolean =>
  l.location === 'path' && (l.meta?.paramName === key || l.path === `path.${key}`)

/** Existing leaves a patch key names: exact slot, template path param, else body/query leaves ending in `.<key>`. */
function matchLeaves(tree: SlotTree, key: string): string[] {
  if (tree.nodes.has(key)) return [key]
  const params = tree.leaves.filter(l => isPathParam(l, key))
  if (params.length > 0) return params.map(l => l.path)
  return tree.leaves
    .filter(
      l =>
        (l.location === 'body' || l.location === 'query') &&
        (l.path === key || l.path.endsWith(`.${key}`)),
    )
    .map(l => l.path)
}

/** True when the codec can upsert a new key under `n` (JSON object container or the form-urlencoded body). */
function upsertable(tree: SlotTree, n: SlotNode): boolean {
  if (n.kind !== 'object' || n.meta?.protocolControl === true) return false
  if (n.path === 'body' && tree.format === 'form-urlencoded') return true
  return JSON_CONTAINER_TARGETS.has(tree.framing.targets.get(n.path)?.kind ?? '')
}

/** Object container a parent-qualified optional key lands in (ties: GraphQL variables, then most scalar leaves). */
function upsertSlot(tree: SlotTree, key: string): string | undefined {
  const dot = key.lastIndexOf('.')
  const parentKey = key.slice(0, Math.max(0, dot))
  const leafKey = key.slice(dot + 1)
  if (dot <= 0 || !leafKey) return undefined
  const containers = [...tree.nodes.values()].filter(
    n => upsertable(tree, n) && (n.path === parentKey || n.path.endsWith(`.${parentKey}`)),
  )
  const gqlVars = containers.filter(n => n.meta?.graphqlVariable === true)
  const pool = gqlVars.length > 0 ? gqlVars : containers
  const score = (n: SlotNode) => (n.children ?? []).filter(c => c.kind === 'scalar').length
  const best = pool.reduce<SlotNode | undefined>(
    (a, b) => (!a || score(b) > score(a) ? b : a),
    undefined,
  )
  return best ? `${best.path}.${escapePathSegment(leafKey)}` : undefined
}

function unresolved(tree: SlotTree, what: string, key: string): Error {
  const known = tree.leaves.filter(l => l.location !== 'header').map(l => l.path)
  return new Error(
    `fork ${what} "${key}" matches no captured slot ` +
      `(slots: ${known.slice(0, MAX_HINT_SLOTS).join(', ') || 'none'}).`,
  )
}

/** tRPC batch transport flag (`?batch=1`): framing control, never an entity slot (even when an ID is `1`). */
const isTrpcBatchFlag = (format: string, l: SlotNode): boolean =>
  format.startsWith('trpc') && l.location === 'query' && l.name === 'batch'

/** `swapEntityId` writes: the last path slot (else first slot) carrying a known id, then every slot sharing it. */
function entitySwapPatches(
  tree: SlotTree,
  swap: { readonly from?: string; readonly to: string },
  entityIds: readonly string[],
): SlotPatch[] {
  const ids = new Set(swap.from !== undefined ? [swap.from] : entityIds)
  if (ids.size === 0) return []
  const candidates = tree.leaves.filter(
    l =>
      l.mutable &&
      l.location !== 'header' &&
      l.meta?.protocolControl !== true &&
      l.meta?.flightSentinel !== true &&
      !isTrpcBatchFlag(tree.format, l) &&
      (typeof l.value === 'string' || typeof l.value === 'number') &&
      ids.has(String(l.value)),
  )
  const target = candidates.filter(l => l.location === 'path').at(-1) ?? candidates[0]
  if (!target) return []
  const oldVal = String(target.value)
  return candidates
    .filter(l => String(l.value) === oldVal)
    .map(l => ({
      slotPath: l.path,
      value: typeof l.value === 'number' && /^\d+$/.test(swap.to) ? Number(swap.to) : swap.to,
    }))
}

function serializeBody(body: unknown): string | undefined {
  if (body === undefined || body === null) return undefined
  return typeof body === 'string' ? body : JSON.stringify(body)
}

/** Delete `jsonPath` from a JSON root (in place) and prune the matching SuperJSON `meta.values` annotations. */
function deleteJsonPath(root: unknown, jsonPath: readonly (string | number)[]): boolean {
  const jsonAt = jsonPath.findIndex(seg => seg === 'json')
  let cur: unknown = root
  for (const seg of jsonPath.slice(0, -1))
    cur = isPlainObj(cur) || Array.isArray(cur) ? (cur as Record<string, unknown>)[seg] : undefined
  const last = jsonPath.at(-1)
  if (last === undefined || !isPlainObj(cur) || !(String(last) in cur)) return false
  delete cur[String(last)]
  if (jsonAt < 0) return true
  let env: unknown = root
  for (const seg of jsonPath.slice(0, jsonAt)) env = isPlainObj(env) ? env[seg] : undefined
  const values = isPlainObj(env) && isPlainObj(env.meta) ? env.meta.values : undefined
  if (!isPlainObj(values)) return true
  const rel = jsonPath.slice(jsonAt + 1).join('.')
  for (const k of Object.keys(values)) if (k === rel || k.startsWith(`${rel}.`)) delete values[k]
  return true
}

function splitPathQuery(pq: string): { path: string; entries: string[] } {
  const at = pq.indexOf('?')
  return at < 0
    ? { path: pq, entries: [] }
    : {
        path: pq.slice(0, at),
        entries: pq
          .slice(at + 1)
          .split('&')
          .filter(Boolean),
      }
}

const joinPathQuery = (path: string, entries: readonly string[]): string =>
  entries.length > 0 ? `${path}?${entries.join('&')}` : path

/** Apply `unset` deletions on the encoded wire (body JSON / tRPC `?input=` JSON). */
function applyUnset(
  tree: SlotTree,
  keys: readonly string[],
  out: { pathAndQuery: string; body?: string },
): string[] {
  const removed: string[] = []
  let bodyRoot = parseJsonSafe(out.body)
  const { path, entries } = splitPathQuery(out.pathAndQuery)
  for (const key of keys) {
    const slots = matchLeaves(tree, key)
    if (slots.length === 0) throw unresolved(tree, 'unset', key)
    for (const slotPath of slots) {
      const t = tree.framing.targets.get(slotPath)
      if (t?.kind === 'body_json' && bodyRoot.ok) {
        if (deleteJsonPath(bodyRoot.value, t.jsonPath)) removed.push(slotPath)
      } else if (t?.kind === 'query_json' && entries[t.entryIndex] !== undefined) {
        const entry = entries[t.entryIndex]!
        const eq = entry.indexOf('=')
        const parsed = parseJsonSafe(decodeComponentSafe(entry.slice(eq + 1)))
        if (parsed.ok && deleteJsonPath(parsed.value, t.jsonPath)) {
          entries[t.entryIndex] =
            `${entry.slice(0, eq)}=${encodeURIComponent(JSON.stringify(parsed.value))}`
          removed.push(slotPath)
        }
      } else throw new Error(`fork unset "${key}" names a non-JSON slot (${slotPath}).`)
    }
  }
  if (bodyRoot.ok && removed.some(p => tree.framing.targets.get(p)?.kind === 'body_json'))
    out.body = JSON.stringify(bodyRoot.value)
  out.pathAndQuery = joinPathQuery(path, entries)
  return removed
}

/** Append / remove plain query params a `queryPatch` names that the captured query does not carry. */
function applyQueryEdits(
  pq: string,
  appends: ReadonlyMap<string, string>,
  removals: ReadonlySet<string>,
): string {
  if (appends.size === 0 && removals.size === 0) return pq
  const { path, entries } = splitPathQuery(pq)
  const kept = entries.filter(
    e => !removals.has(decodeComponentSafe(e.split('=', 1)[0] ?? '', true)),
  )
  for (const [k, v] of appends) kept.push(`${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
  return joinPathQuery(path, kept)
}

/**
 * Fork a captured request frame into a new outbound request (see module doc). Fails closed: an unknown patch /
 * path param / unset key throws with the frame's slot list; credential, CSRF and hop-by-hop headers never survive.
 */
export function forkCapturedRequest(
  frame: ForkSourceFrame,
  opts: ForkCapturedRequestOptions,
  meta: SuperJsonMetaPort,
): ForkedCapturedRequest {
  const method = (opts.method ?? frame.method).trim().toUpperCase()
  const overridden = typeof opts.pathOverride === 'string' && opts.pathOverride.trim() !== ''
  const sourcePath = overridden ? opts.pathOverride!.trim() : frame.pathAndQuery
  const sourceBody = opts.body !== undefined ? serializeBody(opts.body) : serializeBody(frame.body)
  const headers = forkReplayHeaders(frame.headers, opts.credentialHeaders)
  const tree = decodeWireEnvelope({
    method,
    path: sourcePath,
    headers,
    ...(sourceBody !== undefined ? { body: sourceBody } : {}),
    ...(frame.pathTemplate && !overridden ? { pathTemplate: frame.pathTemplate } : {}),
  })
  const swaps = opts.swapEntityId
    ? entitySwapPatches(tree, opts.swapEntityId, frame.entityIds ?? [])
    : []
  const writes: SlotPatch[] = []
  for (const [key, value] of Object.entries(opts.pathPatch ?? {})) {
    const hit = tree.leaves.filter(l => isPathParam(l, key))
    if (hit.length === 0) throw unresolved(tree, 'pathPatch', key)
    for (const l of hit) writes.push({ slotPath: l.path, value })
  }
  const appends = new Map<string, string>()
  const removals = new Set<string>()
  for (const [key, value] of Object.entries(opts.queryPatch ?? {})) {
    const hit = tree.leaves.filter(
      l => l.location === 'query' && (l.name === key || l.path === `query.${key}`),
    )
    if (value === null) removals.add(key)
    else if (hit.length === 0) appends.set(key, String(value))
    else for (const l of hit) writes.push({ slotPath: l.path, value })
  }
  const flat = new Map<string, SlotValue>()
  if (opts.patch && Object.keys(opts.patch).length > 0) flattenPatch(opts.patch, '', flat, 0)
  for (const [key, value] of flat) {
    const slots = matchLeaves(tree, key)
    const resolved =
      slots.length > 0 ? slots : [upsertSlot(tree, key)].filter((s): s is string => !!s)
    if (resolved.length === 0) throw unresolved(tree, 'patch', key)
    for (const slotPath of resolved) writes.push({ slotPath, value })
  }
  const all = [...swaps, ...writes]
  const encoded = encodeWireEnvelope(all.length > 0 ? patchWireSlots(tree, all) : tree)
  const trpc = tree.format.startsWith('trpc')
  const out: { pathAndQuery: string; body?: string } = {
    pathAndQuery: trpc ? meta.restoreQuery(sourcePath, encoded.path) : encoded.path,
  }
  const encodedBody =
    trpc && encoded.body !== undefined && sourceBody !== undefined
      ? meta.restoreBody(sourceBody, encoded.body)
      : encoded.body
  if (encodedBody !== undefined) out.body = encodedBody
  const removed = opts.unset && opts.unset.length > 0 ? applyUnset(tree, opts.unset, out) : []
  out.pathAndQuery = applyQueryEdits(out.pathAndQuery, appends, removals)
  const caller = Object.fromEntries(
    Object.entries(opts.headerPatch ?? {}).flatMap(([k, v]) =>
      typeof v === 'string' && k.trim() ? [[k.trim().toLowerCase(), v]] : [],
    ),
  )
  bumpForkCounter(FORK_CAPTURED_FRAME_RESOLVED)
  return {
    method,
    pathAndQuery: out.pathAndQuery,
    headers: { ...headers, ...caller },
    ...(out.body !== undefined ? { body: out.body } : {}),
    format: tree.format,
    ...(opts.asPersona !== undefined ? { persona: opts.asPersona } : {}),
    patched: [
      ...writes.map(w => w.slotPath),
      ...removed,
      ...[...appends.keys()].map(k => `query.${k}`),
      ...[...removals].map(k => `query.${k}`),
    ],
    rebound: swaps.map(s => s.slotPath),
  }
}

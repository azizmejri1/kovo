/**
 * Captured working wire templates for `ExploreRpcServer` (`ctx.captured(filter?)` / `ctx.replay(captureId, opts?)`).
 *
 * - `ExploreCapturedWireStore`: structural port (a run-scoped captured-wire vault satisfies it) listing concrete
 *   captured request frames. Without one, `capturedStoreFromExchanges` derives frames from the host-recorded exchange
 *   plane (run `HostFactLog`, else the server's own transcript): one frame per persona + origin + operation, newest
 *   working (2xx) exchange first.
 * - `capturedStoreFromVault`: the live store over the run's Plane-1 `RunGraph.capturedWireVault` (one template per
 *   persona + origin + operation, plus every frame a `$0` Autorize dossier flagged, tagged `anomaly` + `diffClass`).
 * - `scrubCapturedFrame`: the caller view. Credential-bearing headers (cookies, `Authorization`, API keys, CSRF
 *   tokens, persona credential header names) and hop-by-hop headers are dropped; bodies keep their concrete JSON
 *   (numbers / booleans intact) and pass the worker-plane secret scrub.
 * - `buildCapturedReplay`: the host-side replay request. Captured protocol headers < the acting persona's observed
 *   tenant headers < caller `opts.headers`; `opts.patch` writes leaf slots through the shared slot codec
 *   (`patchWireSlots`), so SuperJSON / batch / `?input=` framing survives the edit. The broker injects the persona's
 *   credentials and a fresh CSRF binding; a captured CSRF value is never replayed.
 * Pure structural logic: zero app-specific vocabulary.
 */
import { isSensitiveHttpHeaderName } from '../../../secret-redaction.ts'
import type { CapturedWireFrame, CapturedWireVaultPort } from '../../core/ports/run-graph.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import {
  decodeWireEnvelope,
  encodeWireEnvelope,
  patchWireSlots,
  type SlotPatch,
  type SlotTree,
  type SlotValue,
} from '../../protocol/slot-codec.ts'
import { asRecord } from '../../verify-claims.ts'

export const AUTORIZE_REPL_TEMPLATE_REPLAYS = 'autorize.repl.template_replays'
const CAPTURE_ID_PREFIX = 'wire:'
// kovo-cap: render:captured templates listed by one ctx.captured() call when the caller passes no limit
const DEFAULT_CAPTURED_LIMIT = 50
// kovo-cap: render:captured templates listed by one ctx.captured() call (hard page ceiling)
const MAX_CAPTURED_LIMIT = 200
// kovo-cap: render:newest host exchange ids listed per captured template
const MAX_EXCHANGE_IDS_PER_CAPTURE = 8
// kovo-cap: render:leaf slot paths echoed in an unresolved ctx.replay patch error
const MAX_HINT_SLOTS = 24
// kovo-cap: physical:nested ctx.replay patch flatten depth guard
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
const REPLAY_PASSTHROUGH_KEYS = ['origin', 'arm', 'sessionGroupRole', 'session', 'followRedirects']

/** One concrete captured request frame (store-side; `responseBody` never leaves the host). */
export interface ExploreCapturedFrame {
  readonly captureId: string
  readonly operationKey: string
  readonly transport?: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly replayHeaders: Readonly<Record<string, string>>
  /** Concrete request body: parsed JSON when the wire body was JSON, else the raw text. */
  readonly concreteBody?: unknown
  readonly persona?: string | null
  readonly status?: number | null
  /** Differential class assigned by the capturing analyzer (e.g. a cross-persona response diff). */
  readonly diffClass?: string
  readonly anomaly?: boolean
  readonly exchangeIds: readonly string[]
  readonly responseBody?: string | null
}

export interface ExploreCapturedFilter {
  readonly transport?: string
  readonly method?: string
  readonly pathContains?: string
  readonly anomalyOnly?: boolean
  readonly limit?: number
}

/** Structural captured-wire port (`list` newest/most useful first; `get` by capture id or host exchange id). */
export interface ExploreCapturedWireStore {
  list(filter?: ExploreCapturedFilter): readonly ExploreCapturedFrame[]
  get(captureId: string): ExploreCapturedFrame | undefined
}

/** Host-recorded exchange plane row the fallback store reads (same shape as the explore server's scan). */
export interface CapturedExchangeSource {
  readonly id: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly persona: string | null
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | null
  readonly responseBody?: string | null
}

const nonEmpty = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
const is2xx = (s: number | null | undefined): boolean =>
  typeof s === 'number' && s >= 200 && s < 300

function parseBody(body: string | null): unknown {
  if (body === null || body === '') return undefined
  try {
    return JSON.parse(body)
  } catch {
    return body
  }
}

function frameOf(ex: CapturedExchangeSource, exchangeIds: readonly string[]): ExploreCapturedFrame {
  const decoded = decodeProtocolRequest({
    origin: ex.origin,
    method: ex.method,
    path: ex.pathAndQuery,
    headers: ex.headers,
    ...(ex.body !== null ? { body: ex.body } : {}),
  })
  const body = parseBody(ex.body)
  return {
    captureId: `${CAPTURE_ID_PREFIX}${ex.id}`,
    operationKey: decoded.operationKey,
    transport: decoded.transport,
    origin: ex.origin,
    method: ex.method.toUpperCase(),
    pathAndQuery: ex.pathAndQuery,
    replayHeaders: ex.headers,
    ...(body !== undefined ? { concreteBody: body } : {}),
    persona: ex.persona,
    status: ex.status,
    exchangeIds,
    ...(ex.responseBody !== undefined ? { responseBody: ex.responseBody } : {}),
  }
}

/** Frames matching a filter (`limit` ignored: paging is the caller view's job). */
function matchCapturedFrames(
  frames: readonly ExploreCapturedFrame[],
  filter: ExploreCapturedFilter = {},
): ExploreCapturedFrame[] {
  const transport = nonEmpty(filter.transport).toLowerCase()
  const method = nonEmpty(filter.method).toUpperCase()
  const needle = nonEmpty(filter.pathContains)
  return frames.filter(
    f =>
      (!transport || (f.transport ?? '').toLowerCase() === transport) &&
      (!method || f.method.toUpperCase() === method) &&
      (!needle || f.pathAndQuery.includes(needle)) &&
      (!filter.anomalyOnly || f.anomaly === true),
  )
}

/** Filter fields from untyped script args (unknown keys dropped). */
function capturedFilterOf(raw: Record<string, unknown>): ExploreCapturedFilter {
  return {
    ...(typeof raw.transport === 'string' ? { transport: raw.transport } : {}),
    ...(typeof raw.method === 'string' ? { method: raw.method } : {}),
    ...(typeof raw.pathContains === 'string' ? { pathContains: raw.pathContains } : {}),
    ...(raw.anomalyOnly === true ? { anomalyOnly: true } : {}),
  }
}

/**
 * `ctx.captured(filter?)` caller view: store matches re-filtered, paged (`limit` defaults to a render page, bounded by
 * the hard ceiling; truncation counted), and every frame scrubbed by `scrubCapturedFrame`.
 */
export function capturedListView(
  store: ExploreCapturedWireStore,
  rawFilter: Record<string, unknown>,
  credentialHeaders: ReadonlySet<string>,
  scrub: (text: string) => string,
): {
  readonly templates: Record<string, unknown>[]
  readonly total: number
  readonly truncated: boolean
} {
  const filter = capturedFilterOf(rawFilter)
  const matched = matchCapturedFrames(store.list(filter), filter)
  const want =
    typeof rawFilter.limit === 'number' && rawFilter.limit > 0 ? Math.floor(rawFilter.limit) : 0
  const limit = Math.min(MAX_CAPTURED_LIMIT, want || DEFAULT_CAPTURED_LIMIT)
  return {
    templates: matched.slice(0, limit).map(f => scrubCapturedFrame(f, credentialHeaders, scrub)),
    total: matched.length,
    truncated: matched.length > limit,
  }
}

/**
 * Fallback store over the host-recorded exchange plane (newest-last input). One frame per persona + origin + operation:
 * the newest 2xx exchange represents the group (else the newest), and `get` also resolves any single exchange id.
 */
export function capturedStoreFromExchanges(
  source: () => readonly CapturedExchangeSource[],
): ExploreCapturedWireStore {
  const grouped = (): ExploreCapturedFrame[] => {
    const groups = new Map<string, CapturedExchangeSource[]>()
    for (const ex of [...source()].reverse()) {
      const op = decodeProtocolRequest({
        origin: ex.origin,
        method: ex.method,
        path: ex.pathAndQuery,
        headers: ex.headers,
        ...(ex.body !== null ? { body: ex.body } : {}),
      }).operationKey
      const key = `${ex.persona ?? ''}\u0000${ex.origin}\u0000${op}`
      groups.set(key, [...(groups.get(key) ?? []), ex])
    }
    return [...groups.values()].map(list => {
      const rep = list.find(ex => is2xx(ex.status)) ?? list[0]!
      return frameOf(
        rep,
        list.slice(0, MAX_EXCHANGE_IDS_PER_CAPTURE).map(ex => ex.id),
      )
    })
  }
  return {
    list: filter => matchCapturedFrames(grouped(), filter),
    get: captureId => {
      const id = captureId.startsWith(CAPTURE_ID_PREFIX)
        ? captureId.slice(CAPTURE_ID_PREFIX.length)
        : captureId
      const ex = source().find(e => e.id === id)
      return ex ? frameOf(ex, [ex.id]) : undefined
    },
  }
}

/** Differential class a `$0` Autorize dossier assigned to a captured frame (`ctx.captured({ anomalyOnly })`). */
export interface CapturedAnomalyTag {
  readonly captureId: string
  readonly diffClass: string
}

function vaultFrameOf(
  f: CapturedWireFrame,
  tag: CapturedAnomalyTag | undefined,
): ExploreCapturedFrame {
  const body = parseBody(f.rawRequestBody)
  return {
    captureId: f.captureId,
    operationKey: f.operationKey,
    transport: f.transport,
    origin: f.origin,
    method: f.method.toUpperCase(),
    pathAndQuery: f.pathAndQuery,
    replayHeaders: f.requestHeaders,
    ...(body !== undefined ? { concreteBody: body } : {}),
    persona: f.persona || null,
    status: f.status,
    ...(tag ? { diffClass: tag.diffClass, anomaly: true } : {}),
    exchangeIds: f.hostExchangeId ? [f.hostExchangeId] : [],
    responseBody: f.rawResponseBody,
  }
}

/**
 * Live `ctx.captured()` / `ctx.replay()` store over the run's Plane-1 vault: anomaly-tagged frames first, then one
 * replayable template per persona + origin + operation. `get` resolves a vault capture id or a host exchange id.
 */
export function capturedStoreFromVault(
  vault: Pick<CapturedWireVaultPort, 'getById' | 'listReplayable' | 'listTemplates'>,
  anomalies: () => readonly CapturedAnomalyTag[] = () => [],
): ExploreCapturedWireStore {
  const tags = (): Map<string, CapturedAnomalyTag> =>
    new Map(anomalies().map(a => [a.captureId, a]))
  return {
    list: filter => {
      const tagged = tags()
      const flagged = [...tagged.keys()].flatMap(id => {
        const f = vault.getById(id)
        return f ? [vaultFrameOf(f, tagged.get(id))] : []
      })
      const seen = new Set(flagged.map(f => f.captureId))
      const templates = vault
        .listTemplates()
        .filter(f => !seen.has(f.captureId))
        .map(f => vaultFrameOf(f, undefined))
      return matchCapturedFrames([...flagged, ...templates], filter)
    },
    get: captureId => {
      const id = captureId.trim()
      const f = vault.getById(id) ?? vault.listReplayable().find(r => r.hostExchangeId === id)
      return f ? vaultFrameOf(f, tags().get(f.captureId)) : undefined
    },
  }
}

/** Concrete prove-arm request seed (`UniversalProveHost.capturedTemplate`): replay-safe headers, verbatim body. */
export function capturedRequestTemplate(
  store: ExploreCapturedWireStore,
  captureId: string,
  credentialHeaders: ReadonlySet<string>,
):
  | {
      readonly origin: string
      readonly method: string
      readonly pathAndQuery: string
      readonly headers: Readonly<Record<string, string>>
      readonly body?: string
    }
  | undefined {
  const frame = store.get(captureId)
  if (!frame) return undefined
  const body =
    frame.concreteBody === undefined
      ? undefined
      : typeof frame.concreteBody === 'string'
        ? frame.concreteBody
        : JSON.stringify(frame.concreteBody)
  return {
    origin: frame.origin,
    method: frame.method,
    pathAndQuery: frame.pathAndQuery,
    headers: safeReplayHeaders(frame.replayHeaders, credentialHeaders),
    ...(body !== undefined ? { body } : {}),
  }
}

/** True when a header must never be shown or replayed verbatim (credential, CSRF, hop-by-hop, persona credential). */
function droppedHeader(name: string, credentialHeaders: ReadonlySet<string>): boolean {
  const lc = name.trim().toLowerCase()
  return (
    !lc ||
    lc.startsWith(':') ||
    HOP_BY_HOP_HEADERS.has(lc) ||
    isSensitiveHttpHeaderName(lc) ||
    credentialHeaders.has(lc) ||
    lc.includes('csrf') ||
    lc.includes('xsrf')
  )
}

/** Replay-safe captured headers (lower-cased names); values pass the worker-plane scrub. */
export function safeReplayHeaders(
  headers: Readonly<Record<string, string>>,
  credentialHeaders: ReadonlySet<string>,
  scrub: (text: string) => string = t => t,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [name, raw] of Object.entries(headers)) {
    if (typeof raw !== 'string' || droppedHeader(name, credentialHeaders)) continue
    const value = scrub(raw)
    if (value.includes('[redacted')) continue
    out[name.trim().toLowerCase()] = value
  }
  return out
}

function scrubBody(body: unknown, scrub: (text: string) => string): unknown {
  if (body === undefined) return undefined
  if (typeof body === 'string') return scrub(body)
  const text = scrub(JSON.stringify(body))
  try {
    return JSON.parse(text)
  } catch {
    return text
  }
}

/** Caller view of one captured frame: concrete values intact, every credential-bearing part stripped or scrubbed. */
export function scrubCapturedFrame(
  frame: ExploreCapturedFrame,
  credentialHeaders: ReadonlySet<string>,
  scrub: (text: string) => string,
): Record<string, unknown> {
  const body = scrubBody(frame.concreteBody, scrub)
  return {
    captureId: frame.captureId,
    operationKey: scrub(frame.operationKey),
    ...(frame.transport ? { transport: frame.transport } : {}),
    origin: frame.origin,
    method: frame.method,
    pathAndQuery: scrub(frame.pathAndQuery),
    replayHeaders: safeReplayHeaders(frame.replayHeaders, credentialHeaders, scrub),
    ...(body !== undefined ? { concreteBody: body } : {}),
    persona: frame.persona ?? null,
    status: frame.status ?? null,
    ...(frame.diffClass ? { diffClass: frame.diffClass } : {}),
    ...(frame.anomaly !== undefined ? { anomaly: frame.anomaly } : {}),
    exchangeIds: [...frame.exchangeIds],
  }
}

/** Acting persona for a replay: `opts.persona` / `opts.as` (explicit `null` = anonymous), else the capturing persona. */
export function replayPersonaOf(
  frame: ExploreCapturedFrame,
  opts: Record<string, unknown>,
): string | null {
  if (opts.persona === null || opts.as === null) return null
  return nonEmpty(opts.persona) || nonEmpty(opts.as) || nonEmpty(frame.persona) || null
}

/** Flatten a nested patch object into `dotted.key -> scalar` writes (arrays index as `key.0`). */
function flattenPatch(value: unknown, prefix: string, out: Map<string, SlotValue>, depth: number) {
  if (depth > MAX_PATCH_DEPTH) throw new Error('ctx.replay patch nests too deeply.')
  const container = Array.isArray(value) ? value : asRecord(value)
  if (container && (Array.isArray(value) ? value.length > 0 : Object.keys(container).length > 0)) {
    for (const [k, v] of Object.entries(container))
      flattenPatch(v, prefix ? `${prefix}.${k}` : k, out, depth + 1)
    return
  }
  const t = typeof value
  if (value === null || t === 'string' || t === 'number' || t === 'boolean')
    out.set(prefix, value as SlotValue)
  else throw new Error(`ctx.replay patch "${prefix}" must be a scalar or a nested object.`)
}

/** Patch key -> leaf slot paths: an exact slot path, else every body/query leaf whose path ends with `.<key>`. */
function resolvePatchSlots(tree: SlotTree, key: string): string[] {
  if (tree.nodes.has(key)) return [key]
  return tree.leaves
    .filter(l => l.location !== 'path' && (l.path === key || l.path.endsWith(`.${key}`)))
    .map(l => l.path)
}

function applyPatch(
  req: { method: string; path: string; headers: Record<string, string>; body?: string },
  patch: Record<string, unknown>,
): { path: string; body?: string; patched: string[] } {
  const writes = new Map<string, SlotValue>()
  flattenPatch(patch, '', writes, 0)
  const tree = decodeWireEnvelope({
    method: req.method,
    path: req.path,
    headers: req.headers,
    ...(req.body !== undefined ? { body: req.body } : {}),
  })
  const patches: SlotPatch[] = []
  for (const [key, value] of writes) {
    const slots = resolvePatchSlots(tree, key)
    if (slots.length === 0) {
      const known = tree.leaves.filter(l => l.location !== 'path').map(l => l.path)
      throw new Error(
        `ctx.replay patch "${key}" matches no captured slot ` +
          `(slots: ${known.slice(0, MAX_HINT_SLOTS).join(', ') || 'none'}).`,
      )
    }
    for (const slotPath of slots) patches.push({ slotPath, value })
  }
  const out = encodeWireEnvelope(patchWireSlots(tree, patches))
  return {
    path: out.path,
    ...(out.body !== undefined ? { body: out.body } : {}),
    patched: patches.map(p => p.slotPath),
  }
}

/**
 * Host-side replay request for a captured frame: captured protocol headers (credential / CSRF / hop-by-hop dropped) <
 * the acting persona's observed tenant headers (`opts.tenantHeaders: false` opts out) < caller `opts.headers`.
 * `opts.body` replaces the captured body; `opts.patch` then writes leaf slots through the slot codec.
 */
export function buildCapturedReplay(
  frame: ExploreCapturedFrame,
  opts: Record<string, unknown>,
  ctx: {
    readonly persona: string | null
    readonly tenantHeaders: Readonly<Record<string, string>>
    readonly credentialHeaders: ReadonlySet<string>
  },
): { readonly request: Record<string, unknown>; readonly patched: readonly string[] } {
  const caller = Object.fromEntries(
    Object.entries(asRecord(opts.headers) ?? {}).map(([k, v]) => [k.toLowerCase(), v]),
  )
  const tenant = opts.tenantHeaders === false ? {} : ctx.tenantHeaders
  const headers: Record<string, string> = {
    ...safeReplayHeaders(frame.replayHeaders, ctx.credentialHeaders),
    ...tenant,
    ...(caller as Record<string, string>),
  }
  const rawBody = opts.body !== undefined ? opts.body : frame.concreteBody
  let body =
    rawBody === undefined || rawBody === null
      ? undefined
      : typeof rawBody === 'string'
        ? rawBody
        : JSON.stringify(rawBody)
  let path = frame.pathAndQuery
  let patched: readonly string[] = []
  const patch = asRecord(opts.patch)
  if (patch && Object.keys(patch).length > 0) {
    const out = applyPatch(
      { method: frame.method, path, headers, ...(body !== undefined ? { body } : {}) },
      patch,
    )
    path = out.path
    body = out.body
    patched = out.patched
  }
  const request: Record<string, unknown> = {
    origin: frame.origin,
    method: frame.method,
    path,
    headers,
    ...(body !== undefined ? { body } : {}),
    persona: ctx.persona,
  }
  for (const k of REPLAY_PASSTHROUGH_KEYS) if (opts[k] !== undefined) request[k] = opts[k]
  return { request, patched }
}

/** Lower-cased credential header names the grant's personas carry (primary header credential + extra headers). */
export function personaCredentialHeaders(
  personas: Iterable<{
    readonly headerName?: string | null
    readonly extraHeaders?: Readonly<Record<string, string>> | null
  }>,
): Set<string> {
  const out = new Set<string>()
  for (const p of personas) {
    if (p.headerName) out.add(p.headerName.trim().toLowerCase())
    for (const name of Object.keys(p.extraHeaders ?? {})) out.add(name.trim().toLowerCase())
  }
  return out
}

/** Captured frames as protocol-detection frames (concrete JSON bodies re-serialized for the slot codec). */
export function capturedProtocolFrames(frames: Iterable<ExploreCapturedFrame>): Array<{
  method: string
  pathAndQuery: string
  headers: Readonly<Record<string, string>>
  body: string | null
  responseBody: string | null
}> {
  return [...frames].map(f => ({
    method: f.method,
    pathAndQuery: f.pathAndQuery,
    headers: f.replayHeaders,
    body:
      f.concreteBody === undefined
        ? null
        : typeof f.concreteBody === 'string'
          ? f.concreteBody
          : JSON.stringify(f.concreteBody),
    responseBody: f.responseBody ?? null,
  }))
}

/**
 * Resolve `ctx.replay(captureId, opts?)` against a store: the captured frame, the acting persona, and the host replay
 * request (with that persona's observed tenant headers). Unknown capture ids fail fast.
 */
export function prepareCapturedReplay(
  store: ExploreCapturedWireStore,
  args: Record<string, unknown>,
  ctx: {
    readonly tenantHeadersOf: (persona: string) => Readonly<Record<string, string>>
    readonly credentialHeaders: ReadonlySet<string>
  },
): {
  readonly frame: ExploreCapturedFrame
  readonly persona: string | null
  readonly request: Record<string, unknown>
  readonly patched: readonly string[]
  readonly authArgs: Record<string, unknown>
} {
  const captureId = nonEmpty(args.captureId)
  const opts = asRecord(args.opts) ?? {}
  const frame = captureId ? store.get(captureId) : undefined
  if (!frame)
    throw new Error(
      `ctx.replay: unknown captureId "${captureId.slice(0, 80)}" (see ctx.captured()).`,
    )
  const persona = replayPersonaOf(frame, opts)
  const { request, patched } = buildCapturedReplay(frame, opts, {
    persona,
    tenantHeaders: persona ? ctx.tenantHeadersOf(persona) : {},
    credentialHeaders: ctx.credentialHeaders,
  })
  const authArgs = opts.authChannel === undefined ? {} : { authChannel: opts.authChannel }
  return { frame, persona, request, patched, authArgs }
}

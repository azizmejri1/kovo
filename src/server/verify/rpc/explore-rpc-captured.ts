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
 * - `buildCapturedReplay`: the host-side replay / fork request (`ctx.replay` === `ctx.fork`), built ONLY through the
 *   universal `forkCapturedRequest` primitive (bound here to the SuperJSON meta restorers as `forkCapturedFrame`).
 *   Captured protocol headers < the acting persona's observed tenant headers < caller `opts.headers` /
 *   `opts.headerPatch`; `patch` / `pathPatch` / `queryPatch` / `swapEntityId` / `unset` write path segments, query,
 *   JSON, GraphQL, SuperJSON and Flight slots without breaking framing. The broker injects the persona's credentials
 *   and a fresh CSRF binding; a captured CSRF value is never replayed.
 * Pure structural logic: zero app-specific vocabulary.
 */
import type { CapturedWireFrame, CapturedWireVaultPort } from '../../core/ports/run-graph.ts'
import {
  type ForkCapturedRequestOptions,
  type ForkedCapturedRequest,
  type ForkSourceFrame,
  forkCapturedRequest,
  forkReplayHeaders,
  type SuperJsonMetaPort,
} from '../../protocol/fork-captured-request.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { SlotValue } from '../../protocol/slot-codec.ts'
import { asRecord } from '../../verify-claims.ts'
import {
  restoreQuerySuperJsonMeta,
  restoreSuperJsonMeta,
} from '../compiler/protocol-input-scope.ts'

export const AUTORIZE_REPL_TEMPLATE_REPLAYS = 'autorize.repl.template_replays'
const CAPTURE_ID_PREFIX = 'wire:'
// kovo-cap: render:captured templates listed by one ctx.captured() call when the caller passes no limit
const DEFAULT_CAPTURED_LIMIT = 50
// kovo-cap: render:captured templates listed by one ctx.captured() call (hard page ceiling)
const MAX_CAPTURED_LIMIT = 200
// kovo-cap: render:newest host exchange ids listed per captured template
const MAX_EXCHANGE_IDS_PER_CAPTURE = 8
/** SuperJSON `meta` restorers the universal fork primitive syncs tRPC envelopes through. */
const SUPERJSON_META: SuperJsonMetaPort = {
  restoreBody: restoreSuperJsonMeta,
  restoreQuery: restoreQuerySuperJsonMeta,
}

/** The universal captured-request fork bound to the SuperJSON meta restorers (REPL, verify, Autorize callers). */
export function forkCapturedFrame(
  frame: ForkSourceFrame,
  opts: ForkCapturedRequestOptions,
): ForkedCapturedRequest {
  return forkCapturedRequest(frame, opts, SUPERJSON_META)
}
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

/** Concrete body back on the wire: verbatim text, else re-serialized JSON. */
function serializeConcreteBody(body: unknown): string | undefined {
  if (body === undefined) return undefined
  return typeof body === 'string' ? body : JSON.stringify(body)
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
  const body = serializeConcreteBody(frame.concreteBody)
  return {
    origin: frame.origin,
    method: frame.method,
    pathAndQuery: frame.pathAndQuery,
    headers: safeReplayHeaders(frame.replayHeaders, credentialHeaders),
    ...(body !== undefined ? { body } : {}),
  }
}

/** Replay-safe captured headers (lower-cased names); values pass the worker-plane scrub. */
export function safeReplayHeaders(
  headers: Readonly<Record<string, string>>,
  credentialHeaders: ReadonlySet<string>,
  scrub: (text: string) => string = t => t,
): Record<string, string> {
  return forkReplayHeaders(headers, credentialHeaders, scrub)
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
  if (opts.persona === null || opts.as === null || opts.asPersona === null) return null
  return (
    nonEmpty(opts.persona) ||
    nonEmpty(opts.as) ||
    nonEmpty(opts.asPersona) ||
    nonEmpty(frame.persona) ||
    null
  )
}

const scalarRecord = (v: unknown): Record<string, SlotValue> | undefined =>
  asRecord(v) as Record<string, SlotValue> | undefined

/** `{ from?, to }` entity swap from untyped script opts (`to` required). */
function swapOf(v: unknown): { from?: string; to: string } | undefined {
  const r = asRecord(v)
  const to = r && (typeof r.to === 'string' || typeof r.to === 'number') ? String(r.to) : ''
  if (!r || !to) return undefined
  const from = typeof r.from === 'string' || typeof r.from === 'number' ? String(r.from) : undefined
  return from !== undefined ? { from, to } : { to }
}

/**
 * Host-side replay / fork request for a captured frame through `forkCapturedRequest`: captured protocol headers
 * (credential / CSRF / hop-by-hop dropped) < the acting persona's observed tenant headers (`opts.tenantHeaders: false`
 * opts out) < caller `opts.headers` / `opts.headerPatch`. `opts.body` replaces the captured body; `opts.patch`,
 * `pathPatch`, `queryPatch`, `swapEntityId`, `unset`, `method` and `pathOverride` then fork the wire.
 */
export function buildCapturedReplay(
  frame: ExploreCapturedFrame,
  opts: Record<string, unknown>,
  ctx: {
    readonly persona: string | null
    readonly tenantHeaders: Readonly<Record<string, string>>
    readonly credentialHeaders: ReadonlySet<string>
  },
): {
  readonly request: Record<string, unknown>
  readonly patched: readonly string[]
  readonly rebound: readonly string[]
} {
  const tenant = opts.tenantHeaders === false ? {} : ctx.tenantHeaders
  const swap = swapOf(opts.swapEntityId)
  const forked = forkCapturedFrame(
    {
      method: frame.method,
      pathAndQuery: frame.pathAndQuery,
      headers: frame.replayHeaders,
      body: serializeConcreteBody(frame.concreteBody) ?? null,
    },
    {
      asPersona: ctx.persona,
      credentialHeaders: ctx.credentialHeaders,
      headerPatch: {
        ...tenant,
        ...(asRecord(opts.headerPatch) as Record<string, string> | undefined),
        ...(asRecord(opts.headers) as Record<string, string> | undefined),
      },
      ...(opts.body !== undefined && opts.body !== null ? { body: opts.body } : {}),
      ...(asRecord(opts.patch) ? { patch: asRecord(opts.patch)! } : {}),
      ...(scalarRecord(opts.pathPatch) ? { pathPatch: scalarRecord(opts.pathPatch)! } : {}),
      ...(scalarRecord(opts.queryPatch) ? { queryPatch: scalarRecord(opts.queryPatch)! } : {}),
      ...(swap ? { swapEntityId: swap } : {}),
      ...(Array.isArray(opts.unset) ? { unset: opts.unset.map(String) } : {}),
      ...(typeof opts.method === 'string' && opts.method.trim() ? { method: opts.method } : {}),
      ...(typeof opts.pathOverride === 'string' ? { pathOverride: opts.pathOverride } : {}),
    },
  )
  if (swap && forked.rebound.length === 0)
    throw new Error('ctx.fork swapEntityId: the captured frame carries no matching entity id slot.')
  const request: Record<string, unknown> = {
    origin: frame.origin,
    method: forked.method,
    path: forked.pathAndQuery,
    headers: { ...forked.headers },
    ...(forked.body !== undefined ? { body: forked.body } : {}),
    persona: ctx.persona,
  }
  for (const k of REPLAY_PASSTHROUGH_KEYS) if (opts[k] !== undefined) request[k] = opts[k]
  return { request, patched: forked.patched, rebound: forked.rebound }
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
    body: serializeConcreteBody(f.concreteBody) ?? null,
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
  readonly rebound: readonly string[]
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
  const { request, patched, rebound } = buildCapturedReplay(frame, opts, {
    persona,
    tenantHeaders: persona ? ctx.tenantHeadersOf(persona) : {},
    credentialHeaders: ctx.credentialHeaders,
  })
  const authArgs = opts.authChannel === undefined ? {} : { authChannel: opts.authChannel }
  return { frame, persona, request, patched, rebound, authArgs }
}

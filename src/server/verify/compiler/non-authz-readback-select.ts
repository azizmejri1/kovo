/**
 * Readback selection for the authority-twin (`mass_assignment`, `prototype_pollution`) and `csrf` choreographies.
 * The untouched kernel binds every readback arm to ONE read view and requires a substantive JSON OBJECT payload
 * (`H.isSubstantiveObject`: a root JSON array never passes), so selection prefers object reads in two layers:
 *   - Layer 1 (`resolveReadbackSpec`, pure): cited / session-log reads ranked by structural binding to the write
 *     (argument-bound body read, or a REST singleton GET whose URL and own id carry the write's item id on the same
 *     resource collection) with substantive-object reads first; a cited collection array on another path yields to
 *     the write's own path.
 *   - Layer 2 (`resolveLiveObjectReadback`, live): when the resolved REST GET still answers a JSON array for an
 *     update-shaped write, read-only GETs on path-grammar-derived singleton paths are accepted only when they answer
 *     a 2xx object whose own id is the write's item id; a remaining array fails closed BEFORE any mutating write.
 * Pure path / JSON-key grammar only (zero app vocabulary); every verdict comes from the untouched kernel.
 */
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { baselineIdKeyKind } from '../inline/live-tenancy-baseline-helpers.ts'
import { parseJsonSafe } from '../inline/verify-prove-handlers-shared.ts'
import {
  buildReplayHeaders,
  NonAuthzLeafDepthExceededError,
  pathOnly,
  protocolReadPayload,
  scalarLeaves,
  type makeSender,
  type ScalarLeaf,
} from './non-authz-choreo-primitives.ts'
import { isPlainObject } from './non-authz-choreo-envelope.ts'
import { isDecodedRead } from './non-authz-decoded-op.ts'
import { decodeResponseJson, extractProtocolInputScope } from './protocol-input-scope.ts'
import { ANON_PRINCIPAL } from './trace-witness-plan.ts'

export const TRANSPORT_HINT =
  'A choreography arm got no response: retry once the target origin responds.'

/** Authenticated session actor (never the canonical anonymous principal). */
export const isAuthenticatedActor = (actor: string | null | undefined): actor is string =>
  typeof actor === 'string' && actor.trim() !== '' && actor.trim() !== ANON_PRINCIPAL

type Fact = Readonly<HostExchangeFact>

interface ReadbackSpec {
  readonly method: string
  readonly pathAndQuery: string
  readonly body: string | undefined
  readonly actor: string | null
  readonly requestHeaders: Readonly<Record<string, string>>
}

/** Kernel read-view payload of a readback: protocol `dataPayload` for non-GET reads, else decoded response JSON. */
export function decodedReadbackPayload(f: Fact, unwrapRpc = false): unknown {
  return protocolReadPayload(f) ?? decodeResponseJson(f, unwrapRpc)
}

/** Mirrors the kernel's `H.isSubstantiveObject`: a non-empty plain object that is no structured failure envelope. */
export function isSubstantiveObjectPayload(v: unknown): v is Record<string, unknown> {
  if (!isPlainObject(v) || Object.keys(v).length === 0) return false
  if (v.ok === false || v.success === false) return false
  if (v.error !== undefined && v.error !== null && v.error !== false && v.error !== '') return false
  return !(Array.isArray(v.errors) && v.errors.length > 0)
}

/** Scalar leaves of a JSON value (depth-ceiling overflow reads as none: such a read is never preferred). */
function safeLeaves(v: unknown): ScalarLeaf[] {
  try {
    return scalarLeaves(v)
  } catch (err) {
    if (err instanceof NonAuthzLeafDepthExceededError) return []
    throw err
  }
}

const VERSION_SEG_RE = /^v\d+$/i
/** Item-reference path segment: digit-bearing (numeric / UUID / prefixed id), never an API version segment. */
const isDigitRef = (seg: string): boolean => /\d/.test(seg) && !VERSION_SEG_RE.test(seg)
const segsOf = (p: string): string[] => pathOnly(p).split('/').filter(Boolean)
const is2xx = (f: Fact): boolean => (f.status ?? 0) >= 200 && (f.status ?? 0) < 300
const idScalar = (v: unknown): string | null =>
  (typeof v === 'string' && v.trim() !== '') || (typeof v === 'number' && Number.isFinite(v))
    ? String(v).trim()
    : null

/** Collection segment of a read: the one before a trailing item id, else the trailing static segment. */
function readSegment(rawPath: string, itemId: string | null): string {
  const segs = segsOf(rawPath)
  const seg =
    itemId !== null && segs.at(-1) === itemId ? segs.at(-2) : segs.findLast(s => !isDigitRef(s))
  return (seg ?? '').toLowerCase()
}

/**
 * Collection segments a write may address (grammar alone cannot tell `/<coll>/<id>/<action>` from a nested
 * `/<parent>/<id>/<coll>` when the ids coincide, so both stay admissible): before a trailing item id, before an
 * item id followed by one static segment, and the trailing static segment.
 */
function writeSegments(rawPath: string, itemId: string | null): ReadonlySet<string> {
  const segs = segsOf(rawPath)
  const out = new Set([readSegment(rawPath, itemId)])
  if (itemId !== null && segs.at(-2) === itemId && segs.length >= 3)
    out.add(segs.at(-3)!.toLowerCase())
  return out
}

/** Own id of a substantive object (top level, else one transport `data` / `result` wrapper level). */
function responseOwnIdOf(payload: unknown): string | null {
  if (!isSubstantiveObjectPayload(payload)) return null
  for (const node of [payload, payload.data, payload.result]) {
    if (!isPlainObject(node)) continue
    for (const [k, v] of Object.entries(node))
      if (baselineIdKeyKind(k) === 'self' && idScalar(v) !== null) return idScalar(v)
  }
  return null
}

/** First own-id scalar in the write's JSON request body (`{ id: 5, ... }` on a collection-path update). */
const requestOwnIdOf = (target: Fact): string | null =>
  safeLeaves(parseJsonSafe(target.rawRequestBody ?? ''))
    .filter(([p]) => baselineIdKeyKind(p.at(-1)!) === 'self')
    .map(([, v]) => idScalar(v))
    .find(v => v !== null) ?? null

/** Item id the write mutates: response own id, else request-body own id, else a trailing item-ref path segment. */
function extractPrimaryItemId(target: Fact, unwrapRpc: boolean): string | null {
  const last = segsOf(target.pathAndQuery).at(-1) ?? ''
  return (
    responseOwnIdOf(decodeResponseJson(target, unwrapRpc)) ??
    requestOwnIdOf(target) ??
    (isDigitRef(last) ? last : null)
  )
}

/**
 * Update-shaped write: PATCH / PUT, or a POST naming an existing item (trailing item-ref segment, an action segment
 * after the item id it answers with, or an own id in the request body). A plain collection POST is create-shaped.
 */
function isUpdateShapedWrite(target: Fact, itemId: string | null): boolean {
  const method = target.method.toUpperCase()
  if (method === 'PATCH' || method === 'PUT') return true
  if (method !== 'POST') return false
  const segs = segsOf(target.pathAndQuery)
  const last = segs.at(-1) ?? ''
  return (
    isDigitRef(last) ||
    (itemId !== null && segs.at(-2) === itemId) ||
    requestOwnIdOf(target) !== null
  )
}

/** Request-URL carriage of the item id: trailing path segment or a query-parameter value. */
function urlCarries(pathAndQuery: string, itemId: string): boolean {
  if (segsOf(pathAndQuery).at(-1) === itemId) return true
  const q = pathAndQuery.indexOf('?')
  return q >= 0 && [...new URLSearchParams(pathAndQuery.slice(q + 1)).values()].includes(itemId)
}

/**
 * Readback replayed around a write: any decoded read (REST GET, `POST /graphql` query, tRPC query) on the target
 * origin, replayed with its ORIGINAL method and body. Ranked: a structurally bound read (body read sharing a write
 * argument value, or a REST singleton GET of the write's item on the same collection segment) > same collection
 * segment > echoing one of `preferKeys` (the write's DTO keys) > same path; ties go to the latest. Substantive 2xx
 * object reads win first (cited, then session log), then any non-array cited read; a cited collection array on
 * another path yields to the write's own path. `getOnly` keeps the CSRF contract.
 */
export function resolveReadbackSpec(
  target: Fact,
  citedFacts: readonly Fact[],
  sourceLog: HostFactLog,
  opts: {
    readonly preferKeys?: readonly string[]
    readonly getOnly?: boolean
    readonly unwrapRpc?: boolean
  } = {},
): ReadbackSpec {
  const unwrapRpc = opts.unwrapRpc ?? false
  const targetPath = pathOnly(target.pathAndQuery)
  const itemId = extractPrimaryItemId(target, unwrapRpc)
  const isRead = (f: Fact) =>
    f.origin === target.origin &&
    f.exchangeId !== target.exchangeId &&
    (opts.getOnly ? f.method.toUpperCase() === 'GET' : isDecodedRead(f))
  const payloadOf = (f: Fact) => decodedReadbackPayload(f, unwrapRpc)
  const objRead = (f: Fact) => is2xx(f) && isSubstantiveObjectPayload(payloadOf(f))
  const atTarget = (f: Fact) => pathOnly(f.pathAndQuery) === targetPath
  const targetSegs = writeSegments(target.pathAndQuery, itemId)
  const kindMatches = (f: Fact) => targetSegs.has(readSegment(f.pathAndQuery, itemId))
  const prefer = new Set(opts.preferKeys ?? [])
  const echoes = (f: Fact) => safeLeaves(payloadOf(f)).some(([p]) => prefer.has(p.at(-1)!))
  // Argument values (ids, slugs) of the write; free text with whitespace (documents, prose) never binds.
  const args = (raw: string | null | undefined) =>
    safeLeaves(parseJsonSafe(raw ?? ''))
      .map(([, v]) => v)
      .filter(v => typeof v !== 'boolean' && !/\s/.test(String(v)))
  const targetArgs = new Set(args(target.rawRequestBody))
  const bodyBinds = (f: Fact) =>
    f.method.toUpperCase() !== 'GET' && args(f.rawRequestBody).some(v => targetArgs.has(v))
  // Same-integer ids of unrelated resources (`/tasks/5` vs a draft `5`) never bind: the collection must match.
  const singletonBinds = (f: Fact) =>
    f.method.toUpperCase() === 'GET' &&
    itemId !== null &&
    urlCarries(f.pathAndQuery, itemId) &&
    responseOwnIdOf(payloadOf(f)) === itemId &&
    kindMatches(f)
  const binds = (f: Fact) => bodyBinds(f) || singletonBinds(f)
  const rank = (f: Fact) =>
    (binds(f) ? 8 : 0) + (kindMatches(f) ? 4 : 0) + (echoes(f) ? 2 : 0) + (atTarget(f) ? 1 : 0)
  const best = (fs: readonly Fact[]) =>
    fs.reduce<Fact | undefined>((b, f) => (!b || rank(f) >= rank(b) ? f : b), undefined)
  const cited = citedFacts.filter(isRead)
  const logged = sourceLog
    .orderedExchanges()
    .filter(f => isRead(f) && is2xx(f) && (atTarget(f) || binds(f)))
  const nonArray = (f: Fact) => !Array.isArray(payloadOf(f))
  const pick =
    best(cited.filter(objRead)) ??
    best(logged.filter(objRead)) ??
    best(cited.filter(nonArray)) ??
    best(logged.filter(nonArray)) ??
    best([...cited, ...logged].filter(atTarget))
  const method = pick?.method.toUpperCase() ?? 'GET'
  return pick
    ? {
        method,
        pathAndQuery: pick.pathAndQuery,
        body: method === 'GET' ? undefined : (pick.rawRequestBody ?? undefined),
        actor: pick.actor ?? target.actor,
        requestHeaders: pick.requestHeaders,
      }
    : {
        method,
        pathAndQuery: target.pathAndQuery,
        body: undefined,
        actor: target.actor,
        requestHeaders: {},
      }
}

/**
 * Singleton GET paths derived from the write path by grammar alone (trailing-slash style kept): the write's own path,
 * the parent action route (`/<coll>/<id>/<action>` -> `/<coll>/<id>`), else the shallow top-level singleton
 * (`/<parent>/<pid>/<coll>` -> `/<coll>/<id>`) and the nested singleton (`/<parent>/<pid>/<coll>/<id>`).
 */
function deriveSingletonReadbackPaths(
  targetPath: string,
  currentPath: string,
  itemId: string | null,
): string[] {
  const slash = targetPath.endsWith('/') ? '/' : ''
  const segs = segsOf(targetPath)
  const last = segs.at(-1) ?? ''
  const join = (parts: readonly string[]) => `/${parts.join('/')}${slash}`
  const out = [targetPath]
  if (itemId !== null && last !== '' && !isDigitRef(last)) {
    if (segs.at(-2) === itemId) out.push(join(segs.slice(0, -1)))
    else {
      const parentRef = segs.at(-2)
      if (segs.length >= 3 && parentRef !== undefined && isDigitRef(parentRef))
        out.push(join([...segs.slice(0, -3), last, itemId]))
      out.push(join([...segs, itemId]))
    }
  }
  const current = pathOnly(currentPath)
  return [...new Set(out)].filter(p => p !== current)
}

type Sender = ReturnType<typeof makeSender>

export type LiveReadback =
  | {
      readonly ok: true
      readonly readback: ReadbackSpec
      readonly reader: string
      readonly rbHeaders: Record<string, string>
      readonly beforeFact: Fact
    }
  | { readonly ok: false; readonly reason: string; readonly hint: string }

/**
 * Before-readback of an authority-twin choreography: the Layer-1 readback (`resolveReadbackSpec`) read by its own
 * authenticated actor, else the writer. Zero extra requests when it answers a 2xx substantive object; for an
 * update-shaped plain-JSON write whose REST GET answers otherwise, upgrades to the first derived singleton GET
 * answering a 2xx object bound to the write's item id (or echoing a DTO key when the write names no id). A readback
 * still answering a JSON array fails closed before any mutating arm is sent.
 */
export async function resolveLiveObjectReadback(
  target: Fact,
  citedFacts: readonly Fact[],
  sourceLog: HostFactLog,
  p: {
    readonly label: string
    readonly writer: string
    readonly send: Sender
    readonly preferKeys?: readonly string[]
    readonly unwrapRpc?: boolean
  },
): Promise<LiveReadback> {
  const unwrapRpc = p.unwrapRpc ?? false
  const readback = resolveReadbackSpec(target, citedFacts, sourceLog, {
    ...(p.preferKeys ? { preferKeys: p.preferKeys } : {}),
    unwrapRpc,
  })
  const reader = isAuthenticatedActor(readback.actor) ? readback.actor : p.writer
  const transportFailed = {
    ok: false,
    reason: `${p.label}: ${TRANSPORT_HINT}`,
    hint: TRANSPORT_HINT,
  } as const
  const rbHeaders = buildReplayHeaders(
    readback.requestHeaders,
    readback.body !== undefined ? { bodyCodec: 'json' } : {},
  )
  const beforeFact = await p.send(
    readback.method,
    readback.pathAndQuery,
    rbHeaders,
    reader,
    readback.body,
  )
  if (!beforeFact) return transportFailed
  const beforePayload = decodedReadbackPayload(beforeFact, unwrapRpc)
  if (is2xx(beforeFact) && isSubstantiveObjectPayload(beforePayload))
    return { ok: true, readback, reader, rbHeaders, beforeFact }
  const itemId = extractPrimaryItemId(target, unwrapRpc)
  if (
    readback.method === 'GET' &&
    extractProtocolInputScope(target.rawRequestBody)?.kind === 'object' &&
    target.method.toUpperCase() !== 'GET' &&
    isUpdateShapedWrite(target, itemId)
  ) {
    const getHeaders = Object.fromEntries(
      Object.entries(buildReplayHeaders(readback.requestHeaders, {})).filter(
        ([k]) => k.toLowerCase() !== 'content-type',
      ),
    )
    const prefer = new Set(p.preferKeys ?? [])
    const bound = (payload: Record<string, unknown>) =>
      itemId !== null
        ? responseOwnIdOf(payload) === itemId
        : safeLeaves(payload).some(([lp]) => prefer.has(lp.at(-1)!))
    const targetPath = pathOnly(target.pathAndQuery)
    for (const path of deriveSingletonReadbackPaths(targetPath, readback.pathAndQuery, itemId)) {
      const candFact = await p.send('GET', path, getHeaders, reader)
      if (!candFact) return transportFailed
      const candPayload = decodedReadbackPayload(candFact, unwrapRpc)
      if (is2xx(candFact) && isSubstantiveObjectPayload(candPayload) && bound(candPayload)) {
        const upgraded = { ...readback, method: 'GET', pathAndQuery: path, body: undefined }
        return { ok: true, readback: upgraded, reader, rbHeaders: getHeaders, beforeFact: candFact }
      }
    }
  }
  if (Array.isArray(beforePayload))
    return {
      ok: false,
      reason:
        `${p.label}: mass_assign_collection_readback_unsupported ` +
        `(${readback.method} ${pathOnly(readback.pathAndQuery)} returned a JSON array)`,
      hint:
        'The resolved readback returned a JSON array (collection), which the authority-twin kernel rejects: ' +
        'cite a singleton item GET returning a JSON object alongside an update write (PATCH/PUT).',
    }
  return { ok: true, readback, reader, rbHeaders, beforeFact }
}

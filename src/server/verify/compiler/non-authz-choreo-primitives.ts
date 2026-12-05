/**
 * Structural primitives shared by the protocol-state non-AuthZ choreographies (`non-authz-protocol-choreo.ts`):
 * JSON / form-encoded request-body codec, own-property JSON-path edits (a `__proto__` key stays a plain data key),
 * kernel arm projection, the host-recorded sender, and readback resolution. Zero app-specific vocabulary; depth
 * bounded by `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`.
 */
import { createHash } from 'node:crypto'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../run-safety-budgets.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import { parseJsonSafe } from '../inline/verify-prove-handlers-shared.ts'

export type JsonScalar = string | number | boolean
export type ScalarLeaf = readonly [readonly string[], JsonScalar]

export const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set(
  'authorization proxy-authorization cookie x-api-key x-auth-token'.split(' '),
)

const ANON_PRINCIPAL = 'anon'
export const MUTATING_METHODS: ReadonlySet<string> = new Set('POST PUT PATCH DELETE'.split(' '))
const HOP_HEADERS: ReadonlySet<string> = new Set(
  'host content-length connection transfer-encoding'.split(' '),
)
export const ANTI_FORGERY_HEADERS: ReadonlySet<string> = new Set(
  'x-csrf-token x-xsrf-token csrf-token xsrf-token x-csrftoken x-antiforgery-token'.split(' '),
)
export const EMAIL_SHAPE_RE = /^([^\s@+]+)(?:\+[^\s@]+)?@([^\s@]+\.[^\s@]+)$/
const FORM_CONTENT_TYPE = 'application/x-www-form-urlencoded'

/** A JSON body nested past `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`: projection fails closed instead of dropping fields. */
export class NonAuthzLeafDepthExceededError extends Error {
  readonly failureCode = 'payload_leaf_depth_exceeded'
  readonly maxDepth: number
  constructor(maxDepth: number) {
    super(`JSON body nests deeper than the ${maxDepth}-level verify leaf ceiling`)
    this.name = 'NonAuthzLeafDepthExceededError'
    this.maxDepth = maxDepth
  }
}

/** Own-property scalar leaves of a JSON value (arrays indexed); throws past the registered depth ceiling. */
export function scalarLeaves(
  node: unknown,
  path: readonly string[] = [],
  out: ScalarLeaf[] = [],
): ScalarLeaf[] {
  if (typeof node === 'string' || typeof node === 'number' || typeof node === 'boolean')
    out.push([path, node])
  else if (node !== null && typeof node === 'object') {
    const entries = Object.entries(node as Record<string, unknown>)
    if (entries.length > 0 && path.length >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
      throw new NonAuthzLeafDepthExceededError(VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
    for (const [k, v] of entries) scalarLeaves(v, [...path, k], out)
  }
  return out
}

export const samePath = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((seg, i) => seg === b[i])

export const isProtoSeg = (seg: string): boolean =>
  seg === '__proto__' || seg === 'prototype' || seg === 'constructor'

function credentialFingerprint(fact: Readonly<HostExchangeFact>): string | null {
  const presented = Object.entries(fact.requestHeaders)
    .filter(([k, v]) => CREDENTIAL_HEADERS.has(k.toLowerCase()) && v.trim().length > 0)
    .map(([k, v]) => `${k.toLowerCase()}:${v.trim()}`)
    .sort()
    .join('\n')
  const basis = presented || (fact.actor ? `persona:${fact.actor}` : '')
  return basis ? createHash('sha256').update(basis).digest('hex') : null
}

export function toProtocolArm(fact: Readonly<HostExchangeFact>) {
  return {
    exchangeId: fact.exchangeId,
    seq: fact.seq,
    origin: fact.origin,
    method: fact.method,
    pathAndQuery: fact.pathAndQuery,
    status: fact.status ?? 0,
    requestJson: decodeRequestBody(fact)?.obj ?? parseJsonSafe(fact.rawRequestBody ?? ''),
    responseJson: parseJsonSafe(fact.rawResponseBody ?? ''),
    principalId: fact.actor ?? null,
    credentialFingerprint: credentialFingerprint(fact),
    requestOrigin: fact.requestHeaders.origin ?? fact.requestHeaders.Origin ?? null,
    startedAtMs: fact.startedAt ?? fact.timestampMs ?? null,
    endedAtMs:
      fact.startedAt !== undefined && fact.durationMs !== undefined
        ? fact.startedAt + fact.durationMs
        : null,
  }
}

export const pathOnly = (p: string): string => {
  const q = p.indexOf('?')
  return q >= 0 ? p.slice(0, q) : p
}

export const parseJsonObj = (raw: string | null | undefined): Record<string, unknown> | null => {
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

export type BodyCodec = 'json' | 'form'
export interface DecodedBody {
  readonly codec: BodyCodec
  readonly obj: Record<string, unknown>
}

/** Own-property write: a `__proto__` key stays a plain data key (never re-targets the host object's prototype). */
const ownSet = (o: Record<string, unknown>, k: string, v: unknown): void => {
  Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true })
}
const ownGet = (o: Record<string, unknown>, k: string): unknown =>
  Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined

const isFormBody = (fact: Readonly<HostExchangeFact>): boolean =>
  Object.entries(fact.requestHeaders).some(
    ([k, v]) => k.toLowerCase() === 'content-type' && v.toLowerCase().includes(FORM_CONTENT_TYPE),
  )

/** Flat form fields (repeated keys fail closed: a positional array has no single canary slot). */
function decodeFormBody(raw: string | null | undefined): Record<string, unknown> | null {
  if (!raw) return null
  const out: Record<string, unknown> = {}
  for (const [k, v] of new URLSearchParams(raw)) {
    if (ownGet(out, k) !== undefined) return null
    ownSet(out, k, v)
  }
  return Object.keys(out).length > 0 ? out : null
}

/** JSON object or `application/x-www-form-urlencoded` request body as a field object (null when neither). */
export function decodeRequestBody(fact: Readonly<HostExchangeFact>): DecodedBody | null {
  const form = isFormBody(fact)
  const obj = form ? decodeFormBody(fact.rawRequestBody) : parseJsonObj(fact.rawRequestBody)
  return obj ? { codec: form ? 'form' : 'json', obj } : null
}

export const encodeBody = (codec: BodyCodec, obj: Record<string, unknown>): string =>
  codec === 'form'
    ? new URLSearchParams(Object.entries(obj).map(([k, v]) => [k, String(v)])).toString()
    : JSON.stringify(obj)

export function cloneJson(node: unknown, depth = 0): unknown {
  if (node === null || typeof node !== 'object') return node
  if (depth >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
    throw new NonAuthzLeafDepthExceededError(VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
  if (Array.isArray(node)) return node.map(item => cloneJson(item, depth + 1))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>))
    ownSet(out, k, cloneJson(v, depth + 1))
  return out
}

export function readJsonPath(
  root: unknown,
  path: readonly string[],
): { found: boolean; value: unknown } {
  let cur: unknown = root
  for (const seg of path) {
    if (cur === null || typeof cur !== 'object' || !Object.prototype.hasOwnProperty.call(cur, seg))
      return { found: false, value: undefined }
    cur = (cur as Record<string, unknown>)[seg]
  }
  return { found: true, value: cur }
}

export function setJsonPath(
  root: Record<string, unknown>,
  path: readonly string[],
  value: JsonScalar,
) {
  let cur: Record<string, unknown> = root
  for (const seg of path.slice(0, -1)) {
    const next = ownGet(cur, seg)
    if (next && typeof next === 'object' && !Array.isArray(next)) {
      cur = next as Record<string, unknown>
      continue
    }
    const fresh: Record<string, unknown> = {}
    ownSet(cur, seg, fresh)
    cur = fresh
  }
  ownSet(cur, path.at(-1)!, value)
}

export function deleteJsonPath(root: Record<string, unknown>, path: readonly string[]) {
  const parents: Array<[Record<string, unknown>, string]> = []
  let cur: unknown = root
  for (let i = 0; i < path.length - 1; i++) {
    const seg = path[i]!
    if (!cur || typeof cur !== 'object' || Array.isArray(cur)) return
    const rec = cur as Record<string, unknown>
    if (!Object.prototype.hasOwnProperty.call(rec, seg)) return
    parents.push([rec, seg])
    cur = rec[seg]
  }
  if (!cur || typeof cur !== 'object' || Array.isArray(cur)) return
  delete (cur as Record<string, unknown>)[path.at(-1)!]
  for (let i = parents.length - 1; i >= 0; i--) {
    const [parent, seg] = parents[i]!
    const child = parent[seg]
    if (child && typeof child === 'object' && !Array.isArray(child) && !Object.keys(child).length)
      delete parent[seg]
  }
}

export function rotateUniqueEmails(
  obj: Record<string, unknown>,
  suffix: string,
  skipPaths: readonly (readonly string[])[] = [],
): Map<string, string> {
  const map = new Map<string, string>()
  for (const [p, v] of scalarLeaves(obj)) {
    if (typeof v !== 'string' || skipPaths.some(sp => samePath(sp, p))) continue
    const m = EMAIL_SHAPE_RE.exec(v)
    if (!m) continue
    const rotated = `${m[1]}+kovo_${suffix}@${m[2]}`
    setJsonPath(obj, p, rotated)
    map.set(v, rotated)
  }
  return map
}

export function substituteQueryValues(
  pathAndQuery: string,
  replacements: ReadonlyMap<string, string>,
): string {
  const qIdx = pathAndQuery.indexOf('?')
  if (qIdx < 0 || replacements.size === 0) return pathAndQuery
  const params = new URLSearchParams(pathAndQuery.slice(qIdx + 1))
  let changed = false
  for (const [k, v] of params.entries()) {
    const next = replacements.get(v)
    if (next !== undefined) {
      params.set(k, next)
      changed = true
    }
  }
  return changed ? `${pathAndQuery.slice(0, qIdx)}?${params.toString()}` : pathAndQuery
}

export function buildReplayHeaders(
  raw: Readonly<Record<string, string>>,
  opts: {
    readonly bodyCodec?: BodyCodec
    readonly stripAntiForgery?: boolean
    readonly overrideOrigin?: string
    readonly sameOriginReferer?: string
  },
): Record<string, string> {
  const out: Record<string, string> = {}
  let hasContentType = false
  for (const [k, v] of Object.entries(raw)) {
    const lc = k.toLowerCase()
    if (HOP_HEADERS.has(lc) || CREDENTIAL_HEADERS.has(lc)) continue
    if (opts.stripAntiForgery && ANTI_FORGERY_HEADERS.has(lc)) continue
    if (opts.overrideOrigin && lc === 'origin') continue
    if (opts.overrideOrigin && lc === 'referer') {
      if (opts.sameOriginReferer && v.startsWith(opts.sameOriginReferer)) out[k] = v
      continue
    }
    if (lc === 'content-type') hasContentType = true
    out[k] = v
  }
  if (opts.overrideOrigin) out.origin = opts.overrideOrigin
  if (opts.bodyCodec && !hasContentType)
    out['content-type'] = opts.bodyCodec === 'form' ? FORM_CONTENT_TYPE : 'application/json'
  return out
}

export function makeSender(transport: LiveChoreographTransport, log: HostFactLog, origin: string) {
  return async (
    method: string,
    pathAndQuery: string,
    headers: Readonly<Record<string, string>>,
    actor: string | null,
    body?: string,
    ambientAuth?: HostExchangeFact['ambientAuth'],
  ): Promise<Readonly<HostExchangeFact> | null> => {
    const upper = method.toUpperCase()
    try {
      const res = await transport({
        origin,
        method: upper,
        path: pathAndQuery,
        headers,
        ...(body !== undefined ? { body } : {}),
        principalId: actor ?? ANON_PRINCIPAL,
      })
      return log.recordExchange({
        exchangeId: res.exchangeId,
        origin,
        method: upper,
        pathAndQuery,
        status: res.status,
        requestHeaders: headers,
        rawRequestBody: body ?? null,
        responseHeaders: res.headers ?? {},
        rawResponseBody: res.bodyText ?? null,
        actor,
        ...(ambientAuth ? { ambientAuth } : {}),
      })
    } catch {
      return null
    }
  }
}

export function resolveReadbackSpec(
  target: Readonly<HostExchangeFact>,
  citedFacts: readonly Readonly<HostExchangeFact>[],
  sourceLog: HostFactLog,
) {
  const targetPath = pathOnly(target.pathAndQuery)
  const isGet = (f: Readonly<HostExchangeFact>) =>
    f.method.toUpperCase() === 'GET' && f.origin === target.origin
  const citedGets = citedFacts.filter(isGet)
  const pick =
    citedGets.find(f => pathOnly(f.pathAndQuery) === targetPath) ??
    citedGets.at(-1) ??
    sourceLog
      .orderedExchanges()
      .filter(
        f =>
          isGet(f) &&
          pathOnly(f.pathAndQuery) === targetPath &&
          (f.status ?? 0) >= 200 &&
          (f.status ?? 0) < 300,
      )
      .at(-1)
  return pick
    ? {
        pathAndQuery: pick.pathAndQuery,
        actor: pick.actor ?? target.actor,
        requestHeaders: pick.requestHeaders,
      }
    : { pathAndQuery: target.pathAndQuery, actor: target.actor, requestHeaders: {} }
}

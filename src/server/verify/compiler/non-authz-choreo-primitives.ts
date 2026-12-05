/**
 * Structural primitives shared by the protocol-state non-AuthZ choreographies (`non-authz-protocol-choreo.ts`):
 * JSON / form-encoded request-body codec, own-property JSON-path edits (a `__proto__` key stays a plain data key),
 * kernel arm projection, the host-recorded sender, and readback resolution. Zero app-specific vocabulary; depth
 * bounded by `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`.
 */
import { createHash } from 'node:crypto'
import { BROKER_OWNED_HEADERS, CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../run-safety-budgets.ts'
import { ANTI_FORGERY_BODY_KEYS } from '../inline/choreograph-primitives.ts'
import type { LiveChoreographTransport } from '../inline/verify-auto-choreograph.ts'
import { parseJsonSafe } from '../inline/verify-prove-handlers-shared.ts'

export type JsonScalar = string | number | boolean
export type ScalarLeaf = readonly [readonly string[], JsonScalar]

export { CREDENTIAL_HEADERS }

const ANON_PRINCIPAL = 'anon'
export const MUTATING_METHODS: ReadonlySet<string> = new Set('POST PUT PATCH DELETE'.split(' '))
/** Hop-by-hop framing headers; `host` / `content-length` ride `BROKER_OWNED_HEADERS`. */
const HOP_HEADERS: ReadonlySet<string> = new Set(['connection', 'transfer-encoding'])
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
    if (BROKER_OWNED_HEADERS.has(lc) || HOP_HEADERS.has(lc)) continue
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
    out['content-type'] = opts.bodyCodec === 'form' ? FORM_CONTENT_TYPE : JSON_CONTENT_TYPE
  return out
}

/** Request headers a cross-origin browser `<form>` / no-cors fetch may set itself (CORS-safelisted, non-credential). */
const CORS_SAFELISTED_FORWARD: ReadonlySet<string> = new Set(
  'accept accept-language content-language'.split(' '),
)
export const JSON_CONTENT_TYPE = 'application/json'

/** Content-type a cross-origin page can send WITHOUT a CORS preflight for the given body codec. */
export const browserSimpleContentType = (codec: BodyCodec): string =>
  codec === 'form' ? FORM_CONTENT_TYPE : 'text/plain'

/** Query-param, body-key, or header name that carries an anti-forgery token (exact-name set membership). */
export const isAntiForgeryName = (name: string): boolean => {
  const lc = name.trim().toLowerCase()
  return ANTI_FORGERY_BODY_KEYS.has(lc) || ANTI_FORGERY_HEADERS.has(lc)
}

/** Drops anti-forgery query params; `stripped` reports whether any token param was present. */
export function stripAntiForgeryQuery(pathAndQuery: string): {
  readonly pathAndQuery: string
  readonly stripped: boolean
} {
  const qIdx = pathAndQuery.indexOf('?')
  if (qIdx < 0) return { pathAndQuery, stripped: false }
  const params = [...new URLSearchParams(pathAndQuery.slice(qIdx + 1))]
  const kept = params.filter(([k]) => !isAntiForgeryName(k))
  if (kept.length === params.length) return { pathAndQuery, stripped: false }
  const qs = new URLSearchParams(kept).toString()
  return { pathAndQuery: `${pathAndQuery.slice(0, qIdx)}${qs ? `?${qs}` : ''}`, stripped: true }
}

/**
 * Deep clone with every anti-forgery key removed at any nesting level (arrays included). Throws
 * `NonAuthzLeafDepthExceededError` past `VERIFY_PAYLOAD_MAX_LEAF_DEPTH` so a token can never hide below the ceiling.
 */
export function stripAntiForgeryDeep(node: unknown): {
  readonly value: unknown
  readonly stripped: boolean
} {
  let stripped = false
  const walk = (cur: unknown, depth: number): unknown => {
    if (cur === null || typeof cur !== 'object') return cur
    if (depth >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
      throw new NonAuthzLeafDepthExceededError(VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
    if (Array.isArray(cur)) return cur.map(item => walk(item, depth + 1))
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(cur as Record<string, unknown>)) {
      if (isAntiForgeryName(k)) stripped = true
      else ownSet(out, k, walk(v, depth + 1))
    }
    return out
  }
  return { value: walk(node, 0), stripped }
}

/** True when the request carries an anti-forgery token in a header, query param, or (nested) body field. */
export function hasAntiForgeryArtifact(fact: Readonly<HostExchangeFact>): boolean {
  if (Object.keys(fact.requestHeaders).some(isAntiForgeryName)) return true
  if (stripAntiForgeryQuery(fact.pathAndQuery).stripped) return true
  const obj = decodeRequestBody(fact)?.obj
  if (!obj) return false
  try {
    return stripAntiForgeryDeep(obj).stripped
  } catch (err) {
    // An over-deep sibling is simply not an eligible valid-token base; the probe itself fails closed upstream.
    if (err instanceof NonAuthzLeafDepthExceededError) return false
    throw err
  }
}

/**
 * Headers for a cross-origin CSRF probe exactly as a hostile page's browser would send them: CORS-safelisted
 * headers only (custom/anti-forgery/credential headers dropped), attacker `Origin` + `Referer`, and the given
 * content-type. Ambient cookies are attached by the transport for the victim principal.
 */
export function buildCrossOriginProbeHeaders(
  raw: Readonly<Record<string, string>>,
  opts: { readonly origin: string; readonly contentType: string },
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw)) {
    const lc = k.toLowerCase()
    if (CORS_SAFELISTED_FORWARD.has(lc)) out[lc] = v
  }
  out.origin = opts.origin
  out.referer = `${opts.origin}/`
  out['content-type'] = opts.contentType
  return out
}

const headerList = (v: string | undefined): Set<string> =>
  new Set(
    (v ?? '')
      .split(',')
      .map(s => s.trim().toLowerCase())
      .filter(Boolean),
  )

/** Methods a hostile page can send cross-origin WITHOUT a CORS preflight (mutating subset of the Fetch safelist). */
const CORS_SIMPLE_WRITE_METHODS: ReadonlySet<string> = new Set(['POST'])
export const isCorsSimpleWriteMethod = (method: string): boolean =>
  CORS_SIMPLE_WRITE_METHODS.has(method.toUpperCase())

/**
 * Whether a CORS preflight response grants a credentialed cross-origin write: 2xx, exact (non-wildcard)
 * `Access-Control-Allow-Origin`, `Allow-Credentials: true`, every requested header in `Allow-Headers`, and the
 * method in `Allow-Methods` unless it is the CORS-simple `POST`. Under credentials `*` is a literal, never a wildcard.
 */
export function preflightGrantsCredentialedWrite(
  fact: Readonly<HostExchangeFact>,
  crossOrigin: string,
  method: string,
  requestHeaders: readonly string[],
): boolean {
  const status = fact.status ?? 0
  if (status < 200 || status >= 300) return false
  const h: Record<string, string> = {}
  for (const [k, v] of Object.entries(fact.responseHeaders ?? {})) h[k.toLowerCase()] = v
  if ((h['access-control-allow-origin'] ?? '').trim().toLowerCase() !== crossOrigin.toLowerCase())
    return false
  if ((h['access-control-allow-credentials'] ?? '').trim().toLowerCase() !== 'true') return false
  const allowedHeaders = headerList(h['access-control-allow-headers'])
  if (requestHeaders.some(name => !allowedHeaders.has(name.toLowerCase()))) return false
  return (
    isCorsSimpleWriteMethod(method) ||
    headerList(h['access-control-allow-methods']).has(method.toLowerCase())
  )
}

export type CookieSameSite = 'None' | 'Lax' | 'Strict'

/**
 * Host-recorded SameSite of the victim's authenticating session cookie (bound `Set-Cookie` via
 * `HostFactLog.resolveSameSite`), first resolvable fact wins. Unrecorded / unspecified resolves to the modern-browser
 * default `Lax` — never `None` — so a cross-site write is only reachable when the app explicitly opted in.
 */
export function resolveVictimCookieSameSite(
  sourceLog: HostFactLog,
  facts: readonly Readonly<HostExchangeFact>[],
): CookieSameSite {
  for (const fact of facts) {
    const raw = (sourceLog.resolveSameSite(fact.exchangeId) ?? fact.sameSite)?.trim().toLowerCase()
    if (raw === 'none') return 'None'
    if (raw === 'strict') return 'Strict'
    if (raw === 'lax') return 'Lax'
  }
  return 'Lax'
}

const isAccepted = (fact: Readonly<HostExchangeFact>): boolean =>
  (fact.status ?? 0) >= 200 && (fact.status ?? 0) < 300

/**
 * Kernel `csrfToken` tags derived from what each arm carried on the wire, never constants. With a token mechanism the
 * control is `valid` only when it carried an anti-forgery artifact the sent probe lacks (an observed token-stripped
 * differential); with none on the target, only when the tokenless same-origin replay was itself accepted.
 */
export function observeCsrfTokenTags(arms: {
  readonly tokenObserved: boolean
  readonly control: Readonly<HostExchangeFact>
  readonly unauth: Readonly<HostExchangeFact>
  readonly probe: Readonly<HostExchangeFact>
}) {
  const wire = (f: Readonly<HostExchangeFact>) =>
    hasAntiForgeryArtifact(f) ? ('valid' as const) : ('missing' as const)
  const probe = wire(arms.probe)
  const controlValid = arms.tokenObserved
    ? wire(arms.control) === 'valid' && probe === 'missing'
    : isAccepted(arms.control)
  return {
    control: controlValid ? ('valid' as const) : ('missing' as const),
    unauth: wire(arms.unauth),
    probe,
  }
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

type ProbeSender = ReturnType<typeof makeSender>
export type BrowserProbeOutcome =
  | { readonly kind: 'sent'; readonly fact: Readonly<HostExchangeFact> }
  | { readonly kind: 'transport_failed' }
  | { readonly kind: 'preflight_protected'; readonly status: number }
  | { readonly kind: 'method_preflight_denied'; readonly method: string; readonly status: number }

/** Statuses by which a server refuses a body for its content-type rather than its authorization. */
const CONTENT_TYPE_REFUSAL_STATUSES: ReadonlySet<number> = new Set([400, 415])

/**
 * Sends the cross-origin CSRF probe in the shape a hostile page's browser can actually emit.
 * - Non-simple methods (`PUT`/`PATCH`/`DELETE`) are ALWAYS preflighted by a browser: an uncredentialed `OPTIONS`
 *   must grant the method credentialed from the attacker origin, else `method_preflight_denied` (never sent).
 * - `POST`: first a preflight-free request (form or `text/plain` body); if that is refused and the body is JSON, a
 *   preflight must grant credentialed `application/json` before a JSON probe is sent. A content-type refusal plus a
 *   denied preflight fails closed as `preflight_protected` (0 FP on JSON-only apps).
 */
export async function sendBrowserReachableProbe(p: {
  readonly send: ProbeSender
  readonly method: string
  readonly path: string
  readonly body: string
  readonly codec: BodyCodec
  readonly crossOrigin: string
  readonly headersFor: (contentType: string) => Record<string, string>
  readonly actor: string | null
  readonly ambientAuth: HostExchangeFact['ambientAuth']
}): Promise<BrowserProbeOutcome> {
  const method = p.method.toUpperCase()
  const fire = async (contentType: string): Promise<BrowserProbeOutcome> => {
    const fact = await p.send(
      method,
      p.path,
      p.headersFor(contentType),
      p.actor,
      p.body,
      p.ambientAuth,
    )
    return fact ? { kind: 'sent', fact } : { kind: 'transport_failed' }
  }
  const askPreflight = (requestHeaders: readonly string[]) =>
    p.send(
      'OPTIONS',
      p.path,
      {
        origin: p.crossOrigin,
        'access-control-request-method': method,
        ...(requestHeaders.length > 0
          ? { 'access-control-request-headers': requestHeaders.join(', ') }
          : {}),
      },
      null,
    )
  const simpleType = browserSimpleContentType(p.codec)
  if (!isCorsSimpleWriteMethod(method)) {
    const wantsJson = p.codec === 'json'
    const preflight = await askPreflight(wantsJson ? ['content-type'] : [])
    if (!preflight) return { kind: 'transport_failed' }
    if (!preflightGrantsCredentialedWrite(preflight, p.crossOrigin, method, []))
      return { kind: 'method_preflight_denied', method, status: preflight.status ?? 0 }
    const jsonGranted =
      wantsJson &&
      preflightGrantsCredentialedWrite(preflight, p.crossOrigin, method, ['content-type'])
    return fire(jsonGranted ? JSON_CONTENT_TYPE : simpleType)
  }
  const simple = await p.send(
    method,
    p.path,
    p.headersFor(simpleType),
    p.actor,
    p.body,
    p.ambientAuth,
  )
  if (!simple) return { kind: 'transport_failed' }
  const status = simple.status ?? 0
  if (isAccepted(simple) || p.codec === 'form') return { kind: 'sent', fact: simple }
  const preflight = await askPreflight(['content-type'])
  if (!preflight) return { kind: 'transport_failed' }
  if (preflightGrantsCredentialedWrite(preflight, p.crossOrigin, method, ['content-type']))
    return fire(JSON_CONTENT_TYPE)
  return CONTENT_TYPE_REFUSAL_STATUSES.has(status)
    ? { kind: 'preflight_protected', status }
    : { kind: 'sent', fact: simple }
}

const protocolRequestOf = (f: Readonly<HostExchangeFact>) => ({
  origin: f.origin,
  method: f.method,
  path: f.pathAndQuery,
  headers: f.requestHeaders,
  ...(f.rawRequestBody ? { body: f.rawRequestBody } : {}),
})

/** A read the kernel readback view accepts: a GET, or a non-batch GraphQL / tRPC query on any method. */
export function isDecodedRead(f: Readonly<HostExchangeFact>): boolean {
  if (f.method.toUpperCase() === 'GET') return true
  const d = decodeProtocolRequest(protocolRequestOf(f))
  return d.isReadOperation && !d.isBatch && (d.transport === 'graphql' || d.transport === 'trpc')
}

/** Decoded data payload of a non-GET protocol read (GraphQL `data`, tRPC result); `undefined` unless it decoded `ok`. */
export function protocolReadPayload(f: Readonly<HostExchangeFact>): unknown {
  if (f.method.toUpperCase() === 'GET' || !isDecodedRead(f)) return undefined
  const res = decodeProtocolResponse(protocolRequestOf(f), {
    status: f.status ?? 0,
    headers: f.responseHeaders ?? {},
    body: f.rawResponseBody ?? '',
  })
  return res.outcome === 'ok' ? res.dataPayload : undefined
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

/**
 * Readback replayed around a write: any decoded read (REST GET, `POST /graphql` query, tRPC query) on the target origin,
 * replayed with its ORIGINAL method and body. Cited reads first, then the session log (same path or argument-bound
 * only). Ranked: a body read binding one of the write's argument values (same resource id) > a read echoing one of
 * `preferKeys` (the write's DTO leaf keys) > a same-path read; ties go to the latest. `getOnly` keeps the CSRF contract.
 */
export function resolveReadbackSpec(
  target: Readonly<HostExchangeFact>,
  citedFacts: readonly Readonly<HostExchangeFact>[],
  sourceLog: HostFactLog,
  opts: { readonly preferKeys?: readonly string[]; readonly getOnly?: boolean } = {},
) {
  const targetPath = pathOnly(target.pathAndQuery)
  const isRead = (f: Readonly<HostExchangeFact>) =>
    f.origin === target.origin &&
    f.exchangeId !== target.exchangeId &&
    (opts.getOnly ? f.method.toUpperCase() === 'GET' : isDecodedRead(f))
  const atTarget = (f: Readonly<HostExchangeFact>) => pathOnly(f.pathAndQuery) === targetPath
  const prefer = new Set(opts.preferKeys ?? [])
  const echoes = (f: Readonly<HostExchangeFact>) => {
    const payload = protocolReadPayload(f) ?? parseJsonSafe(f.rawResponseBody ?? '')
    return safeLeaves(payload).some(([p]) => prefer.has(p.at(-1)!))
  }
  // Argument values (ids, slugs) of the write; free text with whitespace (documents, prose) never binds.
  const args = (raw: string | null | undefined) =>
    safeLeaves(parseJsonSafe(raw ?? ''))
      .map(([, v]) => v)
      .filter(v => typeof v !== 'boolean' && !/\s/.test(String(v)))
  const targetArgs = new Set(args(target.rawRequestBody))
  const binds = (f: Readonly<HostExchangeFact>) =>
    f.method.toUpperCase() !== 'GET' && args(f.rawRequestBody).some(v => targetArgs.has(v))
  const rank = (f: Readonly<HostExchangeFact>) =>
    (binds(f) ? 4 : 0) + (echoes(f) ? 2 : 0) + (atTarget(f) ? 1 : 0)
  const best = (fs: readonly Readonly<HostExchangeFact>[]) =>
    fs.reduce<Readonly<HostExchangeFact> | undefined>(
      (b, f) => (!b || rank(f) >= rank(b) ? f : b),
      undefined,
    )
  const logged = sourceLog
    .orderedExchanges()
    .filter(f => isRead(f) && (f.status ?? 0) >= 200 && (f.status ?? 0) < 300)
  const pick = best(citedFacts.filter(isRead)) ?? best(logged.filter(f => atTarget(f) || binds(f)))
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

// ---- mass-assignment leaf selection (pure, structural) ------------------------------------------------------

const SINGLE_TOKEN_RE = /^(?:[a-z0-9]+(?:[_.:-][a-z0-9]+)*|[A-Z0-9]+(?:[_.:-][A-Z0-9]+)*)$/
/** Upper-case enum constant (`ADMIN`, `IN_PROGRESS`): never a free-text benign value. */
const ENUM_TOKEN_RE = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/
/** Identity / reference key (`id`, `uuid`, `ownerId`, `owner_id`, `tagIds`). */
const ID_KEY_RE = /^(?:id|uuid)$|(?:Id|Ids|_id|_ids)$/

export function findDiffLeaves(
  baseLeaves: readonly ScalarLeaf[],
  variantLeaves: readonly ScalarLeaf[],
): ScalarLeaf[] {
  const extra = variantLeaves.filter(
    ([vp]) => !vp.some(isProtoSeg) && !baseLeaves.some(([bp]) => samePath(bp, vp)),
  )
  return extra.length > 0
    ? extra
    : variantLeaves.filter(
        ([vp, vv]) =>
          !vp.some(isProtoSeg) && baseLeaves.some(([bp, bv]) => samePath(bp, vp) && bv !== vv),
      )
}

/** Readback values of a write leaf: the exact path, else every same-key leaf (GraphQL / envelope re-rooted reads). */
export function readbackValues(readback: unknown, path: readonly string[]): unknown[] {
  const exact = readJsonPath(readback, path)
  if (exact.found) return [exact.value]
  const key = path.at(-1)
  return scalarLeaves(readback)
    .filter(([p]) => p.at(-1) === key && !p.some(isProtoSeg))
    .map(([, v]) => v)
}

/** Distinct scalar values the session has observed under `key` (request and response bodies, depth-safe). */
export function sessionValuesOf(sourceLog: HostFactLog, key: string): JsonScalar[] {
  const out = new Set<JsonScalar>()
  for (const f of sourceLog.orderedExchanges()) {
    for (const raw of [f.rawRequestBody, f.rawResponseBody]) {
      const json = parseJsonSafe(raw ?? '')
      if (json === undefined || json === null) continue
      let leaves: ScalarLeaf[] = []
      try {
        leaves = scalarLeaves(json)
      } catch (err) {
        if (!(err instanceof NonAuthzLeafDepthExceededError)) throw err
      }
      for (const [p, v] of leaves) if (p.at(-1) === key && !p.some(isProtoSeg)) out.add(v)
    }
  }
  return [...out]
}

const PREEXISTING_REASON = 'mass_assignment: mass_assign_restricted_value_preexisting'
export const PREEXISTING_HINT =
  'The restricted field already holds the cited value and the session observed no other value for it: ' +
  'cite a write setting a value the account does not already have.'

/**
 * Restricted leaf (or the explicit diff) to probe, matched against the before-readback BY LEAF KEY. A leaf whose value
 * the readback already holds is never probed as-is: a boolean flips, an enum / number takes another session-observed
 * value for the same key; otherwise a structured unavailable reason (never a pre-existing probe).
 */
export function pickRestrictedLeaves(
  variantLeaves: readonly ScalarLeaf[],
  explicitDiff: readonly ScalarLeaf[],
  beforeJson: unknown,
  sessionValues: (key: string) => readonly JsonScalar[],
): ScalarLeaf[] | string {
  const nonProto = variantLeaves.filter(([p]) => !p.some(isProtoSeg))
  const notPreexisting = ([p, v]: ScalarLeaf): boolean => !readbackValues(beforeJson, p).includes(v)
  const validDiff = explicitDiff.filter(notPreexisting)
  if (validDiff.length > 0) return validDiff
  const score = ([, v]: ScalarLeaf): number => {
    if (typeof v === 'boolean' || typeof v === 'number') return 3
    if (EMAIL_SHAPE_RE.test(v)) return -2
    return SINGLE_TOKEN_RE.test(v) ? 1 : 0
  }
  const bestOf = (candidates: readonly ScalarLeaf[]): ScalarLeaf => {
    let best = candidates[0]!
    let bestScore = score(best)
    for (let i = 1; i < candidates.length; i++) {
      const cur = candidates[i]!
      const s = score(cur)
      if (s >= bestScore) {
        best = cur
        bestScore = s
      }
    }
    return best
  }
  const pool = nonProto.filter(notPreexisting)
  if (pool.length > 0) return [bestOf(pool)]
  const preexisting = explicitDiff.length > 0 ? explicitDiff : nonProto
  if (preexisting.length === 0) return 'mass_assignment: mass_assign_no_restricted_field'
  const [path, value] = bestOf(preexisting)
  const current = readbackValues(beforeJson, path)
  if (typeof value === 'boolean')
    return current.includes(!value) ? PREEXISTING_REASON : [[path, !value]]
  const alt = sessionValues(path.at(-1)!).find(
    v =>
      typeof v === typeof value &&
      v !== value &&
      !current.includes(v) &&
      (typeof v !== 'string' || SINGLE_TOKEN_RE.test(v)),
  )
  return alt === undefined ? PREEXISTING_REASON : [[path, alt]]
}

const prefixOverlap = (a: readonly string[], b: readonly string[]): boolean =>
  a.slice(0, b.length).every((seg, i) => seg === b[i]) ||
  b.slice(0, a.length).every((seg, i) => seg === a[i])
/** Benign leaf is path-disjoint from every restricted path (no equal/ancestor/descendant, no re-rooted twin). */
export const disjointBenign =
  (restricted: readonly (readonly string[])[], attackerValue: unknown) =>
  ([p, v]: ScalarLeaf): boolean =>
    v !== attackerValue && restricted.every(r => !prefixOverlap(p, r) && p.at(-1) !== r.at(-1))

/** A leaf that can carry a benign write: no `__` meta / id / FK key, no enum constant, no boolean toggle. */
export const benignShape = ([p, v]: ScalarLeaf): boolean => {
  const key = p.at(-1) ?? ''
  if (key.startsWith('__') || ID_KEY_RE.test(key) || typeof v === 'boolean') return false
  return typeof v !== 'string' || !ENUM_TOKEN_RE.test(v)
}

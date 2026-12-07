/**
 * C24 W0-A Plane-1 `CapturedWireVault`: the run's host-only, lossless store of verified HTTP exchanges.
 *
 * Plane 1 (this module) keeps what a faithful replay needs: the concrete path + query (signed-URL / secret query
 * params scrubbed), every non-credential request header verbatim (tenant-context headers such as `x-team-id`, and
 * protocol headers such as `next-action`, `rsc`, `next-router-state-tree`, `x-trpc-source`), the verbatim request body
 * with real JSON types (only `SECRET_FIELD_KEY_RE`-keyed fields and registered `NamedSecret` values scrubbed), the
 * response status / headers / body (including Next.js Flight `text/x-component`), the host exchange id, the protocol
 * transport + canonical `OperationKey`, and `M -> R` causal readback links.
 *
 * Credential custody: `cookie`, `authorization`, `proxy-authorization`, `x-api-key` and every
 * `SENSITIVE_HTTP_HEADER_RE` header are dropped; CSRF header VALUES are dropped while the header NAME is kept in
 * `csrfHeaderName`. Frames never leave the host: prompts read the Plane-2 `WireTemplateCatalog` projection.
 */
import {
  CAPTURED_WIRE_SECRET_FIELD_KEY_RE as SECRET_FIELD_KEY_RE,
  type CapturedWireFilter,
  type CapturedWireFrame,
  type CapturedWireInput,
  type CapturedWireTransport,
  type CapturedWireVaultCounters,
  type CapturedWireVaultPort,
  type CausalReadbackLink,
} from '../core/ports/run-graph.ts'
import { decodeURIComponentSafe } from '../core/dedup/dedupe.ts'
import { defaultRuntimeEnv, type RuntimeEnv } from '../core/fx/index.ts'
import { extractNextActionFlightData } from '../core/http/next-flight.ts'
import { compileSecretMatcher, type SecretMatcher } from '../core/redact/redact-matcher.ts'
import { normalizeRouteTemplate } from '../core/url/route-template.ts'
import { decodeProtocolRequest } from '../protocol/operation-ir.ts'
import { redactSignedUrlQueryParams, SENSITIVE_HTTP_HEADER_RE } from '../redact.ts'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../run-safety-budgets.ts'
import { extractDeepEntityIds } from './persona-object-ledger.ts'

/** Concrete path + query ceiling (8 KiB): long cursors / filters survive, bounded against OOM. */
const MAX_PATH_BYTES = 8 * 1024
/** Verbatim request body ceiling (32 KiB); a longer body is kept as a truncated, non-replayable prefix. */
const MAX_REQUEST_BODY_BYTES = 32 * 1024
/** Response body ceiling (64 KiB): matches the Flight decoder's scan window. */
const MAX_RESPONSE_BODY_BYTES = 64 * 1024
/** Per-header value ceiling (`next-router-state-tree` can be long). */
const MAX_HEADER_VALUE_BYTES = 8 * 1024
/** Scrub-input ceiling: bodies are scrubbed BEFORE clipping so a secret straddling the clip never leaks a prefix. */
const MAX_SCRUB_INPUT_BYTES = 256 * 1024
/** JSON scrub recursion guard; deeper subtrees are scrubbed wholesale (fail-closed). */
const MAX_SCRUB_DEPTH = 128
/** `M -> R` association window. */
const CAUSAL_READBACK_WINDOW_MS = 10 * 60_000
// kovo-cap: physical:CAPTURED_WIRE_VAULT_PINNED — Tier-0 (Phase-0 + canonical template) frames survive probe churn; they
// are evicted only past this hard ceiling (4x the Tier-1 budget), and every Phase-0 eviction is counted.
const PINNED_VAULT_MAX_BYTES = 4 * CAPTURED_WIRE_VAULT_MAX_BYTES
/** Template-richness weight of one extracted entity id (ids dominate body length when picking the canonical frame). */
const RICHNESS_PER_ENTITY_ID = 4096

const REDACTED = '[redacted]'
export const CSRF_HEADER_NAMES: ReadonlySet<string> = new Set([
  'x-csrf-token',
  'x-xsrf-token',
  'csrf-token',
  'x-csrftoken',
  'xsrf-token',
])
const CREDENTIAL_HEADER_NAMES: ReadonlySet<string> = new Set([
  'cookie',
  'authorization',
  'proxy-authorization',
  'x-api-key',
])
const RESPONSE_CREDENTIAL_HEADER_NAMES: ReadonlySet<string> = new Set(['set-cookie', 'set-cookie2'])
const CONTROL_CHARS_RE = /[\r\n\0]+/g
// @syntactic-regex: redaction
const JSONISH_STRING_PAIR_RE = /"([A-Za-z0-9_.$-]{1,64})"(\s*:\s*)"((?:[^"\\]|\\.){0,8192})"/g
// @syntactic-regex: redaction
const MULTIPART_FIELD_RE = /(name="([^"]{1,128})"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n)([^\r\n]*)/g

function clipUtf8(
  text: string,
  maxBytes: number,
): { readonly text: string; readonly truncated: boolean } {
  if (text.length * 3 <= maxBytes) return { text, truncated: false }
  const buf = Buffer.from(text, 'utf8')
  if (buf.length <= maxBytes) return { text, truncated: false }
  return {
    text: buf
      .subarray(0, maxBytes)
      .toString('utf8')
      .replace(/\uFFFD+$/, ''),
    truncated: true,
  }
}

const lowerHeaderLookup = (
  headers: Readonly<Record<string, string>> | undefined,
  name: string,
): string => {
  for (const [k, v] of Object.entries(headers ?? {}))
    if (k.toLowerCase() === name && typeof v === 'string') return v
  return ''
}

export const mediaTypeOf = (headers: Readonly<Record<string, string>> | undefined): string =>
  lowerHeaderLookup(headers, 'content-type').split(';', 1)[0]!.trim().toLowerCase()

interface ScrubState {
  changed: boolean
}

function scrubJsonNode(
  node: unknown,
  matcher: SecretMatcher | undefined,
  depth: number,
  state: ScrubState,
): unknown {
  if (typeof node === 'string') {
    const out = matcher ? matcher.redact(node) : node
    if (out !== node) state.changed = true
    return out
  }
  if (typeof node === 'number' || typeof node === 'boolean' || node === null) {
    if (!matcher || node === null) return node
    const literal = String(node)
    if (matcher.redact(literal) === literal) return node
    state.changed = true
    return REDACTED
  }
  if (typeof node !== 'object') return node
  if (depth >= MAX_SCRUB_DEPTH) {
    state.changed = true
    return REDACTED
  }
  if (Array.isArray(node)) return node.map(item => scrubJsonNode(item, matcher, depth + 1, state))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    const secretKeyed = SECRET_FIELD_KEY_RE.test(k) && v !== null && typeof v !== 'boolean'
    if (secretKeyed) state.changed = true
    // defineProperty: a `__proto__` key stays an own data property (never a prototype write).
    Object.defineProperty(out, k, {
      value: secretKeyed ? REDACTED : scrubJsonNode(v, matcher, depth + 1, state),
      enumerable: true,
      writable: true,
      configurable: true,
    })
  }
  return out
}

/**
 * Scrub a JSON value: secret-keyed fields -> `[redacted]`, registered secrets matched exactly. Numbers, booleans,
 * nulls, arrays and every other key (SuperJSON `meta`, GraphQL `variables`) keep their real values and types.
 */
export function scrubWireJsonValue(
  value: unknown,
  matcher?: SecretMatcher,
): { readonly value: unknown; readonly changed: boolean } {
  const state: ScrubState = { changed: false }
  const out = scrubJsonNode(value, matcher, 0, state)
  return { value: out, changed: state.changed }
}

const parseJsonText = (
  text: string,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false } => {
  const t = text.trim()
  if (!t || (t[0] !== '{' && t[0] !== '[')) return { ok: false }
  try {
    return { ok: true, value: JSON.parse(t) as unknown }
  } catch {
    return { ok: false }
  }
}

/** Plane-1 body scrub: verbatim unless a secret-keyed field / registered secret is present (then minimal rewrite). */
export function scrubWireBody(raw: string, mediaType: string, matcher?: SecretMatcher): string {
  const parsed = parseJsonText(raw)
  if (parsed.ok) {
    const scrubbed = scrubWireJsonValue(parsed.value, matcher)
    return scrubbed.changed ? JSON.stringify(scrubbed.value) : raw
  }
  let text = raw
  if (mediaType === 'application/x-www-form-urlencoded') {
    const params = new URLSearchParams(text)
    let changed = false
    for (const key of [...new Set(params.keys())]) {
      if (SECRET_FIELD_KEY_RE.test(key)) {
        params.set(key, REDACTED)
        changed = true
      }
    }
    if (changed) text = params.toString()
  } else if (mediaType === 'multipart/form-data') {
    text = text.replace(MULTIPART_FIELD_RE, (m, head: string, name: string) =>
      SECRET_FIELD_KEY_RE.test(name) ? `${head}${REDACTED}` : m,
    )
  } else {
    // Flight rows and other JSON-ish text: scrub string values of secret-keyed pairs.
    text = text.replace(JSONISH_STRING_PAIR_RE, (m, key: string, sep: string) =>
      SECRET_FIELD_KEY_RE.test(key) ? `"${key}"${sep}"${REDACTED}"` : m,
    )
  }
  return matcher ? matcher.redact(text) : text
}

function captureBody(
  raw: string | undefined,
  mediaType: string,
  maxBytes: number,
  matcher?: SecretMatcher,
): { readonly text: string | null; readonly truncated: boolean } {
  if (raw === undefined || raw.length === 0) return { text: null, truncated: false }
  const input = clipUtf8(raw, MAX_SCRUB_INPUT_BYTES)
  const clipped = clipUtf8(scrubWireBody(input.text, mediaType, matcher), maxBytes)
  return { text: clipped.text, truncated: input.truncated || clipped.truncated }
}

/** Keep every non-credential request header (tenant-context + protocol verbatim); record the CSRF header NAME only. */
export function captureRequestHeaders(
  headers: Readonly<Record<string, string>> | undefined,
  matcher?: SecretMatcher,
): { readonly headers: Readonly<Record<string, string>>; readonly csrfHeaderName: string | null } {
  const out: Record<string, string> = {}
  let csrfHeaderName: string | null = null
  for (const [rawKey, rawVal] of Object.entries(headers ?? {})) {
    const name = rawKey.trim().toLowerCase()
    if (!name || typeof rawVal !== 'string') continue
    if (CSRF_HEADER_NAMES.has(name)) {
      if (rawVal.trim()) csrfHeaderName ??= name
      continue
    }
    if (CREDENTIAL_HEADER_NAMES.has(name) || SENSITIVE_HTTP_HEADER_RE.test(name)) continue
    const value = clipUtf8(
      rawVal.replace(CONTROL_CHARS_RE, ' ').trim(),
      MAX_HEADER_VALUE_BYTES,
    ).text
    out[name] = matcher ? matcher.redact(value) : value
  }
  return { headers: out, csrfHeaderName }
}

function captureResponseHeaders(
  headers: Readonly<Record<string, string>> | undefined,
  matcher?: SecretMatcher,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [rawKey, rawVal] of Object.entries(headers ?? {})) {
    const name = rawKey.trim().toLowerCase()
    if (
      !name ||
      typeof rawVal !== 'string' ||
      RESPONSE_CREDENTIAL_HEADER_NAMES.has(name) ||
      SENSITIVE_HTTP_HEADER_RE.test(name)
    )
      continue
    const value = clipUtf8(
      rawVal.replace(CONTROL_CHARS_RE, ' ').trim(),
      MAX_HEADER_VALUE_BYTES,
    ).text
    out[name] = matcher ? matcher.redact(value) : value
  }
  return out
}

/** Decode a response body as JSON, or as Next.js Flight when served as `text/x-component`. */
export function decodeWireResponsePayload(
  body: string | null | undefined,
  responseHeaders: Readonly<Record<string, string>> | undefined,
  origin?: string,
): unknown {
  if (!body) return undefined
  if (mediaTypeOf(responseHeaders) === 'text/x-component')
    return extractNextActionFlightData(responseHeaders, body, origin ?? null)
  const parsed = parseJsonText(body)
  return parsed.ok ? parsed.value : undefined
}

function pathEntityIds(pathname: string, template: string): string[] {
  const concrete = pathname.split('/'),
    tpl = template.split('/'),
    out: string[] = []
  if (concrete.length !== tpl.length) return out
  for (let i = 0; i < tpl.length; i += 1) {
    const seg = concrete[i]
    if (tpl[i]!.startsWith(':') && seg) out.push(decodeURIComponentSafe(seg))
  }
  return out
}

function transportOf(decoded: string, mediaType: string): CapturedWireTransport {
  if (decoded === 'trpc' || decoded === 'graphql' || decoded === 'next-action') return decoded
  if (mediaType === 'application/x-www-form-urlencoded' || mediaType === 'multipart/form-data')
    return 'form'
  return 'rest'
}

/** Route family: static path prefix before the first parameter; a dotted tRPC procedure folds to its namespace. */
export function routeFamilyOf(pathTemplate: string): string {
  const out: string[] = []
  for (const seg of pathTemplate.split('/').filter(Boolean)) {
    if (seg.startsWith(':') || seg.startsWith('{')) break
    out.push(seg)
  }
  const last = out.at(-1)
  if (last && last.includes('.')) out[out.length - 1] = last.split('.', 1)[0]!
  return `/${out.join('/')}`
}

const frameBytes = (f: CapturedWireFrame): number =>
  f.pathAndQuery.length +
  (f.rawRequestBody?.length ?? 0) +
  (f.rawResponseBody?.length ?? 0) +
  JSON.stringify(f.requestHeaders).length +
  JSON.stringify(f.responseHeaders).length +
  256

const is2xx = (status: number): boolean => status >= 200 && status < 300

function matchesFilter(f: CapturedWireFrame, filter: CapturedWireFilter): boolean {
  if (filter.origin && f.origin !== filter.origin.trim().toLowerCase()) return false
  if (filter.persona && f.persona.toLowerCase() !== filter.persona.trim().toLowerCase())
    return false
  if (filter.method && f.method !== filter.method.trim().toUpperCase()) return false
  if (filter.transport && f.transport !== filter.transport) return false
  if (filter.operationKey && f.operationKey !== filter.operationKey) return false
  if (filter.pathTemplate && f.pathTemplate !== filter.pathTemplate) return false
  return true
}

const applyLimit = <T>(items: T[], limit: number | undefined): T[] =>
  limit !== undefined && limit > 0 ? items.slice(0, limit) : items

/**
 * Who recorded a frame: `phase0` (browser / recon capture before the session seals Phase 0), `live` (engine egress),
 * `live_repl` (sandbox REPL exchanges mirrored by the explore server).
 */
export type CapturedWireSource = 'phase0' | 'live' | 'live_repl'

/** Tier telemetry beside the port counters: `vault.phase0_evictions` must stay 0 on a healthy run. */
export interface CapturedWireVaultTierCounters {
  readonly 'vault.phase0_evictions': number
  readonly 'vault.live_repl_frames_recorded': number
  readonly 'vault.host_exchange_id_indexed': number
  readonly 'vault.frames_pinned': number
}

const templateKeyOf = (f: CapturedWireFrame): string =>
  `${f.persona.toLowerCase()}|${f.origin}|${f.operationKey}`
const replayable = (f: CapturedWireFrame): boolean =>
  is2xx(f.status) && !f.pathTruncated && !f.requestBodyTruncated
const richnessOf = (f: CapturedWireFrame): number =>
  f.entityIds.length * RICHNESS_PER_ENTITY_ID + (f.rawResponseBody?.length ?? 0)

export class CapturedWireVault implements CapturedWireVaultPort {
  private readonly frames = new Map<string, CapturedWireFrame>()
  private readonly links = new Map<string, CausalReadbackLink[]>()
  private readonly listeners = new Set<(frame: CapturedWireFrame) => void>()
  /** O(1) host `broker_exchanges.id` -> `captureId` index (`getById` resolves both id spaces). */
  private readonly byHostExchangeId = new Map<string, string>()
  /** Tier 0a: successful frames captured before the session sealed Phase 0 (immune to probe churn). */
  private readonly phase0Pinned = new Set<string>()
  /** Tier 0b: the one richest replayable 2xx frame per `(persona, origin, OperationKey)`. */
  private readonly canonical = new Map<string, string>()
  private readonly canonicalIds = new Set<string>()
  private phase0Sealed = false
  private phase0Evictions = 0
  private liveReplFrames = 0
  private hostIdsIndexed = 0
  /** Recent successful mutations (oldest first), pruned by `CAUSAL_READBACK_WINDOW_MS` and eviction. */
  private recentMutations: CapturedWireFrame[] = []
  private readonly runtime: RuntimeEnv
  private seq = 0
  private bytes = 0
  private captured = 0
  private evicted = 0
  private rejected = 0
  private linkCount = 0
  private runId: string | null = null
  private closed = false

  constructor(opts: { readonly runtime?: RuntimeEnv } = {}) {
    this.runtime = opts.runtime ?? defaultRuntimeEnv()
  }

  get boundRunId(): string | null {
    return this.runId
  }

  get disposed(): boolean {
    return this.closed
  }

  get size(): number {
    return this.frames.size
  }

  /** Bind the vault to its run (idempotent); binding to a second run fails fast (one vault per run). */
  bindRun(runId: string): void {
    const id = runId.trim()
    if (!id) throw new Error('CapturedWireVault.bindRun requires a non-empty run id.')
    if (this.runId && this.runId !== id)
      throw new Error(
        `CapturedWireVault is already bound to run ${this.runId}; refusing run ${id}.`,
      )
    this.runId = id
  }

  /**
   * Seal Phase 0 (idempotent): every successful frame captured so far stays pinned in Tier 0; later frames are Tier 1
   * (ephemeral probe churn) unless they become their template's canonical frame. Returns the Phase-0 pinned count.
   */
  sealPhase0(): number {
    this.phase0Sealed = true
    return this.phase0Pinned.size
  }

  /** Run teardown: drop every frame and refuse further captures (fail-closed). */
  dispose(): void {
    this.closed = true
    this.listeners.clear()
    this.frames.clear()
    this.links.clear()
    this.byHostExchangeId.clear()
    this.phase0Pinned.clear()
    this.canonical.clear()
    this.canonicalIds.clear()
    this.recentMutations = []
    this.bytes = 0
  }

  /** Subscribe to every newly recorded Plane-1 frame; returns an unsubscribe handle. */
  onRecord(listener: (frame: CapturedWireFrame) => void): () => void {
    if (this.closed) return () => {}
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }

  record(
    input: CapturedWireInput,
    opts: { readonly source?: CapturedWireSource } = {},
  ): CapturedWireFrame | null {
    const origin = input.origin.trim().toLowerCase()
    if (this.closed || (!origin.startsWith('http://') && !origin.startsWith('https://'))) {
      this.rejected += 1
      return null
    }
    const secrets = input.secrets ?? []
    const matcher = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
    const method = input.method.trim().toUpperCase() || 'GET'
    const rawPath = input.path.startsWith('/') ? input.path : `/${input.path}`
    const scrubbedPath = redactSignedUrlQueryParams(matcher ? matcher.redact(rawPath) : rawPath)
    const path = clipUtf8(scrubbedPath, MAX_PATH_BYTES)
    const pathname = path.text.split('?', 1)[0]!.split('#', 1)[0] || '/'
    const pathTemplate = normalizeRouteTemplate(pathname)
    const reqMedia = mediaTypeOf(input.requestHeaders)
    const { headers: requestHeaders, csrfHeaderName } = captureRequestHeaders(
      input.requestHeaders,
      matcher,
    )
    const reqBody = captureBody(input.requestBody, reqMedia, MAX_REQUEST_BODY_BYTES, matcher)
    const responseHeaders = captureResponseHeaders(input.responseHeaders, matcher)
    const responseMediaType = mediaTypeOf(input.responseHeaders)
    const respBody = captureBody(
      input.responseBody,
      responseMediaType,
      MAX_RESPONSE_BODY_BYTES,
      matcher,
    )
    const decoded = decodeProtocolRequest({
      origin,
      method,
      path: path.text,
      ...(input.requestHeaders ? { headers: input.requestHeaders } : {}),
      ...(input.requestBody !== undefined ? { body: input.requestBody } : {}),
    })
    const ids = new Set<string>(pathEntityIds(pathname, pathTemplate))
    const reqJson = reqBody.text ? parseJsonText(reqBody.text) : { ok: false as const }
    const respPayload = decodeWireResponsePayload(respBody.text, responseHeaders, origin)
    for (const payload of [reqJson.ok ? reqJson.value : undefined, respPayload]) {
      if (payload && typeof payload === 'object') {
        for (const id of extractDeepEntityIds(payload, { path: pathTemplate, secrets }))
          ids.add(id.resourceId)
      }
    }
    this.seq += 1
    const frame: CapturedWireFrame = Object.freeze({
      captureId: `cw-${this.seq}`,
      persona: input.personaLabel?.trim() || 'browser',
      origin,
      method,
      pathAndQuery: path.text,
      pathTemplate,
      pathTruncated: path.truncated,
      requestHeaders: Object.freeze(requestHeaders),
      csrfHeaderName,
      rawRequestBody: reqBody.text,
      requestBodyTruncated: reqBody.truncated,
      status: input.responseStatus,
      responseHeaders: Object.freeze(responseHeaders),
      responseMediaType,
      rawResponseBody: respBody.text,
      responseBodyTruncated: respBody.truncated,
      hostExchangeId: input.hostExchangeId?.trim() || null,
      transport: transportOf(decoded.transport, reqMedia),
      operationKey: decoded.operationKey,
      isMutation: !decoded.isReadOperation,
      entityIds: Object.freeze([...ids].filter(id => id.length > 0)),
      capturedAtMs: this.runtime.now(),
    })
    this.frames.set(frame.captureId, frame)
    this.bytes += frameBytes(frame)
    this.captured += 1
    this.indexTiers(frame, opts.source ?? (this.phase0Sealed ? 'live' : 'phase0'))
    this.linkCausal(frame)
    this.evictOverBudget()
    for (const fn of this.listeners) {
      try {
        fn(frame)
      } catch (err) {
        console.warn(
          `[captured-wire-vault] listener skipped for ${frame.captureId}: ${err instanceof Error ? err.name : 'error'}`,
        )
      }
    }
    return frame
  }

  private linkCausal(frame: CapturedWireFrame): void {
    const horizon = frame.capturedAtMs - CAUSAL_READBACK_WINDOW_MS
    this.recentMutations = this.recentMutations.filter(
      m => m.capturedAtMs >= horizon && this.frames.has(m.captureId),
    )
    if (frame.isMutation) {
      if (frame.status >= 200 && frame.status < 400) this.recentMutations.push(frame)
      return
    }
    if (!is2xx(frame.status)) return
    const family = routeFamilyOf(frame.pathTemplate)
    const readIds = new Set(frame.entityIds)
    for (const m of this.recentMutations) {
      if (m.origin !== frame.origin) continue
      const shared = m.entityIds.filter(id => readIds.has(id))
      const familyMatch =
        frame.transport !== 'graphql' &&
        frame.transport !== 'next-action' &&
        m.transport === frame.transport &&
        family !== '/' &&
        routeFamilyOf(m.pathTemplate) === family
      if (shared.length === 0 && !familyMatch) continue
      const link: CausalReadbackLink = Object.freeze({
        mutationId: m.captureId,
        readbackId: frame.captureId,
        via: shared.length > 0 ? 'entity_id' : 'route_family',
        sharedEntityIds: Object.freeze(shared),
      })
      const list = this.links.get(m.captureId) ?? []
      list.push(link)
      this.links.set(m.captureId, list)
      this.linkCount += 1
    }
  }

  /** Host-id index + Tier-0 membership (Phase-0 pin, canonical richest frame per template key). */
  private indexTiers(frame: CapturedWireFrame, source: CapturedWireSource): void {
    if (frame.hostExchangeId) {
      this.byHostExchangeId.set(frame.hostExchangeId, frame.captureId)
      this.hostIdsIndexed += 1
    }
    if (source === 'live_repl') this.liveReplFrames += 1
    if (source === 'phase0' && is2xx(frame.status)) this.phase0Pinned.add(frame.captureId)
    if (!replayable(frame)) return
    const key = templateKeyOf(frame)
    const prior = this.frames.get(this.canonical.get(key) ?? '')
    if (prior && richnessOf(prior) >= richnessOf(frame)) return
    if (prior) this.canonicalIds.delete(prior.captureId)
    this.canonical.set(key, frame.captureId)
    this.canonicalIds.add(frame.captureId)
  }

  private isTier0(id: string): boolean {
    return this.phase0Pinned.has(id) || this.canonicalIds.has(id)
  }

  private drop(id: string, frame: CapturedWireFrame): void {
    this.frames.delete(id)
    this.links.delete(id)
    this.bytes -= frameBytes(frame)
    this.evicted += 1
    if (frame.hostExchangeId && this.byHostExchangeId.get(frame.hostExchangeId) === id)
      this.byHostExchangeId.delete(frame.hostExchangeId)
    if (this.phase0Pinned.delete(id)) this.phase0Evictions += 1
    if (this.canonicalIds.delete(id)) this.canonical.delete(templateKeyOf(frame))
  }

  /**
   * 2-tier template-pinned eviction: Tier-1 duplicates (oldest first) go once the vault exceeds its budget; Tier 0
   * (Phase-0 pins, then canonical templates) is touched only past the hard pinned ceiling, canonical-only frames
   * before Phase-0 frames (each Phase-0 loss counted in `vault.phase0_evictions`).
   */
  private evictOverBudget(): void {
    if (this.bytes <= CAPTURED_WIRE_VAULT_MAX_BYTES) return
    for (const [id, frame] of this.frames) {
      if (this.bytes <= CAPTURED_WIRE_VAULT_MAX_BYTES || this.frames.size <= 1) break
      if (!this.isTier0(id)) this.drop(id, frame)
    }
    for (const phase0Pass of [false, true]) {
      for (const [id, frame] of this.frames) {
        if (this.bytes <= PINNED_VAULT_MAX_BYTES || this.frames.size <= 1) return
        if (this.phase0Pinned.has(id) === phase0Pass) this.drop(id, frame)
      }
    }
  }

  /** Resolve a Plane-1 `captureId` (`cw-…`) OR the host exchange id it was recorded under. */
  getById(captureId: string): CapturedWireFrame | undefined {
    return this.frames.get(captureId) ?? this.frames.get(this.byHostExchangeId.get(captureId) ?? '')
  }

  /** Frames a replay can reproduce exactly: untruncated path + request body, non-5xx, non-auth-failure status. */
  listReplayable(filter: CapturedWireFilter = {}): CapturedWireFrame[] {
    const out: CapturedWireFrame[] = []
    for (const f of this.frames.values()) {
      if (f.pathTruncated || f.requestBodyTruncated || f.status < 200 || f.status >= 400) continue
      if (matchesFilter(f, filter)) out.push(f)
    }
    return applyLimit(out, filter.limit)
  }

  /** One newest replayable frame per persona + origin + `OperationKey` (the Plane-1 template set). */
  listTemplates(filter: CapturedWireFilter = {}): CapturedWireFrame[] {
    const byOp = new Map<string, CapturedWireFrame>()
    for (const f of this.listReplayable({ ...filter, limit: undefined })) {
      byOp.set(`${f.persona.toLowerCase()}|${f.origin}|${f.operationKey}`, f)
    }
    return applyLimit([...byOp.values()], filter.limit)
  }

  /** `M -> R` readbacks observed after mutation `captureId` (empty for unknown / non-mutation frames). */
  causalReadbacks(captureId: string): CausalReadbackLink[] {
    return (this.links.get(captureId) ?? []).filter(link => this.frames.has(link.readbackId))
  }

  snapshotCounters(): CapturedWireVaultCounters & CapturedWireVaultTierCounters {
    return Object.freeze({
      'vault.phase0_evictions': this.phase0Evictions,
      'vault.live_repl_frames_recorded': this.liveReplFrames,
      'vault.host_exchange_id_indexed': this.hostIdsIndexed,
      'vault.frames_pinned': new Set([...this.phase0Pinned, ...this.canonicalIds]).size,
      'autorize.vault.bound': this.runId ? 1 : 0,
      'autorize.harvest.wire_frames_captured': this.captured,
      'autorize.vault.frames_retained': this.frames.size,
      'autorize.vault.frames_evicted': this.evicted,
      'autorize.vault.frames_rejected': this.rejected,
      'autorize.vault.causal_links': this.linkCount,
      'autorize.vault.bytes_retained': this.bytes,
    })
  }
}

/** Seal the run vault's Phase-0 tier (structural port: a non-engine vault has no tiers and pins nothing). */
export function sealCapturedWirePhase0(vault: CapturedWireVaultPort): number {
  return vault instanceof CapturedWireVault ? vault.sealPhase0() : 0
}

/** Tier telemetry of the run vault (`null` for a non-engine port implementation). */
export function capturedWireTierCounters(
  vault: CapturedWireVaultPort,
): CapturedWireVaultTierCounters | null {
  return vault instanceof CapturedWireVault ? vault.snapshotCounters() : null
}

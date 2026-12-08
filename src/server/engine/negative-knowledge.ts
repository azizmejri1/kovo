/**
 * V9-A1 Negative-Knowledge Cache — epoch-scoped memoization of proven-negative authorization
 * outcomes (`401` / `403` / confirmed-route `404`, plus V10-P1 semantic `denied` / `not_found` decoded
 * from `2xx` protocol envelopes) keyed by
 * (normalized origin, canonical operation key, credential key, state epoch).
 *
 * V10-P1: the operation key is the Operation IR's canonical `formatOperationKey` string
 * (`POST /graphql#gql:query:search`, `POST /settings#next-action:<id>`, `POST /rpc#jsonrpc:<m>`, ...),
 * so distinct logical operations multiplexed on one URL never poison each other. Callers without an
 * operation key fall back to `METHOD /normalized/path` — byte-identical to the IR's REST key, so REST
 * callers with and without the IR share entries. Validation (`invalid`) and server-error (`error`)
 * outcomes are NEVER cached: a malformed probe is not an endpoint denial.
 *
 * Defensive QA framing: a cached negative proof is a probe-budget pivot hint, never a verdict.
 * Entries are strictly epoch-scoped, so any state mutation (epoch bump) immediately re-opens
 * previously denied routes, and a probe carrying a different credential key is never blocked by
 * another credential's proof. Pure, deterministic, zero-LLM, zero-network; static regex literals
 * only (WS-20) and dynamic ID path segments (UUID / pure-numeric / long-hex token) collapse to
 * `:id` so route SHAPES — never concrete instance values — key the cache.
 *
 * Header-variant isolation: callers pass the caller-set `requestHeaders`, and every header outside the
 * volatile/transport/persona-keyed denylist ({@link NEGATIVE_CACHE_VOLATILE_HEADERS}) joins the key as one bounded
 * SHA-256 digest ({@link negativeCacheHeaderDigest}). A header-switched authorization differential (tenant / org /
 * workspace selector, `X-Forwarded-*`, `X-Original-URL`, `Origin`, `Referer`, `Next-Action`, method override, webhook
 * signatures, ...) is therefore never suppressed by the plain control's denial, while an identical retry still dedups.
 */
import { createHash } from 'node:crypto'
import { normalizePathTemplate } from '../core/url/path-shape.ts'
import { semanticHttpStatus, type SemanticOutcome } from '../protocol/index.ts'
import { mintOperationKey, splitOperationSuffix, type CanonicalOperationKey } from '../protocol/operation-key.ts'

/** Caller-set request header bag (case-insensitive names; array values join with `,`). Used for keying only; never stored. */
export type NegativeCacheHeaderBag = Readonly<Record<string, string | readonly string[] | undefined>>

export interface NegativeCacheKeyInput {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly credentialKey: string
  /** V10-P1 canonical Operation IR key (`formatOperationKey`); absent -> `METHOD /normalized/path`. */
  readonly operationKey?: string
  /** Caller-set request headers; non-volatile ones key the entry via {@link negativeCacheHeaderDigest}. */
  readonly requestHeaders?: NegativeCacheHeaderBag
}

export type NegativeCacheStatus = 401 | 403 | 404

export interface NegativeProof {
  readonly key: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  /** Canonical operation key this proof is scoped to (REST: `METHOD /normalized/path`). */
  readonly operationKey: string
  readonly credentialKey: string
  /** {@link negativeCacheHeaderDigest} of the proven exchange's variant headers (`''` when none). */
  readonly headerDigest: string
  readonly status: NegativeCacheStatus
  readonly reason: string
  readonly epoch: number
  readonly firstExchangeId: string
  readonly lastExchangeId: string
  readonly hitCount: number
  readonly recordedAt: number
}

export interface NegativeCacheRecordInput {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly credentialKey: string
  readonly status: number
  readonly stateEpoch: number
  readonly exchangeId: string
  readonly reason?: string
  readonly stateChanged?: boolean
  readonly confirmedRoute?: boolean
  readonly observedAt?: number
  /** V10-P1 canonical Operation IR key (`formatOperationKey`); absent -> `METHOD /normalized/path`. */
  readonly operationKey?: string
  /**
   * V10-P1 decoded semantic outcome. `invalid` / `error` / `ok` never cache (whatever the status); a `2xx` decoded
   * as `denied` caches as `401`/`403` and as `not_found` caches as `404` (confirmed routes only).
   */
  readonly semanticOutcome?: SemanticOutcome
  /** Caller-set request headers of the proven exchange; non-volatile ones key the entry ({@link negativeCacheHeaderDigest}). */
  readonly requestHeaders?: NegativeCacheHeaderBag
}

export type NegativeCacheLookupResult =
  | {
      readonly hit: true
      readonly cachedStatus: NegativeCacheStatus
      readonly epoch: number
      readonly firstExchangeId: string
      readonly hitCount: number
      readonly hint: string
      readonly proof: NegativeProof
    }
  | { readonly hit: false }

export interface NegativeKnowledgeCacheOptions {
  /** FIFO capacity bound for cached proofs (default 4096). */
  readonly maxEntries?: number
}

/** Field separator for composite cache keys; never appears in normalized route components. */
const KEY_FIELD_SEPARATOR = '\u241f'
const DEFAULT_MAX_ENTRIES = 4096
/** Hex chars kept from the header-variant SHA-256: bounded O(1) key growth per entry regardless of header count/size. */
const HEADER_DIGEST_HEX_CHARS = 16

/**
 * Request headers that never distinguish a probe variant: transport framing, content negotiation, volatile tracing ids,
 * and the persona-keyed credentials (`cookie` / `authorization` are already part of the credential key). EVERY other
 * header — tenant / org / workspace / role selectors, `x-forwarded-*`, `x-original-*`, `x-rewrite-*`, `origin`,
 * `referer`, `next-action`, `content-type`, `x-http-method-override`, signatures, custom `x-*` — keys the cache.
 */
export const NEGATIVE_CACHE_VOLATILE_HEADERS: ReadonlySet<string> = new Set([
  'cookie', 'authorization', 'user-agent', 'accept', 'accept-encoding', 'accept-language', 'connection', 'keep-alive',
  'content-length', 'host', 'date', 'x-request-id', 'x-correlation-id', 'traceparent', 'tracestate', 'baggage',
])

export { normalizePathTemplate }

function canonicalHeaderValue(name: string, value: string | readonly string[]): string {
  const joined = typeof value === 'string' ? value : value.join(',')
  // Hop lists compare by normalized hops so whitespace / case noise never forges a distinct client-IP variant.
  return name === 'x-forwarded-for' ? joined.split(',').map(p => p.trim().toLowerCase()).filter(Boolean).join(',') : joined.trim()
}

/**
 * Canonical variant digest of the caller's request headers: lowercased `name=value` pairs of every non-volatile header
 * ({@link NEGATIVE_CACHE_VOLATILE_HEADERS}), sorted, SHA-256 truncated to 16 hex chars. `''` when no variant header is
 * present, so header-less callers keep byte-identical keys. Header values never enter the key in clear.
 */
export function negativeCacheHeaderDigest(headers?: NegativeCacheHeaderBag): string {
  if (!headers) return ''
  const pairs: string[] = []
  for (const [rawName, value] of Object.entries(headers)) {
    if (value === undefined) continue
    const name = rawName.trim().toLowerCase()
    if (name.length === 0 || NEGATIVE_CACHE_VOLATILE_HEADERS.has(name)) continue
    pairs.push(`${name}=${canonicalHeaderValue(name, value)}`)
  }
  if (pairs.length === 0) return ''
  pairs.sort()
  return createHash('sha256').update(pairs.join('\n')).digest('hex').slice(0, HEADER_DIGEST_HEX_CHARS)
}

function normalizeOriginKey(origin: string): string {
  const trimmed = origin.trim().toLowerCase()
  return trimmed.length > 1 && trimmed.endsWith('/') ? trimmed.slice(0, -1) : trimmed
}

/**
 * Canonical operation key component: the caller's IR key, else the REST-equivalent `METHOD /normalized/path`. A key-less
 * template carrying a protocol `#<opId>` suffix (`#gql:` / `#next-action:` / `#ns:`) is minted with the suffix split off
 * BEFORE path normalization, so distinct multiplexed operations never collapse onto one transport path.
 */
function canonicalOperationKey(method: string, pathTemplate: string, operationKey: string | undefined): CanonicalOperationKey | string {
  const explicit = typeof operationKey === 'string' ? operationKey.trim() : ''
  const split = splitOperationSuffix(pathTemplate)
  if (!explicit && split.opId) return mintOperationKey({ method, endpoint: normalizePathTemplate(split.path), opId: split.opId })
  return explicit.length > 0 ? explicit : `${method.trim().toUpperCase()} ${normalizePathTemplate(pathTemplate)}`
}

function buildNegativeKey(origin: string, operationKey: string, credentialKey: string, epoch: number, headerDigest: string): string {
  const fields = [normalizeOriginKey(origin), operationKey, credentialKey.trim(), String(epoch)]
  if (headerDigest.length > 0) fields.push(`hv:${headerDigest}`)
  return fields.join(KEY_FIELD_SEPARATOR)
}

/** Effective cacheable status, or `null` when the outcome must never be cached (fail open toward re-probing). */
function cacheableStatus(input: NegativeCacheRecordInput): NegativeCacheStatus | null {
  const { status, semanticOutcome } = input
  if (semanticOutcome === 'invalid' || semanticOutcome === 'error' || semanticOutcome === 'ok') return null
  if (status === 401 || status === 403) return status
  if (status === 404) return input.confirmedRoute === true ? 404 : null
  if (status < 200 || status >= 300) return null
  if (semanticOutcome === 'denied') return semanticHttpStatus(status, { outcome: 'denied', ...(input.reason ? { denialReason: input.reason } : {}) }) === 401 ? 401 : 403
  return semanticOutcome === 'not_found' && input.confirmedRoute === true ? 404 : null
}

function buildHint(status: NegativeCacheStatus, epoch: number): string {
  return `Already proven ${status} at epoch ${epoch} — pivot or retry only with a new capability or after state mutation`
}

/**
 * Per-run negative-knowledge store. O(1) Map lookups, FIFO-bounded capacity, and entries never
 * outlive the state epoch they were proven in — state mutations immediately re-open denied routes.
 */
export class NegativeKnowledgeCache {
  private readonly entries = new Map<string, NegativeProof>()
  private readonly maxEntries: number

  constructor(options: NegativeKnowledgeCacheOptions = {}) {
    const requested = options.maxEntries
    this.maxEntries =
      typeof requested === 'number' && Number.isFinite(requested)
        ? Math.max(1, Math.floor(requested))
        : DEFAULT_MAX_ENTRIES
  }

  /**
   * Record a proven-negative outcome. Only state-STABLE denials are cached: `401`/`403` always,
   * `404` only on an explicitly confirmed route, and a `2xx` only when its decoded `semanticOutcome` is
   * `denied` (or `not_found` on a confirmed route). `invalid` / `error` outcomes never cache. State-mutated exchanges, unknown statuses, and
   * blank credential keys return `null` — the cache only ever fails open toward re-probing,
   * never toward blocking a future probe.
   */
  recordNegative(input: NegativeCacheRecordInput): NegativeProof | null {
    if (input.stateChanged === true) return null
    const status = cacheableStatus(input)
    if (status === null) return null
    const credentialKey = input.credentialKey.trim()
    if (!credentialKey) return null
    const method = input.method.trim().toUpperCase()
    const pathTemplate = normalizePathTemplate(input.pathTemplate)
    const origin = normalizeOriginKey(input.origin)
    const operationKey = canonicalOperationKey(method, input.pathTemplate, input.operationKey)
    const headerDigest = negativeCacheHeaderDigest(input.requestHeaders)
    const key = buildNegativeKey(origin, operationKey, credentialKey, input.stateEpoch, headerDigest)
    const existing = this.entries.get(key)
    if (existing) {
      const refreshed: NegativeProof = {
        ...existing,
        lastExchangeId: input.exchangeId,
        recordedAt: input.observedAt ?? existing.recordedAt,
      }
      this.entries.set(key, refreshed)
      return refreshed
    }
    this.evictToCapacity()
    const proof: NegativeProof = {
      key,
      origin,
      method,
      pathTemplate,
      operationKey,
      credentialKey,
      headerDigest,
      status,
      reason: input.reason ?? (status === input.status ? `http_${status}` : `semantic_${input.semanticOutcome ?? 'denied'}@http_${input.status}`),
      epoch: input.stateEpoch,
      firstExchangeId: input.exchangeId,
      lastExchangeId: input.exchangeId,
      hitCount: 0,
      recordedAt: input.observedAt ?? Date.now(),
    }
    this.entries.set(key, proof)
    return proof
  }

  /**
   * O(1) epoch-exact lookup. A hit means this exact (origin, operation key, credential, epoch, header variant)
   * tuple was already proven denied; stale-epoch entries and probes carrying a different
   * credential key or a different non-volatile header set always miss. Increments `hitCount` on hit and returns the pivot hint.
   */
  checkNegativeCache(req: NegativeCacheKeyInput, stateEpoch: number): NegativeCacheLookupResult {
    const key = buildNegativeKey(req.origin, canonicalOperationKey(req.method, req.pathTemplate, req.operationKey), req.credentialKey, stateEpoch, negativeCacheHeaderDigest(req.requestHeaders))
    const entry = this.entries.get(key)
    if (!entry || entry.epoch !== stateEpoch) return { hit: false }
    const bumped: NegativeProof = { ...entry, hitCount: entry.hitCount + 1 }
    this.entries.set(key, bumped)
    return {
      hit: true,
      cachedStatus: bumped.status,
      epoch: bumped.epoch,
      firstExchangeId: bumped.firstExchangeId,
      hitCount: bumped.hitCount,
      hint: buildHint(bumped.status, bumped.epoch),
      proof: bumped,
    }
  }

  /** Delete every proof proven before `newStateEpoch`; returns how many entries were evicted. */
  invalidateBeforeEpoch(newStateEpoch: number): number {
    let evicted = 0
    for (const [key, entry] of this.entries) {
      if (entry.epoch < newStateEpoch) {
        this.entries.delete(key)
        evicted += 1
      }
    }
    return evicted
  }

  size(): number {
    return this.entries.size
  }

  listEntries(): NegativeProof[] {
    return [...this.entries.values()].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
  }

  clear(): void {
    this.entries.clear()
  }

  /** FIFO eviction: drop the oldest inserted entries until one more proof fits. */
  private evictToCapacity(): void {
    while (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value
      if (oldestKey === undefined) return
      this.entries.delete(oldestKey)
    }
  }
}

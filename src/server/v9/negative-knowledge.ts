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
 */
import { normalizePathTemplate } from '../core/url/path-shape.ts'
import { semanticHttpStatus, type SemanticOutcome } from '../protocol/index.ts'

export interface NegativeCacheKeyInput {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly credentialKey: string
  /** V10-P1 canonical Operation IR key (`formatOperationKey`); absent -> `METHOD /normalized/path`. */
  readonly operationKey?: string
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

export { normalizePathTemplate }

function normalizeOriginKey(origin: string): string {
  const trimmed = origin.trim().toLowerCase()
  return trimmed.length > 1 && trimmed.endsWith('/') ? trimmed.slice(0, -1) : trimmed
}

/** Canonical operation key component: the caller's IR key, else the REST-equivalent `METHOD /normalized/path`. */
function canonicalOperationKey(method: string, pathTemplate: string, operationKey: string | undefined): string {
  const explicit = typeof operationKey === 'string' ? operationKey.trim() : ''
  return explicit.length > 0 ? explicit : `${method.trim().toUpperCase()} ${normalizePathTemplate(pathTemplate)}`
}

function buildNegativeKey(origin: string, operationKey: string, credentialKey: string, epoch: number): string {
  return [normalizeOriginKey(origin), operationKey, credentialKey.trim(), String(epoch)].join(KEY_FIELD_SEPARATOR)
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
    const operationKey = canonicalOperationKey(method, pathTemplate, input.operationKey)
    const key = buildNegativeKey(origin, operationKey, credentialKey, input.stateEpoch)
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
   * O(1) epoch-exact lookup. A hit means this exact (origin, operation key, credential, epoch)
   * tuple was already proven denied; stale-epoch entries and probes carrying a different
   * credential key always miss. Increments `hitCount` on hit and returns the pivot hint.
   */
  checkNegativeCache(req: NegativeCacheKeyInput, stateEpoch: number): NegativeCacheLookupResult {
    const key = buildNegativeKey(req.origin, canonicalOperationKey(req.method, req.pathTemplate, req.operationKey), req.credentialKey, stateEpoch)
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

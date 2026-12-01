/**
 * V9-A1 Negative-Knowledge Cache — epoch-scoped memoization of proven-negative authorization
 * outcomes (`401` / `403` / confirmed-route `404`) keyed by
 * (normalized origin, UPPER method, normalized path-template shape, credential key, state epoch).
 *
 * Defensive QA framing: a cached negative proof is a probe-budget pivot hint, never a verdict.
 * Entries are strictly epoch-scoped, so any state mutation (epoch bump) immediately re-opens
 * previously denied routes, and a probe carrying a different credential key is never blocked by
 * another credential's proof. Pure, deterministic, zero-LLM, zero-network; static regex literals
 * only (WS-20) and dynamic ID path segments (UUID / pure-numeric / long-hex token) collapse to
 * `:id` so route SHAPES — never concrete instance values — key the cache.
 */

export interface NegativeCacheKeyInput {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly credentialKey: string
}

export type NegativeCacheStatus = 401 | 403 | 404

export interface NegativeProof {
  readonly key: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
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

/** Canonical `:id` shape markers: UUIDs, pure-numeric IDs, and long hex/token-like IDs (>= 16 hex chars). */
const UUID_SEGMENT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const NUMERIC_SEGMENT_RE = /^[0-9]+$/
const LONG_HEX_SEGMENT_RE = /^[0-9a-f]{16,}$/i
const REPEATED_SLASH_RE = /\/{2,}/g
/** Field separator for composite cache keys; never appears in normalized route components. */
const KEY_FIELD_SEPARATOR = '\u241f'
const DEFAULT_MAX_ENTRIES = 4096

function isDynamicIdSegment(segment: string): boolean {
  return (
    UUID_SEGMENT_RE.test(segment)
    || NUMERIC_SEGMENT_RE.test(segment)
    || LONG_HEX_SEGMENT_RE.test(segment)
  )
}

/**
 * Normalize a raw request path into a route shape: strip query string & fragment, collapse
 * repeated slashes, drop the trailing slash (root `'/'` stays), and fold dynamic ID segments
 * (UUID / pure-numeric / long-hex token) into the canonical `':id'` marker.
 */
export function normalizePathTemplate(rawPath: string): string {
  const withoutQuery = rawPath.split('?')[0]!.split('#')[0]!
  const collapsed = withoutQuery.replace(REPEATED_SLASH_RE, '/')
  const segments = collapsed.split('/').filter(Boolean)
  if (segments.length === 0) return '/'
  const shaped = segments.map(segment => (isDynamicIdSegment(segment) ? ':id' : segment))
  return `/${shaped.join('/')}`
}

function normalizeOriginKey(origin: string): string {
  const trimmed = origin.trim().toLowerCase()
  return trimmed.length > 1 && trimmed.endsWith('/') ? trimmed.slice(0, -1) : trimmed
}

function buildNegativeKey(
  origin: string,
  method: string,
  pathTemplate: string,
  credentialKey: string,
  epoch: number,
): string {
  return [
    normalizeOriginKey(origin),
    method.trim().toUpperCase(),
    normalizePathTemplate(pathTemplate),
    credentialKey.trim(),
    String(epoch),
  ].join(KEY_FIELD_SEPARATOR)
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
   * `404` only on an explicitly confirmed route. State-mutated exchanges, unknown statuses, and
   * blank credential keys return `null` — the cache only ever fails open toward re-probing,
   * never toward blocking a future probe.
   */
  recordNegative(input: NegativeCacheRecordInput): NegativeProof | null {
    if (input.stateChanged === true) return null
    const status = input.status
    if (status !== 401 && status !== 403 && !(status === 404 && input.confirmedRoute === true)) {
      return null
    }
    const credentialKey = input.credentialKey.trim()
    if (!credentialKey) return null
    const method = input.method.trim().toUpperCase()
    const pathTemplate = normalizePathTemplate(input.pathTemplate)
    const origin = normalizeOriginKey(input.origin)
    const key = buildNegativeKey(origin, method, pathTemplate, credentialKey, input.stateEpoch)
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
      credentialKey,
      status,
      reason: input.reason ?? `http_${status}`,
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
   * O(1) epoch-exact lookup. A hit means this exact (origin, method, shape, credential, epoch)
   * tuple was already proven denied; stale-epoch entries and probes carrying a different
   * credential key always miss. Increments `hitCount` on hit and returns the pivot hint.
   */
  checkNegativeCache(req: NegativeCacheKeyInput, stateEpoch: number): NegativeCacheLookupResult {
    const key = buildNegativeKey(req.origin, req.method, req.pathTemplate, req.credentialKey, stateEpoch)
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

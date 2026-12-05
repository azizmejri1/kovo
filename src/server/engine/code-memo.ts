/**
 * Shared CodeMemo (Council 12, Wave 1A) — run-scoped, byte-bounded LRU of concise immutable code summaries.
 *
 * Hunter branches repeatedly re-read the same auth guard / middleware / handler through `read_source_slice`.
 * `CodeMemo` keys a concise summary by `(filePath, symbolOrRange)` and shares it across every branch and both
 * hunter lenses, so the second lens (or a sibling branch) reuses the first read instead of paying another tool
 * call. `getOrCompute` also coalesces CONCURRENT lookups of the same key into one in-flight computation.
 *
 * Bounds are physical (bytes), never an item count: entries are evicted least-recently-used once the run's
 * memo exceeds its byte budget, and every eviction / oversize rejection is counted in `stats()` (structured
 * truncation telemetry, never a silent drop). Entries are immutable: the first summary for a key wins.
 *
 * Run-scoped: one memo per `runId` (`getOrCreateCodeMemo`), cleared by the `registerRunDisposer` registry.
 */
import { posix } from 'node:path'
import { registerRunDisposer } from '../run-disposers.ts'
import type { HunterLensId } from './multi-lens-hunters.ts'

/** The two orthogonal Council 12 hunter lenses (every branch hunts through exactly one). */
export const HUNTER_LENSES = ['authz-tenancy', 'non-authz-sinks'] as const
export type HunterLens = (typeof HUNTER_LENSES)[number]

export type CodeMemoKind = 'auth-guard' | 'middleware' | 'handler' | 'other'

export interface HunterLensDescriptor {
  readonly id: HunterLens
  readonly title: string
  /** What the lens hunts for (stable, cache-friendly; zero per-run data). */
  readonly focus: string
  /** Legacy v11 lens ids this lens folds (disjoint across the two lenses). */
  readonly foldsLegacyLenses: readonly HunterLensId[]
  /** Memo kinds the lens consults first before reading source. */
  readonly primaryMemoKinds: readonly CodeMemoKind[]
}

export const HUNTER_LENS_DESCRIPTORS: Readonly<Record<HunterLens, HunterLensDescriptor>> = Object.freeze({
  'authz-tenancy': Object.freeze({
    id: 'authz-tenancy',
    title: 'Authorization & tenancy boundaries',
    focus: 'Who may act on which object: role checks, ownership/tenant scoping, session binding, and state-machine or race gaps that let one principal reach another principal\'s data.',
    foldsLegacyLenses: Object.freeze(['authz_tenancy_sessions', 'business_logic_crypto_races'] as const),
    primaryMemoKinds: Object.freeze(['auth-guard', 'middleware'] as const),
  }),
  'non-authz-sinks': Object.freeze({
    id: 'non-authz-sinks',
    title: 'Non-authorization sinks & parsers',
    focus: 'Where untrusted input reaches a dangerous sink independent of who is asking: parsers, query/template/command builders, outbound fetches, and client-side rendering edges.',
    foldsLegacyLenses: Object.freeze(['sinks_parsers_injection', 'client_browser_edge'] as const),
    primaryMemoKinds: Object.freeze(['handler', 'other'] as const),
  }),
})

export interface CodeMemoKey {
  readonly filePath: string
  /** Symbol name (`requireAdmin`) or a line range (`L120-L188`). */
  readonly symbolOrRange: string
}

export interface CodeMemoEntry extends CodeMemoKey {
  readonly kind: CodeMemoKind
  readonly summary: string
  /** Lens that first produced the summary (provenance only; every lens may read it). */
  readonly producedBy: HunterLens
  readonly bytes: number
}

export interface CodeMemoStats {
  readonly entries: number
  readonly bytes: number
  readonly budgetBytes: number
  readonly hits: number
  readonly misses: number
  /** Hits served to a lens other than the producer (cross-lens dedup actually saved a read). */
  readonly crossLensHits: number
  readonly coalescedInFlight: number
  readonly stores: number
  readonly evictions: number
  readonly evictedBytes: number
  readonly rejectedOversize: number
}

export type CodeMemoPutResult =
  | { readonly stored: true; readonly entry: CodeMemoEntry }
  | { readonly stored: false; readonly reason: 'immutable_exists'; readonly entry: CodeMemoEntry }
  | { readonly stored: false; readonly reason: 'summary_too_large' | 'disposed'; readonly bytes: number }

/** Default per-run memo byte budget (physical memory bound for the shared LRU). */
export const CODE_MEMO_DEFAULT_BUDGET_BYTES = 512 * 1024
/**
 * Largest single summary accepted (larger ones are rejected and counted as `rejectedOversize`). C17: sized to one maximal
 * whole-file `read_source` result (800 lines / 48 KB, `source-tools.ts`) so full reads are always memoized.
 */
export const CODE_MEMO_MAX_SUMMARY_BYTES = 48 * 1024

const KEY_SEPARATOR = '\u0000'

function normalizeKey(key: CodeMemoKey): { readonly filePath: string; readonly symbolOrRange: string; readonly id: string } {
  const rawPath = typeof key.filePath === 'string' ? key.filePath.trim().replace(/\\/g, '/') : ''
  const symbolOrRange = typeof key.symbolOrRange === 'string' ? key.symbolOrRange.trim() : ''
  if (!rawPath || !symbolOrRange) throw new Error('CodeMemo keys require a non-empty filePath and symbolOrRange.')
  const filePath = posix.normalize(rawPath).replace(/^\.\//, '')
  return { filePath, symbolOrRange, id: `${filePath}${KEY_SEPARATOR}${symbolOrRange}` }
}

export class CodeMemo {
  readonly runId: string
  readonly budgetBytes: number
  /** Map insertion order is recency order (oldest first). */
  private readonly entries = new Map<string, CodeMemoEntry>()
  private readonly inFlight = new Map<string, Promise<CodeMemoEntry | null>>()
  private bytes = 0
  private disposed = false
  private counters = { hits: 0, misses: 0, crossLensHits: 0, coalescedInFlight: 0, stores: 0, evictions: 0, evictedBytes: 0, rejectedOversize: 0 }

  constructor(runId: string, options: { readonly budgetBytes?: number } = {}) {
    const budgetBytes = options.budgetBytes ?? CODE_MEMO_DEFAULT_BUDGET_BYTES
    if (!Number.isFinite(budgetBytes) || budgetBytes <= 0) throw new Error(`CodeMemo budgetBytes must be a positive finite number (got ${String(budgetBytes)}).`)
    this.runId = runId
    this.budgetBytes = budgetBytes
  }

  /** Look up a summary for `lens`; a hit refreshes LRU recency. */
  get(key: CodeMemoKey, lens: HunterLens): CodeMemoEntry | undefined {
    const { id } = normalizeKey(key)
    const entry = this.entries.get(id)
    if (!entry) {
      this.counters.misses += 1
      return undefined
    }
    this.entries.delete(id)
    this.entries.set(id, entry)
    this.counters.hits += 1
    if (entry.producedBy !== lens) this.counters.crossLensHits += 1
    return entry
  }

  /** Store an immutable summary (first write wins), evicting LRU entries until the byte budget holds. */
  put(key: CodeMemoKey, input: { readonly kind: CodeMemoKind; readonly summary: string; readonly lens: HunterLens }): CodeMemoPutResult {
    const norm = normalizeKey(key)
    const bytes = Buffer.byteLength(norm.id, 'utf8') + Buffer.byteLength(input.summary, 'utf8')
    if (!HUNTER_LENSES.includes(input.lens)) throw new Error(`CodeMemo.put: unknown hunter lens "${String(input.lens)}".`)
    if (this.disposed) return { stored: false, reason: 'disposed', bytes }
    const existing = this.entries.get(norm.id)
    if (existing) return { stored: false, reason: 'immutable_exists', entry: existing }
    if (bytes > Math.min(CODE_MEMO_MAX_SUMMARY_BYTES, this.budgetBytes)) {
      this.counters.rejectedOversize += 1
      return { stored: false, reason: 'summary_too_large', bytes }
    }
    const entry: CodeMemoEntry = Object.freeze({ filePath: norm.filePath, symbolOrRange: norm.symbolOrRange, kind: input.kind, summary: input.summary, producedBy: input.lens, bytes })
    this.entries.set(norm.id, entry)
    this.bytes += bytes
    this.counters.stores += 1
    this.evictToBudget()
    return { stored: true, entry }
  }

  /**
   * Return the memoized summary or compute it once (concurrent callers for the same key share one in-flight
   * computation, so two lenses asking at the same time cost one `read_source_slice`). A `null` compute result
   * (nothing worth memoizing) is returned as `null` and not stored; compute errors propagate to every caller.
   */
  async getOrCompute(
    key: CodeMemoKey,
    lens: HunterLens,
    compute: () => Promise<{ readonly kind: CodeMemoKind; readonly summary: string } | null>,
  ): Promise<CodeMemoEntry | null> {
    const hit = this.get(key, lens)
    if (hit) return hit
    const { id } = normalizeKey(key)
    const pending = this.inFlight.get(id)
    if (pending) {
      this.counters.coalescedInFlight += 1
      return pending
    }
    const work = (async () => {
      const computed = await compute()
      if (!computed) return null
      const result = this.put(key, { ...computed, lens })
      if (result.stored || result.reason === 'immutable_exists') return result.entry
      // Oversize / disposed: hand the caller its summary unmemoized (the rejection is already counted in stats).
      const { filePath, symbolOrRange } = normalizeKey(key)
      const unmemoized: CodeMemoEntry = { filePath, symbolOrRange, kind: computed.kind, summary: computed.summary, producedBy: lens, bytes: result.bytes }
      return Object.freeze(unmemoized)
    })()
    this.inFlight.set(id, work)
    try {
      return await work
    } finally {
      this.inFlight.delete(id)
    }
  }

  stats(): CodeMemoStats {
    return { entries: this.entries.size, bytes: this.bytes, budgetBytes: this.budgetBytes, ...this.counters }
  }

  /** Run teardown: drop every entry; later `put`s are refused (`disposed`). */
  dispose(): void {
    this.disposed = true
    this.entries.clear()
    this.inFlight.clear()
    this.bytes = 0
  }

  get isDisposed(): boolean {
    return this.disposed
  }

  private evictToBudget(): void {
    while (this.bytes > this.budgetBytes) {
      const oldest = this.entries.keys().next()
      if (oldest.done) return
      const entry = this.entries.get(oldest.value)
      this.entries.delete(oldest.value)
      const freed = entry?.bytes ?? 0
      this.bytes -= freed
      this.counters.evictions += 1
      this.counters.evictedBytes += freed
    }
  }
}

const memosByRun = new Map<string, CodeMemo>()

/** The run's shared memo, created on first use (`budgetBytes` applies only at creation). */
export function getOrCreateCodeMemo(runId: string, options: { readonly budgetBytes?: number } = {}): CodeMemo {
  const id = typeof runId === 'string' ? runId.trim() : ''
  if (!id) throw new Error('getOrCreateCodeMemo requires a non-empty runId.')
  const existing = memosByRun.get(id)
  if (existing && !existing.isDisposed) return existing
  const memo = new CodeMemo(id, options)
  memosByRun.set(id, memo)
  return memo
}

/** Dispose and forget the run's memo (idempotent). */
export function disposeCodeMemo(runId: string): void {
  const memo = memosByRun.get(runId)
  if (!memo) return
  memosByRun.delete(runId)
  memo.dispose()
}

registerRunDisposer('engine.code-memo', disposeCodeMemo)

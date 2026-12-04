/**
 * C7 Unified Frontier Queue — durable, conserved, zero-eviction backing for `LeadMarket`.
 *
 * Two interchangeable `FrontierBacking` implementations share ONE pull contract: the best item maximizes
 * `score * classWeight(classSig)` (ties: `tieKey` ASC, then insertion ASC). `score` is the class-independent base priority;
 * the per-class weight (stratification) is applied at pull time, so charging a class never rewrites its rows.
 *
 * - `FrontierStore`: SQLite `frontier_items` (DDL in `storage/schema.ts`) is the write-through source of truth (crash-safe:
 *   every upsert commits before the call returns, so a reopened store resumes where the run stopped). Pulls read per-class
 *   in-heap HOT WINDOWS (the best rows of each equivalence class) refilled by keyset pagination under ONE global byte
 *   budget; when the budget overflows, window tails SPILL back to SQLite (never dropped). Per-class invariant: every
 *   pull-status row of a class outside its window ranks at or below that window's tail, so each window head is its
 *   class's best and the weighted argmax over heads is the global best.
 * - `MemoryFrontier`: unbounded-spill in-memory twin for unit tests / callers with no DB handle (same contract, no I/O).
 *
 * Structural scoring helpers (protocol-neutral, zero domain vocabulary): equivalence class
 * `(origin, protocol, guardChainSig, effectKind)`, stratification decay `1 / sqrt(1 + attemptedInClass)`, and blast radius
 * `1 + 0.2 * log2(1 + guardFanIn)`.
 */
import { DatabaseSync } from 'node:sqlite'
import { FRONTIER_ITEMS_TABLE, frontierItemsDdl } from '../storage/schema.ts'

export type FrontierFeatureValue = string | number | boolean
export interface FrontierItem<P = unknown> {
  readonly itemKey: string
  /** Record kind: pullable `lead`s, retained `observation`s, or the owner's `meta` checkpoint rows. */
  readonly lane: string
  readonly protocol: string
  readonly origin: string
  readonly classSig: string
  readonly status: string
  /** Class-independent base priority (the pull-time class weight multiplies it). */
  readonly score: number
  /** Stable tie-break (ascending) for equal weighted scores, so `$0` cassette playback pulls in a deterministic order. */
  readonly tieKey: string
  readonly features: Readonly<Record<string, FrontierFeatureValue>>
  readonly payload: P
  readonly attempts: number
}

export interface FrontierFilter { readonly lane?: string; readonly status?: string; readonly classSig?: string }
/** Pull-time per-class multiplier (e.g. stratification); must be positive and finite. */
export type FrontierClassWeight = (classSig: string) => number

/** Secret-free counters (no keys, paths, or payloads). */
export interface FrontierStats {
  readonly backing: 'sqlite' | 'memory'
  readonly hotWindowItems: number; readonly hotWindowBytes: number; readonly hotWindowBudgetBytes: number; readonly classWindows: number
  readonly spilled: number; readonly refills: number; readonly dropped: 0
}

export interface FrontierBacking<P = unknown> {
  put(item: FrontierItem<P>): void
  get(itemKey: string): FrontierItem<P> | undefined
  delete(itemKey: string): void
  /** Item with `lane` + `status` maximizing `score * classWeight(classSig)` (ties: tieKey ASC, insertion ASC). */
  peekBest(lane: string, status: string, classWeight?: FrontierClassWeight): FrontierItem<P> | undefined
  /** Keyset-paged scan in insertion order (safe to `put` the yielded item while iterating). */
  scan(filter?: FrontierFilter): Generator<FrontierItem<P>>
  count(filter?: FrontierFilter): number
  /** `SUM(attempts)` per `classSig` for one lane (stratification state; rebuilt on reopen). */
  attemptsByClass(lane: string): Map<string, number>
  transaction<T>(fn: () => T): T
  stats(): FrontierStats
  close(): void
}

/** Physical in-heap bound (bytes) of all pull hot windows together; overflow spills to SQLite, never evicts. */
export const FRONTIER_HOT_WINDOW_BYTES = 4 * 1024 * 1024
const KEYSET_PAGE_ROWS = 256

/** `-1` when `a` (weighted score `aw`, insertion `aSeq`) pulls before `b`. */
function comparePull(a: FrontierItem, aw: number, aSeq: number, b: FrontierItem, bw: number, bSeq: number): number {
  if (aw !== bw) return aw > bw ? -1 : 1
  if (a.tieKey !== b.tieKey) return a.tieKey < b.tieKey ? -1 : 1
  return aSeq - bSeq
}
const weightOf = (classWeight: FrontierClassWeight | undefined, sig: string): number => {
  const w = classWeight ? classWeight(sig) : 1
  return Number.isFinite(w) && w > 0 ? w : 1
}

const matches = (it: FrontierItem, f: FrontierFilter | undefined): boolean =>
  !f || ((f.lane === undefined || it.lane === f.lane) && (f.status === undefined || it.status === f.status) && (f.classSig === undefined || it.classSig === f.classSig))

/** In-memory backing: unbounded spill (nothing is ever evicted), identical pull contract. */
export class MemoryFrontier<P = unknown> implements FrontierBacking<P> {
  private readonly items = new Map<string, { item: FrontierItem<P>; seq: number }>()
  private seq = 0
  put(item: FrontierItem<P>): void {
    const prev = this.items.get(item.itemKey)
    this.items.set(item.itemKey, { item, seq: prev?.seq ?? ++this.seq })
  }
  get(itemKey: string): FrontierItem<P> | undefined { return this.items.get(itemKey)?.item }
  delete(itemKey: string): void { this.items.delete(itemKey) }
  peekBest(lane: string, status: string, classWeight?: FrontierClassWeight): FrontierItem<P> | undefined {
    let best: { item: FrontierItem<P>; seq: number; w: number } | undefined
    for (const e of this.items.values()) {
      if (e.item.lane !== lane || e.item.status !== status) continue
      const w = e.item.score * weightOf(classWeight, e.item.classSig)
      if (!best || comparePull(e.item, w, e.seq, best.item, best.w, best.seq) < 0) best = { ...e, w }
    }
    return best?.item
  }
  *scan(filter?: FrontierFilter): Generator<FrontierItem<P>> {
    for (const e of [...this.items.values()].sort((a, b) => a.seq - b.seq)) if (matches(e.item, filter)) yield e.item
  }
  count(filter?: FrontierFilter): number { let n = 0; for (const e of this.items.values()) if (matches(e.item, filter)) n += 1; return n }
  attemptsByClass(lane: string): Map<string, number> {
    const out = new Map<string, number>()
    for (const { item } of this.items.values()) if (item.lane === lane && item.attempts > 0) out.set(item.classSig, (out.get(item.classSig) ?? 0) + item.attempts)
    return out
  }
  transaction<T>(fn: () => T): T { return fn() }
  stats(): FrontierStats {
    return { backing: 'memory', hotWindowItems: this.items.size, hotWindowBytes: 0, hotWindowBudgetBytes: Number.POSITIVE_INFINITY, classWindows: 0, spilled: 0, refills: 0, dropped: 0 }
  }
  close(): void { /* nothing to release */ }
}

interface FrontierRow {
  id: number; item_key: string; lane: string; protocol: string; origin: string; class_sig: string; status: string
  score: number; tie_key: string; features_json: string; payload_json: string; attempts: number
}
interface HotEntry<P> { readonly item: FrontierItem<P>; readonly rowId: number; readonly bytes: number }
/** One class's hot window: best-first entries; `exhaustive` = every pull row of the class is in the window. */
interface ClassWindow<P> { readonly sig: string; entries: HotEntry<P>[]; bytes: number; exhaustive: boolean }

const rowBytes = (featuresJson: string, payloadJson: string, itemKey: string, tieKey: string): number => (featuresJson.length + payloadJson.length + itemKey.length + tieKey.length) * 2 + 96
const compareEntries = <P>(a: HotEntry<P>, b: HotEntry<P>): number => comparePull(a.item, a.item.score, a.rowId, b.item, b.item.score, b.rowId)

export interface FrontierStoreOptions {
  /** An open `node:sqlite` handle (borrowed, never closed here) or a file path (owned: WAL, closed by `close()`). */
  readonly db: DatabaseSync | string
  readonly runId: string
  /** Pull window identity: only `lane` + `pullStatus` rows are windowed (default `lead` / `queued`). */
  readonly pullLane?: string; readonly pullStatus?: string
  readonly hotWindowBytes?: number
}

/** Durable SQLite backing with byte-bounded, keyset-refilled per-class hot windows (spill, never evict). */
export class FrontierStore<P = unknown> implements FrontierBacking<P> {
  readonly runId: string
  private readonly db: DatabaseSync
  private readonly ownsDb: boolean
  private readonly pullLane: string
  private readonly pullStatus: string
  private readonly budgetBytes: number
  /** Every class with >= 1 pull row has a window (possibly empty and non-exhaustive: its rows are spilled). */
  private windows = new Map<string, ClassWindow<P>>()
  private readonly hotIndex = new Map<string, ClassWindow<P>>()
  private hotBytes = 0
  private spilled = 0
  private refills = 0
  private txDepth = 0
  private readonly stmts: ReturnType<FrontierStore['prepare']>

  constructor(opts: FrontierStoreOptions) {
    this.runId = opts.runId
    this.ownsDb = typeof opts.db === 'string'
    this.db = typeof opts.db === 'string' ? new DatabaseSync(opts.db) : opts.db
    if (this.ownsDb) this.db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;')
    this.pullLane = opts.pullLane ?? 'lead'
    this.pullStatus = opts.pullStatus ?? 'queued'
    this.budgetBytes = typeof opts.hotWindowBytes === 'number' && Number.isFinite(opts.hotWindowBytes) && opts.hotWindowBytes > 0 ? Math.floor(opts.hotWindowBytes) : FRONTIER_HOT_WINDOW_BYTES
    // Store-managed DBs (a `runs` table exists) cascade-delete frontier rows with their run; standalone DBs carry no FK.
    const hasRuns = Boolean(this.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'runs'").get())
    this.db.exec(frontierItemsDdl({ cascadeRuns: hasRuns }))
    this.stmts = this.prepare()
    this.invalidateHot()
  }

  private prepare() {
    const t = FRONTIER_ITEMS_TABLE, cols = 'id, item_key, lane, protocol, origin, class_sig, status, score, tie_key, features_json, payload_json, attempts'
    const pull = 'run_id = ? AND lane = ? AND status = ? AND class_sig = ?', order = 'ORDER BY score DESC, tie_key ASC, id ASC'
    return {
      upsert: this.db.prepare(`INSERT INTO ${t} (run_id, item_key, lane, protocol, origin, class_sig, status, score, tie_key, features_json, payload_json, attempts, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (run_id, item_key) DO UPDATE SET lane = excluded.lane, protocol = excluded.protocol, origin = excluded.origin, class_sig = excluded.class_sig,
          status = excluded.status, score = excluded.score, tie_key = excluded.tie_key, features_json = excluded.features_json, payload_json = excluded.payload_json,
          attempts = excluded.attempts, updated_at = excluded.updated_at
        RETURNING id`),
      get: this.db.prepare(`SELECT ${cols} FROM ${t} WHERE run_id = ? AND item_key = ?`),
      del: this.db.prepare(`DELETE FROM ${t} WHERE run_id = ? AND item_key = ?`),
      top: this.db.prepare(`SELECT ${cols} FROM ${t} WHERE run_id = ? AND lane = ? AND status = ? ${order} LIMIT 1`),
      classes: this.db.prepare(`SELECT DISTINCT class_sig FROM ${t} WHERE run_id = ? AND lane = ? AND status = ?`),
      classTop: this.db.prepare(`SELECT ${cols} FROM ${t} WHERE ${pull} ${order} LIMIT ?`),
      classAfter: this.db.prepare(`SELECT ${cols} FROM ${t} WHERE ${pull}
        AND (score < ? OR (score = ? AND (tie_key > ? OR (tie_key = ? AND id > ?)))) ${order} LIMIT ?`),
      scan: this.db.prepare(`SELECT ${cols} FROM ${t} WHERE run_id = ? AND id > ? ORDER BY id ASC LIMIT ?`),
      attempts: this.db.prepare(`SELECT class_sig, SUM(attempts) AS n FROM ${t} WHERE run_id = ? AND lane = ? GROUP BY class_sig`),
    }
  }

  put(item: FrontierItem<P>): void {
    const featuresJson = JSON.stringify(item.features), payloadJson = JSON.stringify(item.payload)
    const row = this.stmts.upsert.get(this.runId, item.itemKey, item.lane, item.protocol, item.origin, item.classSig, item.status, item.score, item.tieKey,
      featuresJson, payloadJson, Math.max(0, Math.floor(item.attempts)), Date.now()) as { id: number } | undefined
    this.unhot(item.itemKey)
    if (item.lane !== this.pullLane || item.status !== this.pullStatus || !row) return
    const entry: HotEntry<P> = { item, rowId: Number(row.id), bytes: rowBytes(featuresJson, payloadJson, item.itemKey, item.tieKey) }
    let w = this.windows.get(item.classSig)
    // A class absent from the window map has no other pull rows: its new window is trivially exhaustive.
    if (!w) { w = { sig: item.classSig, entries: [], bytes: 0, exhaustive: true }; this.windows.set(item.classSig, w) }
    const tail = w.entries.at(-1)
    // Per-class invariant: a row enters only if the window is exhaustive or the row ranks above the window tail.
    if (w.exhaustive || (tail && compareEntries(entry, tail) < 0)) this.insertHot(w, entry)
    else this.spilled += 1
  }

  get(itemKey: string): FrontierItem<P> | undefined {
    const w = this.hotIndex.get(itemKey)
    const hot = w?.entries.find(e => e.item.itemKey === itemKey)
    if (hot) return hot.item
    const row = this.stmts.get.get(this.runId, itemKey) as FrontierRow | undefined
    return row ? this.fromRow(row) : undefined
  }

  delete(itemKey: string): void { this.stmts.del.run(this.runId, itemKey); this.unhot(itemKey) }

  peekBest(lane: string, status: string, classWeight?: FrontierClassWeight): FrontierItem<P> | undefined {
    if (lane !== this.pullLane || status !== this.pullStatus) {
      const row = this.stmts.top.get(this.runId, lane, status) as FrontierRow | undefined
      return row ? this.fromRow(row) : undefined
    }
    let best: { entry: HotEntry<P>; w: number } | undefined
    for (const [sig, win] of this.windows) {
      if (win.entries.length === 0 && !win.exhaustive) this.refill(win)
      const head = win.entries[0]
      if (!head) { if (win.exhaustive) this.windows.delete(sig); continue }
      const w = head.item.score * weightOf(classWeight, sig)
      if (!best || comparePull(head.item, w, head.rowId, best.entry.item, best.w, best.entry.rowId) < 0) best = { entry: head, w }
    }
    return best?.entry.item
  }

  *scan(filter?: FrontierFilter): Generator<FrontierItem<P>> {
    for (let cursor = 0; ;) {
      const rows = this.stmts.scan.all(this.runId, cursor, KEYSET_PAGE_ROWS) as unknown as FrontierRow[]
      for (const row of rows) {
        cursor = Number(row.id)
        if (matches({ lane: row.lane, status: row.status, classSig: row.class_sig } as FrontierItem, filter)) yield this.fromRow(row)
      }
      if (rows.length < KEYSET_PAGE_ROWS) return
    }
  }

  count(filter?: FrontierFilter): number {
    const where = ['run_id = ?'], args: string[] = [this.runId]
    if (filter?.lane !== undefined) { where.push('lane = ?'); args.push(filter.lane) }
    if (filter?.status !== undefined) { where.push('status = ?'); args.push(filter.status) }
    if (filter?.classSig !== undefined) { where.push('class_sig = ?'); args.push(filter.classSig) }
    const row = this.db.prepare(`SELECT COUNT(*) AS n FROM ${FRONTIER_ITEMS_TABLE} WHERE ${where.join(' AND ')}`).get(...args) as { n: number }
    return Number(row.n)
  }

  attemptsByClass(lane: string): Map<string, number> {
    const out = new Map<string, number>()
    for (const r of this.stmts.attempts.all(this.runId, lane) as Array<{ class_sig: string; n: number }>) if (Number(r.n) > 0) out.set(r.class_sig, Number(r.n))
    return out
  }

  transaction<T>(fn: () => T): T {
    if (this.txDepth > 0) return fn()
    this.db.exec('BEGIN IMMEDIATE')
    this.txDepth += 1
    try {
      const out = fn()
      this.db.exec('COMMIT')
      return out
    } catch (err) {
      this.db.exec('ROLLBACK')
      this.invalidateHot()
      throw err
    } finally { this.txDepth -= 1 }
  }

  /** Drop every in-heap window (rows stay in SQLite) and re-derive the pull class set; pulls refill by keyset. */
  invalidateHot(): void {
    this.windows = new Map(); this.hotIndex.clear(); this.hotBytes = 0
    for (const r of this.stmts.classes.all(this.runId, this.pullLane, this.pullStatus) as Array<{ class_sig: string }>) {
      this.windows.set(r.class_sig, { sig: r.class_sig, entries: [], bytes: 0, exhaustive: false })
    }
  }

  stats(): FrontierStats {
    let items = 0
    for (const w of this.windows.values()) items += w.entries.length
    return { backing: 'sqlite', hotWindowItems: items, hotWindowBytes: this.hotBytes, hotWindowBudgetBytes: this.budgetBytes, classWindows: this.windows.size, spilled: this.spilled, refills: this.refills, dropped: 0 }
  }

  close(): void {
    this.windows = new Map(); this.hotIndex.clear(); this.hotBytes = 0
    if (this.ownsDb && this.db.isOpen) this.db.close()
  }

  /** Keyset continuation after the class window's tail (or from its top) up to its fair share of the byte budget. */
  private refill(w: ClassWindow<P>): void {
    this.refills += 1
    const share = Math.max(1, Math.floor(this.budgetBytes / Math.max(1, this.windows.size)))
    for (;;) {
      const tail = w.entries.at(-1)
      const rows = (tail
        ? this.stmts.classAfter.all(this.runId, this.pullLane, this.pullStatus, w.sig, tail.item.score, tail.item.score, tail.item.tieKey, tail.item.tieKey, tail.rowId, KEYSET_PAGE_ROWS)
        : this.stmts.classTop.all(this.runId, this.pullLane, this.pullStatus, w.sig, KEYSET_PAGE_ROWS)) as unknown as FrontierRow[]
      for (const row of rows) {
        const bytes = rowBytes(row.features_json, row.payload_json, row.item_key, row.tie_key)
        if (w.entries.length > 0 && w.bytes + bytes > share) { this.spillOverflow(); return }
        const entry: HotEntry<P> = { item: this.fromRow(row), rowId: Number(row.id), bytes }
        w.entries.push(entry); w.bytes += bytes; this.hotBytes += bytes; this.hotIndex.set(row.item_key, w)
      }
      if (rows.length < KEYSET_PAGE_ROWS) { w.exhaustive = true; this.spillOverflow(); return }
    }
  }

  private insertHot(w: ClassWindow<P>, entry: HotEntry<P>): void {
    let lo = 0, hi = w.entries.length
    while (lo < hi) {
      const mid = (lo + hi) >> 1
      if (compareEntries(w.entries[mid]!, entry) < 0) lo = mid + 1
      else hi = mid
    }
    w.entries.splice(lo, 0, entry); w.bytes += entry.bytes; this.hotBytes += entry.bytes; this.hotIndex.set(entry.item.itemKey, w)
    this.spillOverflow()
  }

  /** Spill (never evict): the largest window's tail leaves the heap but stays queued in SQLite for the next keyset refill. */
  private spillOverflow(): void {
    while (this.hotBytes > this.budgetBytes) {
      let largest: ClassWindow<P> | undefined
      for (const w of this.windows.values()) if (w.entries.length > 1 && (!largest || w.bytes > largest.bytes)) largest = w
      if (!largest) return // one head per class is the floor: the argmax over class heads needs every head in heap
      const out = largest.entries.pop()!
      largest.bytes -= out.bytes; this.hotBytes -= out.bytes; largest.exhaustive = false; this.spilled += 1
      this.hotIndex.delete(out.item.itemKey)
    }
  }

  private unhot(itemKey: string): void {
    const w = this.hotIndex.get(itemKey)
    if (!w) return
    this.hotIndex.delete(itemKey)
    const at = w.entries.findIndex(e => e.item.itemKey === itemKey)
    if (at < 0) return
    w.bytes -= w.entries[at]!.bytes; this.hotBytes -= w.entries[at]!.bytes
    w.entries.splice(at, 1)
    if (w.entries.length === 0 && w.exhaustive) this.windows.delete(w.sig)
  }

  private fromRow(row: FrontierRow): FrontierItem<P> {
    return {
      itemKey: row.item_key, lane: row.lane, protocol: row.protocol, origin: row.origin, classSig: row.class_sig, status: row.status,
      score: Number(row.score), tieKey: row.tie_key, features: JSON.parse(row.features_json) as Record<string, FrontierFeatureValue>,
      payload: JSON.parse(row.payload_json) as P, attempts: Number(row.attempts),
    }
  }
}

// ---- Structural scoring features (protocol-neutral; zero domain / route-name vocabulary) ----------------------------------

export type FrontierProtocol = 'rest' | 'graphql' | 'trpc' | 'next_action'
export type FrontierEffectKind = 'read' | 'mutate' | 'unknown'
const READ_VERBS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
const HTTP_VERBS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])

/** Wire protocol of an operation key (`trpc:` / `graphql:` / `next_action:` prefixes or multiplexed `#gql:` / `#next-action:` fragments). */
export function frontierProtocol(operationKey: string): FrontierProtocol {
  const k = operationKey.trim().toLowerCase()
  if (k.startsWith('trpc:') || k.includes('#trpc:')) return 'trpc'
  if (k.startsWith('graphql:') || k.includes('#gql:') || k.includes('#graphql:')) return 'graphql'
  if (k.startsWith('next_action:') || k.includes('#next-action:')) return 'next_action'
  return 'rest'
}

/** State effect from the HTTP verb (explicit method first, else the operation key's leading verb) or the GraphQL root type. */
export function frontierEffectKind(operationKey: string, method?: string): FrontierEffectKind {
  const k = operationKey.trim(), sp = k.indexOf(' ')
  const verb = (method ?? '').trim().toUpperCase() || (sp > 0 ? k.slice(0, sp).toUpperCase() : '')
  const lower = k.toLowerCase()
  if (lower.startsWith('graphql:query.')) return 'read'
  if (lower.startsWith('graphql:mutation.')) return 'mutate'
  if (READ_VERBS.has(verb)) return 'read'
  return HTTP_VERBS.has(verb) ? 'mutate' : 'unknown'
}

export interface FrontierClassInput {
  readonly origin?: string; readonly operationKey: string; readonly method?: string
  readonly guardChainSig?: string; readonly effectKind?: string
}

/** Equivalence class `(origin, protocol, guardChainSig, effectKind)` used for stratified scheduling. */
export function frontierClassSig(x: FrontierClassInput): string {
  const origin = (x.origin ?? '').trim().toLowerCase() || '*'
  const effect = (x.effectKind ?? '').trim() || frontierEffectKind(x.operationKey, x.method)
  return [origin, frontierProtocol(x.operationKey), (x.guardChainSig ?? '').trim(), effect].join('\u0001')
}

/** Submodular per-class decay: every class gets pulled early, whether it holds 2 or 2,000 operations. */
export const stratificationFactor = (attemptedInClass: number): number => 1 / Math.sqrt(1 + Math.max(0, Number.isFinite(attemptedInClass) ? attemptedInClass : 0))

/** Graph fan-in blast radius: a broken guard shared by many routes outranks an isolated one. */
export const blastRadiusFactor = (guardFanIn: number): number => 1 + 0.2 * Math.log2(1 + Math.max(0, Number.isFinite(guardFanIn) ? guardFanIn : 0))

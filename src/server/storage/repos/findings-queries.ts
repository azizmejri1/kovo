/**
 * Findings repository, layer 1 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * session + tenant guard, assignment evidence/artifacts, broker exchange reads (FTS5 search),
 * retention pruning internals + protected-exchange discovery, storage footprint, facts and graph edges,
 * finding counts/rollups, coverage + open-proof-gap reads, and run origin policy.
 */
import { randomUUID } from 'node:crypto'
import { lstatSync, rmdirSync, unlinkSync } from 'node:fs'
import { dirname, join } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { and, asc, desc, eq, inArray, or, sql, type SQL } from 'drizzle-orm'
import type { EndpointSource } from '../../../domain.ts'
import {
  originPolicyFromBrokerExchanges, type BrokerExchangeOriginLike, type OriginPolicy,
} from '../../core/dedup/composite-chain-dedup.ts'
import {
  FindingCodec, type FindingQueryFilter, type RunFindingRollup, type TriagedFinding,
} from '../../core/dedup/finding-codec.ts'
import { normalizeEndpointTemplate } from '../../core/dedup/finding-fingerprint.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import * as tables from '../schema.ts'
import {
  artifactBucket, artifactShardFile, boundedArtifactSize, clampInteger, evidenceTitle, normalizeFactKind,
  safeFileSize, tenantBlobFile, type Assignment, type BrokerExchange, type CoverageEntry, type DbSession, type Fact,
  type FactKind, type GraphEdge, type PruneExchangesOptions, type PruneExchangesResult, type Run,
  type StoreFootprint,
} from '../store-session.ts'

export type FactFilter = { includeTainted?: boolean; origin?: string; kind?: string; query?: string }

export type EndpointFilter = { origin?: string; method?: string; source?: EndpointSource; untestedClass?: string; minRiskScore?: number; maxCoveragePct?: number }

/** C7 keyset walker: re-query `page(lastRow)` until a short page — yields EVERY row with O(pageSize) memory, zero truncation. */
export function* keysetWalk<T>(pageSize: number, page: (after: T | undefined) => T[]): Generator<T, void, undefined> {
  for (let rows = page(undefined); ; rows = page(rows[rows.length - 1])) { yield* rows; if (rows.length < pageSize) return }
}

export interface PruneExchangesWithProtectionOptions extends PruneExchangesOptions {
  /**
   * When true (default), automatically preserve every exchange cited by findings, replay specs /
   * proof receipts (single-hop and composite), retest runs, and facts for the run.
   * Pass `false` explicitly only for hard-wipe / ZDR sweeps that intend to discard cited transcripts.
   */
  preserveProtectedExchanges?: boolean
  /**
   * Alias aligned with `ArtifactTtlPolicy.preserveConfirmedEvidence` for Stream 15 (`artifact-ttl.ts`).
   * If either `preserveProtectedExchanges` or `preserveConfirmedEvidence` is `false`, built-in
   * protection is disabled (explicit `protectedExchangeIds`, if supplied, remain protected).
   */
  preserveConfirmedEvidence?: boolean
  /** Optional caller-supplied exchange IDs that must never be deleted during pruning. */
  protectedExchangeIds?: ReadonlySet<string>
}

const EXCHANGE_ID_KEY_RE = /(?:^|_)exchange_?ids?$|ExchangeIds?$/i

const MAX_EXCHANGE_JSON_WALK_DEPTH = 12

function addNonEmptyString(out: Set<string>, value: unknown): void {
  if (typeof value === 'string') {
    const trimmed = value.trim()
    if (trimmed.length > 0) out.add(trimmed)
  }
}

function addStringArray(out: Set<string>, value: unknown): void {
  if (!Array.isArray(value)) return
  for (const item of value) addNonEmptyString(out, item)
}

function collectExchangeIdsFromJson(value: unknown, out: Set<string>, depth = 0): void {
  if (depth > MAX_EXCHANGE_JSON_WALK_DEPTH || value == null || typeof value !== 'object') return
  if (Array.isArray(value)) {
    for (const item of value) collectExchangeIdsFromJson(item, out, depth + 1)
    return
  }
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (entry == null) continue
    if (EXCHANGE_ID_KEY_RE.test(key)) {
      if (typeof entry === 'string') {
        addNonEmptyString(out, entry)
        continue
      }
      if (Array.isArray(entry)) {
        addStringArray(out, entry)
        continue
      }
    }
    if (typeof entry === 'object') {
      collectExchangeIdsFromJson(entry, out, depth + 1)
    }
  }
}

function parseJsonAndCollectExchangeIds(raw: unknown, out: Set<string>, topLevelArray = false): void {
  if (raw == null) return
  let parsed: unknown = raw
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (!trimmed) return
    try {
      parsed = JSON.parse(trimmed)
    } catch {
      return
    }
  }
  if (topLevelArray && Array.isArray(parsed)) {
    addStringArray(out, parsed)
    return
  }
  collectExchangeIdsFromJson(parsed, out)
}

/**
 * R3-H-16: Collect every broker exchange ID cited by persisted run artifacts (`findings`,
 * `replay_specs` / `proof_receipt` / `compositeReceipt`, `retest_runs`, `facts`, and surfaced
 * `second_order_canaries`) so retention pruning never destroys evidence referenced by findings,
 * receipts, retests, or facts.
 */
export function listProtectedExchangeIdsForRun(
  client: Pick<DatabaseSync, 'prepare'>,
  runId: string,
): Set<string> {
  const protectedIds = new Set<string>()

  // 1. Findings (confirmed, static_verified, or any finding row's JSON exchangeIds / nested evidence/receipt refs).
  try {
    const findingRows = client.prepare(
      'SELECT finding FROM findings WHERE run_id = ?',
    ).all(runId) as Array<{ finding: string | null }>
    for (const row of findingRows) {
      parseJsonAndCollectExchangeIds(row.finding, protectedIds)
    }
  } catch {
    // Table unavailable on minimal schema.
  }

  // 2. Replay specs (proof_receipt single-hop + compositeReceipt hops/edges/terminal/control exchanges, spec, diff).
  try {
    const specRows = client.prepare(
      'SELECT spec, proof_receipt, last_verification_diff FROM replay_specs WHERE run_id = ?',
    ).all(runId) as Array<{
      spec: string | null
      proof_receipt: string | null
      last_verification_diff: string | null
    }>
    for (const row of specRows) {
      parseJsonAndCollectExchangeIds(row.proof_receipt, protectedIds)
      parseJsonAndCollectExchangeIds(row.spec, protectedIds)
      parseJsonAndCollectExchangeIds(row.last_verification_diff, protectedIds)
    }
  } catch {
    // Fallback for legacy schemas without proof_receipt / last_verification_diff columns.
    try {
      const specRows = client.prepare(
        'SELECT spec FROM replay_specs WHERE run_id = ?',
      ).all(runId) as Array<{ spec: string | null }>
      for (const row of specRows) {
        parseJsonAndCollectExchangeIds(row.spec, protectedIds)
      }
    } catch {
      // Table unavailable on minimal schema.
    }
  }

  // 3. Retest runs (cited exchange_ids).
  try {
    const retestRows = client.prepare(
      'SELECT exchange_ids FROM retest_runs WHERE run_id = ?',
    ).all(runId) as Array<{ exchange_ids: string | null }>
    for (const row of retestRows) {
      parseJsonAndCollectExchangeIds(row.exchange_ids, protectedIds, true)
    }
  } catch {
    // Table unavailable on minimal schema.
  }

  // 4. Facts (exchange_ids column + nested exchangeId/exchangeIds in fact data JSON).
  try {
    const factRows = client.prepare(
      'SELECT exchange_ids, data FROM facts WHERE run_id = ?',
    ).all(runId) as Array<{ exchange_ids: string | null; data: string | null }>
    for (const row of factRows) {
      parseJsonAndCollectExchangeIds(row.exchange_ids, protectedIds, true)
      parseJsonAndCollectExchangeIds(row.data, protectedIds)
    }
  } catch {
    // Table unavailable on minimal schema.
  }

  // 5. Surfaced second-order canaries citing a broker exchange.
  try {
    const canaryRows = client.prepare(
      'SELECT surfaced_exchange_id FROM second_order_canaries WHERE run_id = ? AND surfaced_exchange_id IS NOT NULL',
    ).all(runId) as Array<{ surfaced_exchange_id: string | null }>
    for (const row of canaryRows) {
      addNonEmptyString(protectedIds, row.surfaced_exchange_id)
    }
  } catch {
    // Table unavailable on minimal schema.
  }

  return protectedIds
}

export abstract class FindingsQueriesRepository {
  protected readonly session: DbSession

  protected readonly recentRouteNon404 = new Map<string, boolean>()

  constructor(session: DbSession) {
    this.session = session
  }

  protected rememberRouteStatus(runId: string, origin: string, method: string, pathAndQuery: string, status: number): void {
    const key = `${runId}\0${origin.trim()}\0${method.trim().toUpperCase()}\0${normalizeEndpointTemplate(pathAndQuery.split('?')[0] || '/', { preserveCase: true })}`
    const prev = this.recentRouteNon404.get(key)
    if (prev !== undefined) this.recentRouteNon404.delete(key)
    else if (this.recentRouteNon404.size >= 4096) this.recentRouteNon404.delete(this.recentRouteNon404.keys().next().value!)
    this.recentRouteNon404.set(key, Boolean(prev) || status !== 404)
  }

  protected assertTenantRun(runId: string): void {
    if (this.session.tenantId) {
      this.session.requireRun(runId)
    }
  }

  // --- Evidence & Artifacts ---

  assignmentEvidence(assignmentId: string, operationId: string) {
    return this.session.db.select().from(tables.evidence).where(and(
      eq(tables.evidence.assignmentId, assignmentId), eq(tables.evidence.operationId, operationId),
    )).get()
  }

  assignmentObservation(assignmentId: string) {
    return this.session.db.select().from(tables.evidence).where(and(
      eq(tables.evidence.assignmentId, assignmentId), eq(tables.evidence.kind, 'observation'),
    )).orderBy(desc(tables.evidence.scopeRevision), desc(tables.evidence.createdAt)).limit(1).get()
  }

  brokerOrigins(assignment: Assignment) {
    this.session.flushNow()
    const exchangeRows = this.session.db.select({
      origin: tables.brokerExchanges.origin,
      finalOrigin: tables.brokerExchanges.finalOrigin,
      redirectOrigins: tables.brokerExchanges.redirectOrigins,
    }).from(tables.brokerExchanges).where(eq(tables.brokerExchanges.assignmentId, assignment.id)).all()
    const origins = new Set<string>(assignment.sourceOrigins)
    for (const ex of exchangeRows) {
      origins.add(ex.origin)
      origins.add(ex.finalOrigin)
      for (const hop of ex.redirectOrigins) origins.add(hop)
    }
    const evs = this.session.db.select({ kind: tables.events.kind, detail: tables.events.detail })
      .from(tables.events).where(and(
        eq(tables.events.runId, assignment.runId), inArray(tables.events.kind, ['broker.allowed', 'evidence.reused']),
        sql`json_extract(${tables.events.detail}, '$.assignmentId') = ${assignment.id}`,
      )).all()
    for (const { kind, detail } of evs) {
      const list = kind === 'broker.allowed' ? [detail.origin] : detail.origins
      if (Array.isArray(list)) {
        for (const origin of list) {
          if (typeof origin === 'string' && origin) origins.add(origin)
        }
      }
    }
    return [...origins]
  }

  artifact(runId: string, artifactId: string) {
    const run = this.session.requireRun(runId)
    const item = this.session.db.select().from(tables.evidence).where(and(
      eq(tables.evidence.id, artifactId), eq(tables.evidence.runId, runId),
    )).get()
    if (!item) throw new Error('Evidence not found.')
    const content = this.session.readArtifactFile(runId, item.id)
    if (content === null) throw new Error('Artifact not found.')
    return {
      ...item,
      title: evidenceTitle(run, item.kind, item.title),
      content,
    }
  }

  addArtifact(
    run: Run,
    assignment: Assignment,
    kind: typeof tables.evidence.$inferSelect.kind,
    title: string,
    content: string,
    operationId?: string,
    secrets: readonly NamedSecret[] = [],
  ) {
    this.assertTenantRun(run.id)
    if (operationId) {
      const existing = this.assignmentEvidence(assignment.id, operationId)
      if (existing) return existing
    }
    const id = randomUUID()
    this.session.writeArtifactFile(run.id, id, redact(content, secrets))
    return this.session.db.insert(tables.evidence).values({
      id, runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision,
      goalRevision: assignment.goalRevision, title: redact(title, secrets), kind, operationId, createdAt: Date.now(),
    }).returning().get()
  }

  getExchange(runId: string, exchangeId: string): (BrokerExchange & { body: string }) {
    this.session.flushNow()
    this.session.requireRun(runId)
    const row = this.session.db.select().from(tables.brokerExchanges).where(and(
      eq(tables.brokerExchanges.runId, runId), eq(tables.brokerExchanges.id, exchangeId),
    )).get()
    if (!row) throw new Error('Broker exchange not found.')
    let body = row.bodyPreview
    if (row.bodyArtifactId) {
      try { body = this.session.readBlob(row.bodyArtifactId, runId) } catch { body = row.bodyPreview }
    }
    return { ...row, body }
  }

  searchExchanges(runId: string, query: string, opts: {
    approvedOrigins?: ReadonlySet<string>
    origin?: string
    limit?: number
  } = {}): BrokerExchange[] {
    this.session.flushNow()
    this.session.requireRun(runId)
    const limit = Math.min(Math.max(1, opts.limit ?? 30), 100)
    const q = query.trim()
    let rows: BrokerExchange[]
    if (!q) {
      rows = this.session.db.select().from(tables.brokerExchanges)
        .where(opts.origin
          ? and(eq(tables.brokerExchanges.runId, runId), eq(tables.brokerExchanges.origin, opts.origin))
          : eq(tables.brokerExchanges.runId, runId))
        .orderBy(desc(tables.brokerExchanges.createdAt)).limit(limit * 2).all()
    } else if (this.session.ftsAvailable && q.length >= 3) {
      const escaped = '"' + q.replaceAll('"', '""') + '"'
      const ids = this.session.client.prepare(
        `SELECT exchange_id FROM broker_exchanges_fts WHERE run_id = ? AND broker_exchanges_fts MATCH ? LIMIT ?`,
      ).all(runId, escaped, limit * 3) as Array<{ exchange_id: string }>
      const matchIds = ids.map(r => r.exchange_id)
      rows = matchIds.length
        ? this.session.db.select().from(tables.brokerExchanges)
            .where(and(eq(tables.brokerExchanges.runId, runId), inArray(tables.brokerExchanges.id, matchIds)))
            .orderBy(desc(tables.brokerExchanges.createdAt)).all()
        : []
    } else {
      const likePattern = `%${q.toLowerCase()}%`
      rows = this.session.db.select().from(tables.brokerExchanges)
        .where(and(
          eq(tables.brokerExchanges.runId, runId),
          sql`(lower(${tables.brokerExchanges.pathAndQuery}) LIKE ${likePattern} OR lower(${tables.brokerExchanges.bodyPreview}) LIKE ${likePattern} OR lower(${tables.brokerExchanges.respHeaders}) LIKE ${likePattern})`,
        ))
        .orderBy(desc(tables.brokerExchanges.createdAt)).limit(limit * 2).all()
    }
    return rows.filter(ex => {
      if (opts.origin && ex.origin !== opts.origin) return false
      if (opts.approvedOrigins) {
        const origins = [ex.origin, ex.finalOrigin, ...ex.redirectOrigins]
        if (origins.some(o => !opts.approvedOrigins!.has(o))) return false
      }
      return true
    }).slice(0, limit)
  }

  // --- Retention GC & storage footprint (v6.2) ---

  /**
   * Collect every exchange ID cited by findings, replay specs / proof receipts, retest runs,
   * and facts for `runId` so retention pruning never deletes referenced evidence.
   */
  listProtectedExchangeIdsForRun(runId: string): Set<string> {
    this.session.flushNow()
    this.session.requireRun(runId)
    return listProtectedExchangeIdsForRun(this.session.client, runId)
  }

  /**
   * Delete aged exchanges (rows + FTS rows + unreferenced sharded body blobs) for one run in
   * bounded IMMEDIATE batches. `olderThanMs` bounds the age, `keepLatest` always preserves the
   * newest N exchanges, and exchanges cited by findings/receipts/retests/facts are preserved
   * automatically unless `preserveProtectedExchanges: false` or `preserveConfirmedEvidence: false`.
   * An unbounded delete (no cutoff and no keepLatest) is a no-op.
   */
  pruneExchanges(options: PruneExchangesWithProtectionOptions): PruneExchangesResult {
    const result = this.pruneExchangeRows(options)
    if (options.emitEvent !== false && result.exchanges > 0) {
      this.session.event(result.runId, 'retention.pruned',
        `Pruned ${result.exchanges} exchange row(s) from run ${result.runId}.`, {
          scope: 'run',
          runId: result.runId,
          exchanges: result.exchanges,
          ftsRows: result.ftsRows,
          blobs: result.blobs,
          blobBytes: result.blobBytes,
          batches: result.batches,
          cutoff: result.cutoff,
          keepLatest: result.keepLatest,
        })
    }
    return result
  }

  /** Current on-disk DB/WAL/artifact sizes plus FTS/exchange row counts. */
  storeFootprint(): StoreFootprint {
    this.session.flushNow()
    const mainDbBytes = safeFileSize(join(this.session.directory, 'kovo.sqlite'))
    const walBytes = safeFileSize(join(this.session.directory, 'kovo.sqlite-wal'))
    const shmBytes = safeFileSize(join(this.session.directory, 'kovo.sqlite-shm'))
    const { total: artifactBytes, blobs: blobBytes } = boundedArtifactSize(join(this.session.directory, 'artifacts'))
    let ftsRows = 0
    if (this.session.ftsTableExists) {
      try {
        const row = this.session.client.prepare('SELECT count(*) AS c FROM broker_exchanges_fts').get() as { c?: number } | undefined
        ftsRows = Number(row?.c ?? 0)
      } catch { ftsRows = 0 }
    }
    const exchangeRow = this.session.client.prepare('SELECT count(*) AS c FROM broker_exchanges').get() as { c?: number } | undefined
    return {
      directory: this.session.directory,
      mainDbBytes,
      walBytes,
      shmBytes,
      dbBytes: mainDbBytes + walBytes + shmBytes,
      artifactBytes,
      blobBytes,
      ftsRows,
      exchangeRows: Number(exchangeRow?.c ?? 0),
      ftsMode: this.session.ftsMode,
      ftsMaxBodyBytes: this.session.ftsMaxBodyBytes,
      maxFullFtsDbBytes: this.session.maxFullFtsDbBytes,
    }
  }

  /** Rowid of the oldest exchange that must be kept by `keepLatest` (null when the run is short). */
  private keepBoundaryRowid(runId: string, keepLatest: number): number | null {
    const row = this.session.client.prepare(
      'SELECT rowid AS r FROM broker_exchanges WHERE run_id = ? ORDER BY rowid DESC LIMIT 1 OFFSET ?',
    ).get(runId, Math.max(0, keepLatest - 1)) as { r?: number } | undefined
    return row?.r === undefined ? null : Number(row.r)
  }

  protected pruneExchangeRows(options: PruneExchangesWithProtectionOptions): PruneExchangesResult {
    this.session.flushNow()
    const run = this.session.requireRun(options.runId)
    const batchSize = clampInteger(options.batchSize ?? 500, 1, 5000)
    const now = options.now ?? Date.now()
    const keepLatest = Math.max(0, Math.trunc(options.keepLatest ?? 0))
    const cutoff = options.olderThanMs === undefined ? null : now - Math.max(0, options.olderThanMs)
    const result: PruneExchangesResult = {
      runId: run.id, exchanges: 0, ftsRows: 0, blobs: 0, blobBytes: 0, batches: 0, cutoff, keepLatest,
    }
    // Safety: never delete a whole run's history without an age bound or a keepLatest floor.
    if (cutoff === null && keepLatest === 0) return result
    const keepRowid = keepLatest > 0 ? this.keepBoundaryRowid(run.id, keepLatest) : null
    if (keepLatest > 0 && keepRowid === null) return result

    const protectBuiltIn =
      options.preserveProtectedExchanges !== false
      && options.preserveConfirmedEvidence !== false
    const protectedIds = new Set<string>()
    if (protectBuiltIn) {
      for (const id of listProtectedExchangeIdsForRun(this.session.client, run.id)) {
        protectedIds.add(id)
      }
    }
    if (options.protectedExchangeIds) {
      for (const id of options.protectedExchangeIds) {
        addNonEmptyString(protectedIds, id)
      }
    }

    const blobIds = new Set<string>()
    let cursor = 0
    for (;;) {
      const batch = this.pruneExchangeBatch(run.id, { cursor, cutoff, keepRowid, batchSize, protectedIds })
      if (!batch) break
      if (batch.rows > 0) {
        result.exchanges += batch.rows
        result.ftsRows += batch.ftsRows
        result.batches += 1
      }
      cursor = batch.lastRowid
      for (const id of batch.blobIds) blobIds.add(id)
      if (batch.fetched < batchSize) break
    }
    if (blobIds.size > 0) {
      this.session.afterCommit(() => {
        for (const blobId of blobIds) {
          const removed = this.deleteBlobIfUnreferenced(run.id, blobId)
          if (removed.deleted) {
            result.blobs += 1
            result.blobBytes += removed.bytes
          }
        }
      })
    }
    return result
  }

  private pruneExchangeBatch(
    runId: string,
    state: { cursor: number; cutoff: number | null; keepRowid: number | null; batchSize: number; protectedIds: ReadonlySet<string> },
  ): { fetched: number; rows: number; ftsRows: number; lastRowid: number; blobIds: string[] } | null {
    const conditions = ['run_id = ?']
    const params: Array<string | number> = [runId]
    if (state.cursor > 0) {
      conditions.push('rowid > ?')
      params.push(state.cursor)
    }
    if (state.keepRowid !== null) {
      conditions.push('rowid < ?')
      params.push(state.keepRowid)
    }
    if (state.cutoff !== null) {
      conditions.push('created_at < ?')
      params.push(state.cutoff)
    }
    const rows = this.session.client.prepare(
      `SELECT rowid AS rowid, id, body_artifact_id FROM broker_exchanges
       WHERE ${conditions.join(' AND ')} ORDER BY rowid ASC LIMIT ?`,
    ).all(...params, state.batchSize) as Array<{ rowid: number; id: string; body_artifact_id: string | null }>
    if (!rows.length) return null
    const lastRowid = Number(rows[rows.length - 1]!.rowid)
    const deletable = state.protectedIds.size > 0
      ? rows.filter(row => !state.protectedIds.has(row.id))
      : rows
    if (!deletable.length) {
      return { fetched: rows.length, rows: 0, ftsRows: 0, lastRowid, blobIds: [] }
    }
    const ids = deletable.map(row => row.id)
    const placeholders = ids.map(() => '?').join(', ')
    let ftsRows = 0
    this.session.transaction(() => {
      if (this.session.ftsTableExists) {
        const info = this.session.client.prepare(
          `DELETE FROM broker_exchanges_fts WHERE exchange_id IN (${placeholders})`,
        ).run(...ids)
        ftsRows = Number(info.changes ?? 0)
      }
      this.session.client.prepare(
        `DELETE FROM broker_exchanges WHERE run_id = ? AND id IN (${placeholders})`,
      ).run(runId, ...ids)
    })
    return {
      fetched: rows.length,
      rows: deletable.length,
      ftsRows,
      lastRowid,
      blobIds: deletable.map(row => row.body_artifact_id).filter((id): id is string => typeof id === 'string' && id.length > 0),
    }
  }

  /**
   * Remove a content-addressed exchange body blob once no exchange row in the run's tenant
   * references it. Strictly tenant-scoped: never scans other tenants' directories on disk.
   */
  private deleteBlobIfUnreferenced(
    runId: string,
    blobId: string,
  ): { deleted: boolean; bytes: number } {
    const tenantId = this.session.effectiveRunTenant(runId) ?? 'default'
    const tenantReferenced = this.session.client.prepare(
      `SELECT 1 AS hit
       FROM broker_exchanges e
       JOIN runs r ON r.id = e.run_id
       LEFT JOIN projects p ON p.id = r.project_id
       WHERE e.body_artifact_id = ?
         AND r.workspace_id = ?
         AND COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') = ?
       LIMIT 1`,
    ).get(blobId, this.session.workspace.id, tenantId) as { hit?: number } | undefined
    if (tenantReferenced?.hit) return { deleted: false, bytes: 0 }

    const bucket = artifactBucket(blobId)
    const tenantPath = tenantBlobFile(this.session.directory, tenantId, blobId)
    const runPath = artifactShardFile(this.session.directory, runId, blobId, 'blobs')
    const candidates = new Set<string>([tenantPath, runPath])

    const globallyReferenced = this.session.client.prepare(
      'SELECT 1 AS hit FROM broker_exchanges WHERE body_artifact_id = ? LIMIT 1',
    ).get(blobId) as { hit?: number } | undefined
    if (!globallyReferenced?.hit) {
      candidates.add(join(this.session.directory, 'artifacts', blobId + '.txt'))
    }

    let bytes = 0
    let deleted = false
    for (const file of candidates) {
      try {
        const info = lstatSync(file)
        if (!info.isFile()) continue
        bytes += info.size
        unlinkSync(file)
        deleted = true
      } catch { /* missing or already removed */ }
    }
    if (deleted) {
      try { rmdirSync(dirname(tenantPath)) } catch { /* non-empty */ }
      try { rmdirSync(join(this.session.directory, 'artifacts', runId, 'blobs', bucket)) } catch { /* non-empty */ }
    }
    return { deleted, bytes }
  }

  // --- Facts & Graph Edges ---

  addFact(run: Run, assignment: Assignment, input: {
    kind: FactKind
    origin: string
    summary: string
    data?: Record<string, unknown>
    evidenceIds?: string[]
    exchangeIds?: string[]
    sourceOrigins?: string[]
    secrets?: readonly NamedSecret[]
  }): Fact {
    this.assertTenantRun(run.id)
    const secrets = input.secrets ?? []
    const origins = new Set<string>([input.origin, ...assignment.sourceOrigins, ...(input.sourceOrigins ?? [])])
    const exIds = [...new Set(input.exchangeIds ?? [])]
    if (exIds.length) {
      const exRows = this.session.db.select({
        origin: tables.brokerExchanges.origin,
        finalOrigin: tables.brokerExchanges.finalOrigin,
        redirectOrigins: tables.brokerExchanges.redirectOrigins,
      }).from(tables.brokerExchanges).where(and(
        eq(tables.brokerExchanges.runId, run.id), inArray(tables.brokerExchanges.id, exIds),
      )).all()
      for (const ex of exRows) {
        origins.add(ex.origin)
        origins.add(ex.finalOrigin)
        for (const hop of ex.redirectOrigins) origins.add(hop)
      }
    }
    const rawData = input.data ?? {}
    const isSubkind = input.kind === 'tech_fingerprint' || input.kind === 'cve_hypothesis' ||
      input.kind === 'code_audit_suspect' || input.kind === 'persona_resource'
    const enrichedData: Record<string, unknown> = isSubkind
      ? { subkind: input.kind, ...rawData }
      : rawData
    const cleanData = JSON.parse(redact(JSON.stringify(enrichedData), secrets)) as Record<string, unknown>
    const fact = this.session.transaction(() => {
      const inserted = this.session.db.insert(tables.facts).values({
        id: randomUUID(),
        runId: run.id,
        assignmentId: assignment.id,
        scopeRevision: run.scopeRevision,
        goalRevision: assignment.goalRevision,
        kind: normalizeFactKind(input.kind),
        origin: input.origin,
        summary: redact(input.summary.slice(0, 600), secrets),
        data: cleanData,
        sourceOrigins: [...origins],
        evidenceIds: [...new Set(input.evidenceIds ?? [])],
        exchangeIds: exIds,
        tainted: false,
        coldSinceRound: null,
        digestId: null,
        createdAt: Date.now(),
      }).returning().get()
      this.addGraphEdge(run.id, {
        fromKind: 'assignment', fromId: assignment.id, toKind: 'fact', toId: inserted.id, edgeKind: 'yields',
      })
      return inserted
    }, { behavior: 'immediate' })
    this.session.event(run.id, 'fact.recorded', `[${input.kind}] ${fact.origin}: ${fact.summary.slice(0, 120)}`, {
      factId: fact.id, kind: input.kind, origin: fact.origin, assignmentId: assignment.id,
    })
    return fact
  }

  protected factConditions(runId: string, opts: FactFilter): SQL[] {
    this.assertTenantRun(runId)
    const conditions = [eq(tables.facts.runId, runId)]
    if (!opts.includeTainted) conditions.push(eq(tables.facts.tainted, false))
    if (opts.origin) conditions.push(eq(tables.facts.origin, opts.origin))
    if (opts.kind) {
      conditions.push(or(
        eq(tables.facts.kind, opts.kind as Fact['kind']),
        sql`json_extract(${tables.facts.data}, '$.subkind') = ${opts.kind}`,
      )!)
    }
    const q = opts.query?.trim().toLowerCase()
    if (q) {
      const pattern = `%${q}%`
      conditions.push(sql`lower(
        ${tables.facts.origin} || ' ' || ${tables.facts.kind} || ' ' || ${tables.facts.summary} || ' ' || ${tables.facts.data}
      ) LIKE ${pattern}`)
    }
    return conditions
  }

  addGraphEdge(runId: string, edge: {
    fromKind: GraphEdge['fromKind']
    fromId: string
    toKind: GraphEdge['toKind']
    toId: string
    edgeKind: GraphEdge['edgeKind']
  }): GraphEdge {
    return this.session.db.insert(tables.graphEdges).values({
      id: randomUUID(), runId, ...edge, createdAt: Date.now(),
    }).returning().get()
  }

  listGraphEdges(runId: string): GraphEdge[] {
    this.assertTenantRun(runId)
    return this.session.db.select().from(tables.graphEdges).where(eq(tables.graphEdges.runId, runId))
      .orderBy(asc(tables.graphEdges.createdAt)).all()
  }

  /** Query findings for a run via indexed promoted columns (`status`, `severity`, `cwe`, `origin`, `triage_status`). */
  queryFindings(runId: string, filter: FindingQueryFilter = {}): TriagedFinding[] {
    this.assertTenantRun(runId)
    return FindingCodec.queryFindings(this.session.client, runId, filter)
  }

  /** Indexed count of runtime-confirmed, non-superseded findings for a single run. */
  confirmedFindingCount(runId: string): number {
    this.assertTenantRun(runId)
    return FindingCodec.countConfirmedForRun(this.session.client, runId)
  }

  /** Indexed `(findingCount, confirmedCount)` rollups across run IDs (zero `json_extract`). */
  rollupFindingCountsByRunIds(runIds: readonly string[]): Map<string, RunFindingRollup> {
    return FindingCodec.rollupCountsByRunIds(this.session.client, runIds)
  }

  /** How many confirmed claims this run demoted after their persisted evidence stopped confirming. */
  confirmationConflictCount(runId: string): number {
    const row = this.session.db.select({ count: sql<number>`count(*)` }).from(tables.events).where(and(
      eq(tables.events.runId, runId), eq(tables.events.kind, 'finding.confirmation_conflict'),
    )).get()
    return Number(row?.count ?? 0)
  }

  listOpenProofGaps(runId: string, goalRevision?: number): CoverageEntry[] {
    this.assertTenantRun(runId)
    const where = goalRevision !== undefined
      ? and(
          eq(tables.coverageEntries.runId, runId),
          eq(tables.coverageEntries.goalRevision, goalRevision),
          eq(tables.coverageEntries.status, 'needs_follow_up'),
        )
      : and(
          eq(tables.coverageEntries.runId, runId),
          eq(tables.coverageEntries.status, 'needs_follow_up'),
        )
    return this.session.db.select().from(tables.coverageEntries).where(where)
      .orderBy(asc(tables.coverageEntries.origin), asc(tables.coverageEntries.category)).all()
  }

  /** P2 Fix 2a: run-level host-witnessed exchanges (alias-witness columns only; body length, never the body). */
  listRunBrokerOriginRows(runId: string): BrokerExchangeOriginLike[] {
    this.assertTenantRun(runId); this.session.flushNow(); const x = tables.brokerExchanges
    return this.session.db.select({
      origin: x.origin, finalOrigin: x.finalOrigin, redirectOrigins: x.redirectOrigins, method: x.method, pathAndQuery: x.pathAndQuery,
      personaHandle: x.personaHandle, status: x.status, mediaType: x.mediaType, reqHeaders: x.reqHeaders,
      bodyBytes: sql<number>`length(${x.bodyPreview})`, bodySha256: x.bodySha256,
    }).from(x).where(eq(x.runId, runId)).all()
  }

  listCoverageEntries(runId: string, goalRevision?: number): CoverageEntry[] {
    this.assertTenantRun(runId)
    const where = goalRevision !== undefined
      ? and(eq(tables.coverageEntries.runId, runId), eq(tables.coverageEntries.goalRevision, goalRevision))
      : eq(tables.coverageEntries.runId, runId)
    return this.session.db.select().from(tables.coverageEntries).where(where)
      .orderBy(asc(tables.coverageEntries.origin), asc(tables.coverageEntries.category)).all()
  }

  /** `explicit`, else the run's `broker_exchanges`-witnessed proxy-alias policy (D2=B default when <2 distinct origins). */
  resolveRunOriginPolicy(runId: string, explicit?: OriginPolicy): OriginPolicy {
    this.assertTenantRun(runId); if (explicit) return explicit; this.session.flushNow(); const x = tables.brokerExchanges
    return originPolicyFromBrokerExchanges(
      this.session.db.selectDistinct({ origin: x.origin }).from(x).where(eq(x.runId, runId)).limit(2).all().length < 2 ? [] : this.listRunBrokerOriginRows(runId),
    )
  }
}

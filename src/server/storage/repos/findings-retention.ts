/**
 * Findings repository, layer 2 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * exchange retention pruning internals, storage footprint, facts and graph edges, finding
 * counts/rollups, coverage + open-proof-gap reads, and run origin policy.
 */
import { randomUUID } from 'node:crypto'
import { lstatSync, rmdirSync, unlinkSync } from 'node:fs'
import { join } from 'node:path'
import { and, asc, eq, inArray, or, sql, type SQL } from 'drizzle-orm'
import {
  originPolicyFromBrokerExchanges,
  type BrokerExchangeOriginLike,
  type OriginPolicy,
} from '../../core/dedup/composite-chain-dedup.ts'
import {
  FindingCodec,
  type FindingQueryFilter,
  type RunFindingRollup,
  type TriagedFinding,
} from '../../core/dedup/finding-codec.ts'
import { redact, redactJsonValue, type NamedSecret } from '../../redact.ts'
import type { BlobRef, RunId } from '../../../shared/brands.ts'
import { mintScopedArtifactPath } from '../../core/fs/scoped-path.ts'
import { parseBlobRef, parseRunId } from '../../core/ids/custody-ids.ts'
import * as tables from '../schema.ts'
import {
  artifactBucket,
  boundedArtifactSize,
  clampInteger,
  normalizeFactKind,
  safeFileSize,
  tenantBlobSegment,
  type Assignment,
  type CoverageEntry,
  type Fact,
  type FactKind,
  type GraphEdge,
  type PruneExchangesResult,
  type Run,
  type StoreFootprint,
} from '../store-session.ts'
import {
  FindingsQueriesRepository,
  addNonEmptyString,
  listProtectedExchangeIdsForRun,
  type FactFilter,
  type PruneExchangesWithProtectionOptions,
} from './findings-queries.ts'

export abstract class FindingsRetentionRepository extends FindingsQueriesRepository {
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
      this.session.event(
        result.runId,
        'retention.pruned',
        `Pruned ${result.exchanges} exchange row(s) from run ${result.runId}.`,
        {
          scope: 'run',
          runId: result.runId,
          exchanges: result.exchanges,
          ftsRows: result.ftsRows,
          blobs: result.blobs,
          blobBytes: result.blobBytes,
          batches: result.batches,
          cutoff: result.cutoff,
          keepLatest: result.keepLatest,
        },
      )
    }
    return result
  }

  /** Current on-disk DB/WAL/artifact sizes plus FTS/exchange row counts. */
  storeFootprint(): StoreFootprint {
    this.session.flushNow()
    const mainDbBytes = safeFileSize(join(this.session.directory, 'kovo.sqlite'))
    const walBytes = safeFileSize(join(this.session.directory, 'kovo.sqlite-wal'))
    const shmBytes = safeFileSize(join(this.session.directory, 'kovo.sqlite-shm'))
    const { total: artifactBytes, blobs: blobBytes } = boundedArtifactSize(
      join(this.session.directory, 'artifacts'),
    )
    let ftsRows = 0
    if (this.session.ftsTableExists) {
      try {
        const row = this.session.client
          .prepare('SELECT count(*) AS c FROM broker_exchanges_fts')
          .get() as { c?: number } | undefined
        ftsRows = Number(row?.c ?? 0)
      } catch {
        ftsRows = 0
      }
    }
    const exchangeRow = this.session.client
      .prepare('SELECT count(*) AS c FROM broker_exchanges')
      .get() as { c?: number } | undefined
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
    const row = this.session.client
      .prepare(
        'SELECT rowid AS r FROM broker_exchanges WHERE run_id = ? ORDER BY rowid DESC LIMIT 1 OFFSET ?',
      )
      .get(runId, Math.max(0, keepLatest - 1)) as { r?: number } | undefined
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
      runId: run.id,
      exchanges: 0,
      ftsRows: 0,
      blobs: 0,
      blobBytes: 0,
      batches: 0,
      cutoff,
      keepLatest,
    }
    // Safety: never delete a whole run's history without an age bound or a keepLatest floor.
    if (cutoff === null && keepLatest === 0) return result
    const keepRowid = keepLatest > 0 ? this.keepBoundaryRowid(run.id, keepLatest) : null
    if (keepLatest > 0 && keepRowid === null) return result

    const protectBuiltIn =
      options.preserveProtectedExchanges !== false && options.preserveConfirmedEvidence !== false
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
      const batch = this.pruneExchangeBatch(run.id, {
        cursor,
        cutoff,
        keepRowid,
        batchSize,
        protectedIds,
      })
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
        // Custody-typed deletion: a run or blob id that is not a custody token is never unlinked.
        const runRef = parseRunId(run.id)
        for (const blobId of blobIds) {
          const blobRef = parseBlobRef(blobId)
          if (runRef === null || blobRef === null) continue
          const removed = this.deleteBlobIfUnreferenced(runRef, blobRef)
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
    state: {
      cursor: number
      cutoff: number | null
      keepRowid: number | null
      batchSize: number
      protectedIds: ReadonlySet<string>
    },
  ): {
    fetched: number
    rows: number
    ftsRows: number
    lastRowid: number
    blobIds: string[]
  } | null {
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
    const rows = this.session.client
      .prepare(
        `SELECT rowid AS rowid, id, body_artifact_id, req_body_artifact_id FROM broker_exchanges
       WHERE ${conditions.join(' AND ')} ORDER BY rowid ASC LIMIT ?`,
      )
      .all(...params, state.batchSize) as Array<{
      rowid: number
      id: string
      body_artifact_id: string | null
      req_body_artifact_id: string | null
    }>
    if (!rows.length) return null
    const lastRowid = Number(rows[rows.length - 1]!.rowid)
    const deletable =
      state.protectedIds.size > 0 ? rows.filter(row => !state.protectedIds.has(row.id)) : rows
    if (!deletable.length) {
      return { fetched: rows.length, rows: 0, ftsRows: 0, lastRowid, blobIds: [] }
    }
    const ids = deletable.map(row => row.id)
    const placeholders = ids.map(() => '?').join(', ')
    let ftsRows = 0
    this.session.transaction(() => {
      if (this.session.ftsTableExists) {
        const info = this.session.client
          .prepare(`DELETE FROM broker_exchanges_fts WHERE exchange_id IN (${placeholders})`)
          .run(...ids)
        ftsRows = Number(info.changes ?? 0)
      }
      this.session.client
        .prepare(`DELETE FROM broker_exchanges WHERE run_id = ? AND id IN (${placeholders})`)
        .run(runId, ...ids)
    })
    return {
      fetched: rows.length,
      rows: deletable.length,
      ftsRows,
      lastRowid,
      // Response AND request body blobs of pruned rows are both GC candidates.
      blobIds: deletable
        .flatMap(row => [row.body_artifact_id, row.req_body_artifact_id])
        .filter((id): id is string => typeof id === 'string' && id.length > 0),
    }
  }

  /**
   * Remove a content-addressed exchange body blob once no exchange row in the run's tenant
   * references it as a response body (`body_artifact_id`) or request body (`req_body_artifact_id`).
   * Strictly tenant-scoped: never scans other tenants' directories on disk. Every unlink/rmdir target is
   * minted by the single filesystem jail (`ScopedArtifactPath`) under `artifacts/` (no symlink component).
   */
  private deleteBlobIfUnreferenced(
    runId: RunId,
    blobId: BlobRef,
  ): { deleted: boolean; bytes: number } {
    const tenantId = this.session.effectiveRunTenant(runId) ?? 'default'
    const tenantReferenced = this.session.client
      .prepare(
        `SELECT 1 AS hit
       FROM broker_exchanges e
       JOIN runs r ON r.id = e.run_id
       LEFT JOIN projects p ON p.id = r.project_id
       WHERE (e.body_artifact_id = ? OR e.req_body_artifact_id = ?)
         AND r.workspace_id = ?
         AND COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') = ?
       LIMIT 1`,
      )
      .get(blobId, blobId, this.session.workspace.id, tenantId) as { hit?: number } | undefined
    if (tenantReferenced?.hit) return { deleted: false, bytes: 0 }

    const bucket = artifactBucket(blobId)
    const tenantDir = `${tenantBlobSegment(tenantId)}/blobs/${bucket}`
    const runDir = `${runId}/blobs/${bucket}`
    const candidates = new Set<string>([`${tenantDir}/${blobId}.txt`, `${runDir}/${blobId}.txt`])

    const globallyReferenced = this.session.client
      .prepare(
        'SELECT 1 AS hit FROM broker_exchanges WHERE body_artifact_id = ? OR req_body_artifact_id = ? LIMIT 1',
      )
      .get(blobId, blobId) as { hit?: number } | undefined
    if (!globallyReferenced?.hit) {
      candidates.add(`${blobId}.txt`)
    }

    const artifactsRoot = join(this.session.directory, 'artifacts')
    let bytes = 0
    let deleted = false
    for (const rel of candidates) {
      try {
        const file = mintScopedArtifactPath(artifactsRoot, rel)
        if (file === null) continue
        const info = lstatSync(file)
        if (!info.isFile()) continue
        bytes += info.size
        unlinkSync(file)
        deleted = true
      } catch {
        /* missing or already removed */
      }
    }
    if (deleted) {
      for (const rel of [tenantDir, runDir]) {
        try {
          const dir = mintScopedArtifactPath(artifactsRoot, rel)
          if (dir !== null) rmdirSync(dir)
        } catch {
          /* missing or non-empty */
        }
      }
    }
    return { deleted, bytes }
  }

  // --- Facts & Graph Edges ---

  addFact(
    run: Run,
    assignment: Assignment,
    input: {
      kind: FactKind
      origin: string
      summary: string
      data?: Record<string, unknown>
      evidenceIds?: string[]
      exchangeIds?: string[]
      sourceOrigins?: string[]
      secrets?: readonly NamedSecret[]
    },
  ): Fact {
    this.assertTenantRun(run.id)
    const secrets = input.secrets ?? []
    const origins = new Set<string>([
      input.origin,
      ...assignment.sourceOrigins,
      ...(input.sourceOrigins ?? []),
    ])
    const exIds = [...new Set(input.exchangeIds ?? [])]
    if (exIds.length) {
      const exRows = this.session.db
        .select({
          origin: tables.brokerExchanges.origin,
          finalOrigin: tables.brokerExchanges.finalOrigin,
          redirectOrigins: tables.brokerExchanges.redirectOrigins,
        })
        .from(tables.brokerExchanges)
        .where(
          and(eq(tables.brokerExchanges.runId, run.id), inArray(tables.brokerExchanges.id, exIds)),
        )
        .all()
      for (const ex of exRows) {
        origins.add(ex.origin)
        origins.add(ex.finalOrigin)
        for (const hop of ex.redirectOrigins) origins.add(hop)
      }
    }
    const rawData = input.data ?? {}
    const isSubkind =
      input.kind === 'tech_fingerprint' ||
      input.kind === 'cve_hypothesis' ||
      input.kind === 'code_audit_suspect' ||
      input.kind === 'persona_resource'
    const enrichedData: Record<string, unknown> = isSubkind
      ? { subkind: input.kind, ...rawData }
      : rawData
    const cleanData = redactJsonValue(enrichedData, secrets)
    const fact = this.session.transaction(
      () => {
        const inserted = this.session.db
          .insert(tables.facts)
          .values({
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
          })
          .returning()
          .get()
        this.addGraphEdge(run.id, {
          fromKind: 'assignment',
          fromId: assignment.id,
          toKind: 'fact',
          toId: inserted.id,
          edgeKind: 'yields',
        })
        return inserted
      },
      { behavior: 'immediate' },
    )
    this.session.event(
      run.id,
      'fact.recorded',
      `[${input.kind}] ${fact.origin}: ${fact.summary.slice(0, 120)}`,
      {
        factId: fact.id,
        kind: input.kind,
        origin: fact.origin,
        assignmentId: assignment.id,
      },
    )
    return fact
  }

  protected factConditions(runId: string, opts: FactFilter): SQL[] {
    this.assertTenantRun(runId)
    const conditions = [eq(tables.facts.runId, runId)]
    if (!opts.includeTainted) conditions.push(eq(tables.facts.tainted, false))
    if (opts.origin) conditions.push(eq(tables.facts.origin, opts.origin))
    if (opts.kind) {
      conditions.push(
        or(
          eq(tables.facts.kind, opts.kind as Fact['kind']),
          sql`json_extract(${tables.facts.data}, '$.subkind') = ${opts.kind}`,
        )!,
      )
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

  addGraphEdge(
    runId: string,
    edge: {
      fromKind: GraphEdge['fromKind']
      fromId: string
      toKind: GraphEdge['toKind']
      toId: string
      edgeKind: GraphEdge['edgeKind']
    },
  ): GraphEdge {
    return this.session.db
      .insert(tables.graphEdges)
      .values({
        id: randomUUID(),
        runId,
        ...edge,
        createdAt: Date.now(),
      })
      .returning()
      .get()
  }

  listGraphEdges(runId: string): GraphEdge[] {
    this.assertTenantRun(runId)
    return this.session.db
      .select()
      .from(tables.graphEdges)
      .where(eq(tables.graphEdges.runId, runId))
      .orderBy(asc(tables.graphEdges.createdAt))
      .all()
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
    const row = this.session.db
      .select({ count: sql<number>`count(*)` })
      .from(tables.events)
      .where(
        and(
          eq(tables.events.runId, runId),
          eq(tables.events.kind, 'finding.confirmation_conflict'),
        ),
      )
      .get()
    return Number(row?.count ?? 0)
  }

  listOpenProofGaps(runId: string, goalRevision?: number): CoverageEntry[] {
    this.assertTenantRun(runId)
    const where =
      goalRevision !== undefined
        ? and(
            eq(tables.coverageEntries.runId, runId),
            eq(tables.coverageEntries.goalRevision, goalRevision),
            eq(tables.coverageEntries.status, 'needs_follow_up'),
          )
        : and(
            eq(tables.coverageEntries.runId, runId),
            eq(tables.coverageEntries.status, 'needs_follow_up'),
          )
    return this.session.db
      .select()
      .from(tables.coverageEntries)
      .where(where)
      .orderBy(asc(tables.coverageEntries.origin), asc(tables.coverageEntries.category))
      .all()
  }

  /** P2 Fix 2a: run-level host-witnessed exchanges (alias-witness columns only; body length, never the body). */
  listRunBrokerOriginRows(runId: string): BrokerExchangeOriginLike[] {
    this.assertTenantRun(runId)
    this.session.flushNow()
    const x = tables.brokerExchanges
    return this.session.db
      .select({
        origin: x.origin,
        finalOrigin: x.finalOrigin,
        redirectOrigins: x.redirectOrigins,
        method: x.method,
        pathAndQuery: x.pathAndQuery,
        personaHandle: x.personaHandle,
        status: x.status,
        mediaType: x.mediaType,
        reqHeaders: x.reqHeaders,
        bodyBytes: sql<number>`length(${x.bodyPreview})`,
        bodySha256: x.bodySha256,
      })
      .from(x)
      .where(eq(x.runId, runId))
      .all()
  }

  listCoverageEntries(runId: string, goalRevision?: number): CoverageEntry[] {
    this.assertTenantRun(runId)
    const where =
      goalRevision !== undefined
        ? and(
            eq(tables.coverageEntries.runId, runId),
            eq(tables.coverageEntries.goalRevision, goalRevision),
          )
        : eq(tables.coverageEntries.runId, runId)
    return this.session.db
      .select()
      .from(tables.coverageEntries)
      .where(where)
      .orderBy(asc(tables.coverageEntries.origin), asc(tables.coverageEntries.category))
      .all()
  }

  /** `explicit`, else the run's `broker_exchanges`-witnessed proxy-alias policy (D2=B default when <2 distinct origins). */
  resolveRunOriginPolicy(runId: string, explicit?: OriginPolicy): OriginPolicy {
    this.assertTenantRun(runId)
    if (explicit) return explicit
    this.session.flushNow()
    const x = tables.brokerExchanges
    return originPolicyFromBrokerExchanges(
      this.session.db
        .selectDistinct({ origin: x.origin })
        .from(x)
        .where(eq(x.runId, runId))
        .limit(2)
        .all().length < 2
        ? []
        : this.listRunBrokerOriginRows(runId),
    )
  }
}

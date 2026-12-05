/**
 * Findings repository, layer 1 of the class chain behind `FindingsRepository` (`./findings.ts`):
 * session + tenant guard, assignment evidence/artifacts, broker exchange reads (FTS5 search), and
 * protected-exchange discovery for retention pruning.
 */
import { randomUUID } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'
import { and, desc, eq, inArray, sql } from 'drizzle-orm'
import type { EndpointSource } from '../../../domain.ts'
import { normalizeEndpointTemplate } from '../../core/dedup/finding-fingerprint.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import * as tables from '../schema.ts'
import {
  evidenceTitle,
  type Assignment,
  type BrokerExchange,
  type DbSession,
  type PruneExchangesOptions,
  type Run,
} from '../store-session.ts'

export type FactFilter = {
  includeTainted?: boolean
  origin?: string
  kind?: string
  query?: string
}

export type EndpointFilter = {
  origin?: string
  method?: string
  source?: EndpointSource
  untestedClass?: string
  minRiskScore?: number
  maxCoveragePct?: number
}

/** C7 keyset walker: re-query `page(lastRow)` until a short page — yields EVERY row with O(pageSize) memory, zero truncation. */
export function* keysetWalk<T>(
  pageSize: number,
  page: (after: T | undefined) => T[],
): Generator<T, void, undefined> {
  for (let rows = page(undefined); ; rows = page(rows[rows.length - 1])) {
    yield* rows
    if (rows.length < pageSize) return
  }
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

export function addNonEmptyString(out: Set<string>, value: unknown): void {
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

function parseJsonAndCollectExchangeIds(
  raw: unknown,
  out: Set<string>,
  topLevelArray = false,
): void {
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
    const findingRows = client
      .prepare('SELECT finding FROM findings WHERE run_id = ?')
      .all(runId) as Array<{ finding: string | null }>
    for (const row of findingRows) {
      parseJsonAndCollectExchangeIds(row.finding, protectedIds)
    }
  } catch {
    // Table unavailable on minimal schema.
  }

  // 2. Replay specs (proof_receipt single-hop + compositeReceipt hops/edges/terminal/control exchanges, spec, diff).
  try {
    const specRows = client
      .prepare(
        'SELECT spec, proof_receipt, last_verification_diff FROM replay_specs WHERE run_id = ?',
      )
      .all(runId) as Array<{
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
      const specRows = client
        .prepare('SELECT spec FROM replay_specs WHERE run_id = ?')
        .all(runId) as Array<{ spec: string | null }>
      for (const row of specRows) {
        parseJsonAndCollectExchangeIds(row.spec, protectedIds)
      }
    } catch {
      // Table unavailable on minimal schema.
    }
  }

  // 3. Retest runs (cited exchange_ids).
  try {
    const retestRows = client
      .prepare('SELECT exchange_ids FROM retest_runs WHERE run_id = ?')
      .all(runId) as Array<{ exchange_ids: string | null }>
    for (const row of retestRows) {
      parseJsonAndCollectExchangeIds(row.exchange_ids, protectedIds, true)
    }
  } catch {
    // Table unavailable on minimal schema.
  }

  // 4. Facts (exchange_ids column + nested exchangeId/exchangeIds in fact data JSON).
  try {
    const factRows = client
      .prepare('SELECT exchange_ids, data FROM facts WHERE run_id = ?')
      .all(runId) as Array<{ exchange_ids: string | null; data: string | null }>
    for (const row of factRows) {
      parseJsonAndCollectExchangeIds(row.exchange_ids, protectedIds, true)
      parseJsonAndCollectExchangeIds(row.data, protectedIds)
    }
  } catch {
    // Table unavailable on minimal schema.
  }

  // 5. Surfaced second-order canaries citing a broker exchange.
  try {
    const canaryRows = client
      .prepare(
        'SELECT surfaced_exchange_id FROM second_order_canaries WHERE run_id = ? AND surfaced_exchange_id IS NOT NULL',
      )
      .all(runId) as Array<{ surfaced_exchange_id: string | null }>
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

  protected rememberRouteStatus(
    runId: string,
    origin: string,
    method: string,
    pathAndQuery: string,
    status: number,
  ): void {
    const key = `${runId}\0${origin.trim()}\0${method.trim().toUpperCase()}\0${normalizeEndpointTemplate(pathAndQuery.split('?')[0] || '/', { preserveCase: true })}`
    const prev = this.recentRouteNon404.get(key)
    if (prev !== undefined) this.recentRouteNon404.delete(key)
    else if (this.recentRouteNon404.size >= 4096)
      this.recentRouteNon404.delete(this.recentRouteNon404.keys().next().value!)
    this.recentRouteNon404.set(key, Boolean(prev) || status !== 404)
  }

  protected assertTenantRun(runId: string): void {
    if (this.session.tenantId) {
      this.session.requireRun(runId)
    }
  }

  // --- Evidence & Artifacts ---

  assignmentEvidence(assignmentId: string, operationId: string) {
    return this.session.db
      .select()
      .from(tables.evidence)
      .where(
        and(
          eq(tables.evidence.assignmentId, assignmentId),
          eq(tables.evidence.operationId, operationId),
        ),
      )
      .get()
  }

  assignmentObservation(assignmentId: string) {
    return this.session.db
      .select()
      .from(tables.evidence)
      .where(
        and(
          eq(tables.evidence.assignmentId, assignmentId),
          eq(tables.evidence.kind, 'observation'),
        ),
      )
      .orderBy(desc(tables.evidence.scopeRevision), desc(tables.evidence.createdAt))
      .limit(1)
      .get()
  }

  brokerOrigins(assignment: Assignment) {
    this.session.flushNow()
    const exchangeRows = this.session.db
      .select({
        origin: tables.brokerExchanges.origin,
        finalOrigin: tables.brokerExchanges.finalOrigin,
        redirectOrigins: tables.brokerExchanges.redirectOrigins,
      })
      .from(tables.brokerExchanges)
      .where(eq(tables.brokerExchanges.assignmentId, assignment.id))
      .all()
    const origins = new Set<string>(assignment.sourceOrigins)
    for (const ex of exchangeRows) {
      origins.add(ex.origin)
      origins.add(ex.finalOrigin)
      for (const hop of ex.redirectOrigins) origins.add(hop)
    }
    const evs = this.session.db
      .select({ kind: tables.events.kind, detail: tables.events.detail })
      .from(tables.events)
      .where(
        and(
          eq(tables.events.runId, assignment.runId),
          inArray(tables.events.kind, ['broker.allowed', 'evidence.reused']),
          sql`json_extract(${tables.events.detail}, '$.assignmentId') = ${assignment.id}`,
        ),
      )
      .all()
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
    const item = this.session.db
      .select()
      .from(tables.evidence)
      .where(and(eq(tables.evidence.id, artifactId), eq(tables.evidence.runId, runId)))
      .get()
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
    return this.session.db
      .insert(tables.evidence)
      .values({
        id,
        runId: run.id,
        assignmentId: assignment.id,
        scopeRevision: run.scopeRevision,
        goalRevision: assignment.goalRevision,
        title: redact(title, secrets),
        kind,
        operationId,
        createdAt: Date.now(),
      })
      .returning()
      .get()
  }

  getExchange(runId: string, exchangeId: string): BrokerExchange & { body: string } {
    this.session.flushNow()
    this.session.requireRun(runId)
    const row = this.session.db
      .select()
      .from(tables.brokerExchanges)
      .where(
        and(eq(tables.brokerExchanges.runId, runId), eq(tables.brokerExchanges.id, exchangeId)),
      )
      .get()
    if (!row) throw new Error('Broker exchange not found.')
    let body = row.bodyPreview
    if (row.bodyArtifactId) {
      try {
        body = this.session.readBlob(row.bodyArtifactId, runId)
      } catch {
        body = row.bodyPreview
      }
    }
    return { ...row, body }
  }

  searchExchanges(
    runId: string,
    query: string,
    opts: {
      approvedOrigins?: ReadonlySet<string>
      origin?: string
      limit?: number
    } = {},
  ): BrokerExchange[] {
    this.session.flushNow()
    this.session.requireRun(runId)
    const limit = Math.min(Math.max(1, opts.limit ?? 30), 100)
    const q = query.trim()
    let rows: BrokerExchange[]
    if (!q) {
      rows = this.session.db
        .select()
        .from(tables.brokerExchanges)
        .where(
          opts.origin
            ? and(
                eq(tables.brokerExchanges.runId, runId),
                eq(tables.brokerExchanges.origin, opts.origin),
              )
            : eq(tables.brokerExchanges.runId, runId),
        )
        .orderBy(desc(tables.brokerExchanges.createdAt))
        .limit(limit * 2)
        .all()
    } else if (this.session.ftsAvailable && q.length >= 3) {
      const escaped = '"' + q.replaceAll('"', '""') + '"'
      const ids = this.session.client
        .prepare(
          `SELECT exchange_id FROM broker_exchanges_fts WHERE run_id = ? AND broker_exchanges_fts MATCH ? LIMIT ?`,
        )
        .all(runId, escaped, limit * 3) as Array<{ exchange_id: string }>
      const matchIds = ids.map(r => r.exchange_id)
      rows = matchIds.length
        ? this.session.db
            .select()
            .from(tables.brokerExchanges)
            .where(
              and(
                eq(tables.brokerExchanges.runId, runId),
                inArray(tables.brokerExchanges.id, matchIds),
              ),
            )
            .orderBy(desc(tables.brokerExchanges.createdAt))
            .all()
        : []
    } else {
      const likePattern = `%${q.toLowerCase()}%`
      rows = this.session.db
        .select()
        .from(tables.brokerExchanges)
        .where(
          and(
            eq(tables.brokerExchanges.runId, runId),
            sql`(lower(${tables.brokerExchanges.pathAndQuery}) LIKE ${likePattern} OR lower(${tables.brokerExchanges.bodyPreview}) LIKE ${likePattern} OR lower(${tables.brokerExchanges.respHeaders}) LIKE ${likePattern})`,
          ),
        )
        .orderBy(desc(tables.brokerExchanges.createdAt))
        .limit(limit * 2)
        .all()
    }
    return rows
      .filter(ex => {
        if (opts.origin && ex.origin !== opts.origin) return false
        if (opts.approvedOrigins) {
          const origins = [ex.origin, ex.finalOrigin, ...ex.redirectOrigins]
          if (origins.some(o => !opts.approvedOrigins!.has(o))) return false
        }
        return true
      })
      .slice(0, limit)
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
}

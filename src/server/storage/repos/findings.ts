/**
 * Domain repository for findings, evidence/artifacts, facts, graph edges, coverage entries,
 * replay specs, retest runs, SAST runs, surface probes, patch proposals, broker exchanges
 * (plus FTS5 search, retention pruning, storage footprint), endpoints/params/API dependencies,
 * resource samples, second-order canaries, lab telemetry, and benchmark runs.
 *
 * `FindingsRepository` is the most-derived class of a single-inheritance chain split by aggregate:
 * `findings-queries.ts` -> `findings-retention.ts` -> `findings-mutations.ts` -> `findings-upsert.ts` ->
 * `findings-remediation.ts` -> `findings-inventory.ts` -> this module,
 * which keeps exchange recording, retention `prune`, fact/endpoint pagination, coverage upserts
 * (`RECORD_COVERAGE_CONTRACT`), resource tracking, and secondary composite receipt preservation.
 * Free-function sub-modules hold the bodies of chain-finding upserts (`findings-chain-upsert.ts`),
 * endpoint inventory writes (`findings-endpoints.ts`), and receipt merging
 * (`findings-secondary-receipts.ts`); they reach the facade only through `FindingsFacadeHost`.
 *
 * Strictly depends only on `store-session.ts` and `resource-harvest.ts` (never imports
 * `store.ts`, `store-projects.ts`, or `store-runs.ts`).
 */
import { createHash, randomUUID } from 'node:crypto'
import { and, asc, desc, eq, sql, type SQL } from 'drizzle-orm'
import type { EndpointSource, Finding, OwaspCategory } from '../../../domain.ts'
import type { FindingProvenance } from '../../../report-summary.ts'
import {
  classifyCompositeChainOverlap, compositeChainOriginsEquivalent, compositeChainRichnessScore,
  extractCompositeChainDedupSignature, extractRowCompositeSignature, isGenericSharedAuthOrUtilityEndpoint,
  matchSubstantialUpstreamCompositeOverlap, sortChainDuplicateRows,
  type CompositeChainDedupSignature, type OriginPolicy,
} from '../../core/dedup/composite-chain-dedup.ts'
import { isTerminalRunStatus } from '../../run-status.ts'
import {
  RECORD_COVERAGE_CONTRACT, appendCoverageEvidenceMetadata, categoryToOwaspCoverageCategory,
  extractCoverageEvidenceMetadata, mergeRouteCoverageStatuses, normalizeOriginForCoverage,
  normalizeRouteForCoverage, validateRecordCoverageContractInput,
} from '../../coverage-category.ts'
import {
  operatorSeverityOverrides, operatorTriageStatuses, type FindingQueryFilter,
  type OperatorSeverityOverride, type OperatorTriage, type OperatorTriageStatus, type RunFindingRollup,
  type TriagedFinding,
} from '../../core/dedup/finding-codec.ts'
import { normalizeEndpointTemplate } from '../../core/dedup/finding-fingerprint.ts'
import { redact, redactHeaders, type NamedSecret, type SecretMatch } from '../../redact.ts'
import {
  collectionPathFor, extractResourceRefsFromExchange, type ExtractedResourceRef,
  type ResourceHarvestExchange,
} from '../../resource-harvest.ts'
import * as tables from '../schema.ts'
import {
  DEFAULT_EXCHANGE_RETENTION_DAYS, InvariantError, capUtf8Bytes, resolvePageLimit,
  resolvePageOffset, sanitizeSecretMatches, type BrokerExchange, type CoverageEntry,
  type DbSession, type EndpointRow, type Fact, type FindingProvenanceOptions, type PruneOptions, type PruneResult,
  type Run,
} from '../store-session.ts'
import { type FactFilter, keysetWalk, type EndpointFilter } from './findings-queries.ts'
import { type SecondaryReceiptSource, isConfirmedFloorFinding } from './findings-mutations.ts'
import { FindingsInventoryRepository } from './findings-inventory.ts'
import { upsertChainFindingWith } from './findings-chain-upsert.ts'
import {
  inspectCoverageExchanges, noteEndpointProbeWith, updateEndpointCoverageWith, upsertEndpointWith,
  type CoverageExchangeEvidence, type NoteEndpointProbeInput, type UpsertEndpointInput,
} from './findings-endpoints.ts'
import type { FindingsFacadeHost } from './findings-host.ts'
import { preserveSecondaryCompositeReceipts } from './findings-secondary-receipts.ts'
export { listProtectedExchangeIdsForRun, type PruneExchangesWithProtectionOptions } from './findings-queries.ts'
export { isConfirmedFloorFinding } from './findings-mutations.ts'
export {
  patchProposalReviewStatuses, type PatchProposalReviewInput, type PatchProposalReviewStatus, type TriageFindingInput,
} from './findings-remediation.ts'

export {
  classifyCompositeChainOverlap, compositeChainOriginsEquivalent, compositeChainRichnessScore, extractCompositeChainDedupSignature,
  extractRowCompositeSignature, isGenericSharedAuthOrUtilityEndpoint, matchSubstantialUpstreamCompositeOverlap, sortChainDuplicateRows,
  type CompositeChainDedupSignature,
}

export { operatorTriageStatuses, operatorSeverityOverrides, type OperatorTriageStatus, type OperatorSeverityOverride, type OperatorTriage, type TriagedFinding, type FindingQueryFilter, type RunFindingRollup }

const MAX_SECONDARY_COMPOSITE_RECEIPTS = 8

/** Derive replay/retest envelope trust strictly from confirmed floor rows (never pending proposals). */
export function floorEnvelopeTrustForFinding(
  row: {
    provenance?: FindingProvenance | null
    status?: Finding['status'] | null
    finding?: Pick<Finding, 'status'> | null
  } | null | undefined,
): 'host_persisted' | 'untrusted' {
  return isConfirmedFloorFinding(row) ? 'host_persisted' : 'untrusted'
}

export class FindingsRepository extends FindingsInventoryRepository {
  // --- Broker Exchanges & FTS5 Search ---

  recordExchange(input: {
    runId: string
    assignmentId: string
    scopeRevision: number
    origin: string
    finalOrigin: string
    redirectOrigins: string[]
    method: string
    pathAndQuery: string
    personaHandle?: string | null
    status: number
    mediaType: string
    reqHeaders: Record<string, string>
    respHeaders: Record<string, string>
    body: string
    durationMs: number
    secrets?: readonly NamedSecret[]
    /** Redacted structural evidence captured pre-scrub by the broker. Fingerprints only. */
    secretMatches?: readonly SecretMatch[]; credentialFingerprint?: string | null // C10 alias-invariant principal fingerprint (broker `principalCredentialFingerprint`)
  }): BrokerExchange {
    this.assertTenantRun(input.runId)
    const secrets = input.secrets ?? []
    const cleanBody = redact(input.body, secrets)
    const cleanPath = redact(input.pathAndQuery, secrets)
    const cleanReqHeaders = redactHeaders(input.reqHeaders, secrets)
    const cleanRespHeaders = redactHeaders(input.respHeaders, secrets)
    const bodyPreview = cleanBody.slice(0, 8192)
    let bodyArtifactId: string | null = null
    let bodySha256: string
    if (cleanBody.length > 0) {
      // Hot path: write the content-addressed body without an fsync. WAL + the explicit flush
      // boundaries (snapshot/close/report) provide the same crash guarantee as `synchronous=NORMAL`.
      const blob = this.session.writeBlob(cleanBody, secrets, input.runId, false)
      bodyArtifactId = blob.id
      bodySha256 = blob.sha256
    } else {
      bodySha256 = createHash('sha256').update('').digest('hex')
    }

    const row: BrokerExchange = {
      id: randomUUID(),
      runId: input.runId,
      assignmentId: input.assignmentId,
      scopeRevision: input.scopeRevision,
      origin: input.origin,
      finalOrigin: input.finalOrigin,
      redirectOrigins: [...new Set([input.origin, input.finalOrigin, ...input.redirectOrigins])],
      method: input.method.toUpperCase(),
      pathAndQuery: cleanPath,
      personaHandle: input.personaHandle ?? null,
      status: input.status,
      mediaType: input.mediaType || 'application/octet-stream',
      reqHeaders: cleanReqHeaders,
      respHeaders: cleanRespHeaders,
      bodyPreview,
      bodyArtifactId, reqBodyArtifactId: null, credentialFingerprint: input.credentialFingerprint?.trim() || null,
      bodySha256,
      secretMatches: sanitizeSecretMatches(input.secretMatches, secrets),
      durationMs: Math.max(0, Math.round(input.durationMs)),
      createdAt: Date.now(),
    }

    this.session.enqueueExchange({
      row,
      ftsBody: this.session.ftsMode === 'off'
        ? null
        : capUtf8Bytes(this.session.ftsMode === 'full' ? cleanBody : bodyPreview, this.session.ftsMaxBodyBytes),
      eventMessage: `${row.method} ${row.origin}${row.pathAndQuery.slice(0, 80)} → ${row.status}`,
      eventDetail: {
        exchangeId: row.id,
        assignmentId: row.assignmentId,
        origin: row.origin,
        finalOrigin: row.finalOrigin,
        status: row.status,
        personaHandle: row.personaHandle,
      },
    })
    this.rememberRouteStatus(row.runId, row.origin, row.method, input.pathAndQuery, row.status)
    return row
  }

  /** C7: newest exchanges whose REQUEST side (path+query / request headers) carries `token`, over the WHOLE run; origin approval is SQL-pushed so `limit` never truncates matches; same-ms ties break on rowid DESC (insertion order) so newest-first is deterministic. */
  findExchangesWithRequestCarrier(runId: string, token: string, opts: { approvedOrigins?: ReadonlySet<string>; limit?: number } = {}): BrokerExchange[] {
    this.session.flushNow(); this.session.requireRun(runId)
    const t = tables.brokerExchanges, approved = opts.approvedOrigins ? [...opts.approvedOrigins] : undefined
    if (!token || approved?.length === 0) return []
    const inApproved = approved && sql.join(approved.map(o => sql`${o}`), sql`, `)
    return this.session.db.select().from(t).where(and(eq(t.runId, runId), sql`(instr(${t.pathAndQuery}, ${token}) > 0 OR instr(${t.reqHeaders}, ${token}) > 0)`,
      inApproved && sql`${t.origin} IN (${inApproved}) AND ${t.finalOrigin} IN (${inApproved}) AND NOT EXISTS (
        SELECT 1 FROM json_each(${t.redirectOrigins}) WHERE json_each.value NOT IN (${inApproved}))`,
    )).orderBy(desc(t.createdAt), sql`${t}.rowid DESC`).limit(resolvePageLimit(opts.limit, 10)).all()
  }

  /**
   * Apply per-run exchange retention (`retentionDays`, default 14) across the workspace, or one
   * run. Skips actively running runs by default so a live scan keeps its verification evidence,
   * and emits a single aggregated `retention.pruned` note with counts.
   */
  prune(options: PruneOptions = {}): PruneResult {
    this.session.flushNow()
    const retentionDays = options.retentionDays ?? DEFAULT_EXCHANGE_RETENTION_DAYS
    const keepLatest = Math.max(0, Math.trunc(options.keepLatest ?? 0))
    const now = options.now ?? Date.now()
    const result: PruneResult = {
      runs: 0, exchanges: 0, ftsRows: 0, blobs: 0, blobBytes: 0, batches: 0,
      retentionDays, keepLatest, perRun: [],
    }
    if (!(retentionDays > 0)) return result
    let runIds: string[]
    if (options.runId) {
      runIds = [this.session.requireRun(options.runId).id]
    } else if (this.session.tenantId) {
      const rows = this.session.client.prepare(
        `SELECT r.id, r.status FROM runs r
         LEFT JOIN projects p ON p.id = r.project_id
         WHERE r.workspace_id = ?
           AND COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') = ?`,
      ).all(this.session.workspace.id, this.session.tenantId) as Array<{ id: string; status: string }>
      runIds = rows
        .filter(row => !(options.skipActiveRuns ?? true) || isTerminalRunStatus(row.status))
        .map(row => row.id)
    } else {
      const rows = this.session.client.prepare(
        'SELECT id, status FROM runs WHERE workspace_id = ?',
      ).all(this.session.workspace.id) as Array<{ id: string; status: string }>
      runIds = rows
        .filter(row => !(options.skipActiveRuns ?? true) || isTerminalRunStatus(row.status))
        .map(row => row.id)
    }
    for (const runId of runIds) {
      const pruned = this.pruneExchangeRows({
        runId,
        olderThanMs: retentionDays * 24 * 60 * 60_000,
        keepLatest,
        ...(options.batchSize !== undefined ? { batchSize: options.batchSize } : {}),
        now,
        emitEvent: false,
      })
      if (pruned.exchanges === 0) continue
      result.runs += 1
      result.exchanges += pruned.exchanges
      result.ftsRows += pruned.ftsRows
      result.blobs += pruned.blobs
      result.blobBytes += pruned.blobBytes
      result.batches += pruned.batches
      result.perRun.push({
        runId, exchanges: pruned.exchanges, ftsRows: pruned.ftsRows, blobs: pruned.blobs, blobBytes: pruned.blobBytes,
      })
    }
    if (result.exchanges > 0) {
      this.session.event(options.runId ?? null, 'retention.pruned',
        `Pruned ${result.exchanges} exchange row(s) across ${result.runs} run(s) `
        + `(retention ${retentionDays}d, keepLatest ${keepLatest}).`, {
          scope: options.runId ? 'run' : 'workspace',
          retentionDays,
          keepLatest,
          runs: result.runs,
          exchanges: result.exchanges,
          ftsRows: result.ftsRows,
          blobs: result.blobs,
          blobBytes: result.blobBytes,
          batches: result.batches,
          perRun: result.perRun.slice(0, 20),
        })
    }
    return result
  }

  /** One UI/RPC page of facts. Implicit 100-row default is DEPRECATED for internal callers (silent truncation): pass `limit` or use `iterateFacts`. */
  listFacts(runId: string, opts: FactFilter & { limit?: number; offset?: number } = {}): Fact[] {
    return this.session.db.select().from(tables.facts).where(and(...this.factConditions(runId, opts)))
      .orderBy(desc(tables.facts.createdAt), asc(tables.facts.id))
      .limit(resolvePageLimit(opts.limit, 100)).offset(resolvePageOffset(opts.offset)).all()
  }

  /** C7: keyset walk over EVERY fact matching `opts` in `listFacts` order (createdAt desc, id asc); O(pageSize) memory. */
  iterateFacts(runId: string, opts: FactFilter & { pageSize?: number } = {}): Generator<Fact, void, undefined> {
    const t = tables.facts, conditions = this.factConditions(runId, opts), pageSize = resolvePageLimit(opts.pageSize, 500)
    return keysetWalk<Fact>(pageSize, after => this.session.db.select().from(t)
      .where(and(...conditions, after ? sql`(-${t.createdAt}, ${t.id}) > (${-after.createdAt}, ${after.id})` : undefined))
      .orderBy(desc(t.createdAt), asc(t.id)).limit(pageSize).all())
  }

  static inspectCoverageExchangeEvidence(
    db: DbSession['db'],
    runId: string,
    origins: string | readonly string[],
    candidateExchangeIds?: readonly string[],
    assignmentId?: string,
  ): CoverageExchangeEvidence {
    return inspectCoverageExchanges(db, runId, origins, candidateExchangeIds, assignmentId)
  }

  upsertCoverageEntry(run: Run, assignmentId: string, input: {
    origin: string
    category: OwaspCategory
    status: CoverageEntry['status']
    summary: string
    enforcingControl?: string | null
    proofGapReason?: string | null
    linkedFindingId?: string | null
    route?: string | null
    branchKey?: string | null
    exchangeIds?: readonly string[]
  }): CoverageEntry {
    this.assertTenantRun(run.id)
    const cleanControl = input.enforcingControl?.trim() ? redact(input.enforcingControl.trim().slice(0, 600)) : null
    const cleanGapReason = input.proofGapReason?.trim() ? redact(input.proofGapReason.trim().slice(0, 600)) : null
    const linkedFindingId = input.linkedFindingId?.trim() || null
    const cleanSummaryBase = redact(input.summary.slice(0, 600))
    const targetOrigin = normalizeOriginForCoverage(input.origin)

    const contractCheck = validateRecordCoverageContractInput(input, { allowImplicitLinkedFinding: true })
    if (!contractCheck.ok) {
      throw new InvariantError(contractCheck.code, contractCheck.error)
    }
    const statusRule = RECORD_COVERAGE_CONTRACT[input.status]
    const candidateExchangeIds = contractCheck.candidateExchangeIds

    const requiresExchangeEvidence = statusRule.requiresVerifiedExchange
    if (requiresExchangeEvidence || candidateExchangeIds.length > 0) {
      // Flush queued broker exchanges so newly recorded run exchanges are visible before verification.
      this.session.flushNow()
    }

    const exchangeEvidence = candidateExchangeIds.length > 0
      ? FindingsRepository.inspectCoverageExchangeEvidence(this.session.db, run.id, targetOrigin, candidateExchangeIds)
      : { verifiedExchangeIds: [], inferredRouteFromExchange: null, distinctPersonas: [], distinctExchanges: 0, statuses: [], allDenial403Or404: false }
    const verifiedExchangeIds = exchangeEvidence.verifiedExchangeIds
    const inferredRouteFromExchange = exchangeEvidence.inferredRouteFromExchange

    if (requiresExchangeEvidence && verifiedExchangeIds.length === 0) {
      const reason = `Coverage status "${input.status}" rejected: none of the supplied exchangeIds (${candidateExchangeIds.slice(0, 5).join(', ')}) belong to run ${run.id} for origin ${input.origin}.`
      throw new InvariantError('COVERAGE_EVIDENCE_REQUIRED', reason)
    }

    const cleanRoute = input.route?.trim()
      ? normalizeRouteForCoverage(redact(input.route.trim().slice(0, 200)))
      : (inferredRouteFromExchange ? normalizeRouteForCoverage(inferredRouteFromExchange) : null)
    const cleanBranchKey = input.branchKey?.trim() ? redact(input.branchKey.trim().slice(0, 160)) : null

    const isFindingSupersededOrDismissed = (row: {
      supersededByFindingId: string | null
      finding: Finding
    }): boolean => {
      if (row.supersededByFindingId || row.finding.supersededByFindingId) return true
      if (row.finding.status === 'dismissed') return true
      const triageStatus = (row.finding as Finding & { operatorTriage?: { status?: string } }).operatorTriage?.status
      if (triageStatus === 'false_positive') return true
      return false
    }

    return this.session.transaction(() => {
      const now = Date.now()
      const existing = this.session.db.select().from(tables.coverageEntries).where(and(
        eq(tables.coverageEntries.runId, run.id),
        eq(tables.coverageEntries.goalRevision, run.goalRevision),
        eq(tables.coverageEntries.origin, input.origin),
        eq(tables.coverageEntries.category, input.category),
      )).get()

      const runFindings = this.session.db.select({
        id: tables.findings.id,
        supersededByFindingId: tables.findings.supersededByFindingId,
        finding: tables.findings.finding,
      })
        .from(tables.findings)
        .where(and(
          eq(tables.findings.runId, run.id),
          eq(tables.findings.goalRevision, run.goalRevision),
        ))
        .all()

      const activeConfirmedForCell = runFindings.find(row =>
        !isFindingSupersededOrDismissed(row)
        && row.finding.status === 'confirmed'
        && normalizeOriginForCoverage(row.finding.origin) === targetOrigin
        && categoryToOwaspCoverageCategory(row.finding.category) === input.category,
      )

      const existingMeta = existing ? extractCoverageEvidenceMetadata(existing) : null
      const mergedRoutes = [...new Set([
        ...(existingMeta?.routes ?? []),
        ...(cleanRoute ? [cleanRoute] : []),
      ])]
      const mergedExchangeIds = [...new Set([
        ...(existingMeta?.exchangeIds ?? []),
        ...verifiedExchangeIds,
      ])]
      const mergedBranchKey = cleanBranchKey ?? existingMeta?.branchKey ?? null

      let effectiveStatus: CoverageEntry['status'] = input.status
      let effectiveLinkedFindingId: string | null = linkedFindingId
      let effectiveSummaryBase = cleanSummaryBase
      let allowDemotionFromReported = false
      let blockDemotion = false

      if (input.status !== 'reported') {
        let preservedFindingId: string | null = null

        if (existing?.status === 'reported') {
          if (existing.linkedFindingId) {
            const linkedRow = runFindings.find(r => r.id === existing.linkedFindingId)
              ?? this.session.db.select({ id: tables.findings.id, supersededByFindingId: tables.findings.supersededByFindingId, finding: tables.findings.finding })
                .from(tables.findings)
                .where(and(eq(tables.findings.runId, run.id), eq(tables.findings.id, existing.linkedFindingId)))
                .get()
            const linkedDemotable = linkedRow ? isFindingSupersededOrDismissed(linkedRow) : false
            if (linkedDemotable) {
              allowDemotionFromReported = true
            } else {
              blockDemotion = true
              preservedFindingId = existing.linkedFindingId
            }
          } else {
            // A reported cell with no linked finding id cannot prove its finding was superseded/dismissed.
            blockDemotion = true
          }
        }

        if (!blockDemotion && activeConfirmedForCell) {
          blockDemotion = true
          preservedFindingId = activeConfirmedForCell.id
        }

        if (blockDemotion) {
          effectiveStatus = 'reported'
          effectiveLinkedFindingId = preservedFindingId ?? existing?.linkedFindingId ?? null
          if (existing?.status === 'reported') {
            effectiveSummaryBase = existing.summary
          } else if (activeConfirmedForCell) {
            effectiveSummaryBase = redact(`Confirmed finding active: ${activeConfirmedForCell.finding.title}`.slice(0, 600))
          }
        } else {
          effectiveLinkedFindingId = null
        }
      } else {
        effectiveLinkedFindingId = linkedFindingId ?? existing?.linkedFindingId ?? activeConfirmedForCell?.id ?? null
      }

      const routeMerge = mergeRouteCoverageStatuses({
        existingStatus: existing?.status ?? null,
        existingRoutes: existingMeta?.routes ?? [],
        existingRouteStatuses: existingMeta?.routeStatuses ?? {},
        incomingRoute: cleanRoute,
        incomingStatus: input.status,
        allowDemotionFromReported,
      })

      if (!blockDemotion && input.status !== 'reported') {
        effectiveStatus = routeMerge.derivedStatus
        if (routeMerge.preservedExistingGap && existing) {
          effectiveSummaryBase = existing.summary
        }
      }

      const finalSummary = appendCoverageEvidenceMetadata(effectiveSummaryBase, {
        routes: mergedRoutes,
        routeStatuses: routeMerge.routeStatuses,
        branchKey: mergedBranchKey,
        exchangeIds: mergedExchangeIds,
      })

      if (existing) {
        return this.session.db.update(tables.coverageEntries).set({
          scopeRevision: run.scopeRevision,
          status: effectiveStatus,
          summary: finalSummary,
          enforcingControl: effectiveStatus === 'ruled_out'
            ? (cleanControl ?? existing.enforcingControl)
            : (effectiveStatus === 'reported' ? existing.enforcingControl : cleanControl),
          proofGapReason: effectiveStatus === 'needs_follow_up'
            ? (routeMerge.preservedExistingGap ? (existing.proofGapReason ?? cleanGapReason) : (cleanGapReason ?? existing.proofGapReason))
            : (effectiveStatus === 'reported' ? existing.proofGapReason : cleanGapReason),
          linkedFindingId: effectiveStatus === 'reported' ? effectiveLinkedFindingId : null,
          assignmentId: (effectiveStatus === 'reported' && input.status !== 'reported') || routeMerge.preservedExistingGap
            ? existing.assignmentId
            : assignmentId,
          updatedAt: now,
        }).where(eq(tables.coverageEntries.id, existing.id)).returning().get()!
      }
      return this.session.db.insert(tables.coverageEntries).values({
        id: randomUUID(),
        runId: run.id,
        scopeRevision: run.scopeRevision,
        goalRevision: run.goalRevision,
        origin: input.origin,
        category: input.category,
        status: effectiveStatus,
        summary: finalSummary,
        enforcingControl: effectiveStatus === 'ruled_out' ? cleanControl : null,
        proofGapReason: effectiveStatus === 'needs_follow_up' ? cleanGapReason : (cleanGapReason ?? null),
        linkedFindingId: effectiveStatus === 'reported' ? effectiveLinkedFindingId : null,
        assignmentId,
        updatedAt: now,
      }).returning().get()
    }, { behavior: 'immediate' })
  }

  upsertChainFinding(
    run: Run,
    assetId: string,
    finding: Finding,
    replaySpecId: string,
    sourceOrigins: string[],
    options: FindingProvenanceOptions & { originPolicy?: OriginPolicy } = {},
  ) {
    return upsertChainFindingWith(this.host, run, assetId, finding, replaySpecId, sourceOrigins, options)
  }

  // --- v4 Application State Graph, Second-Order Canaries, Lab Telemetry & Benchmarks ---

  upsertEndpoint(input: UpsertEndpointInput): EndpointRow {
    return upsertEndpointWith(this.host, input)
  }

  /** One UI/RPC page of endpoints. Implicit 500-row default is DEPRECATED for internal callers (silent truncation): pass `limit` or use `iterateEndpoints`. */
  listEndpoints(runId: string, filter?: EndpointFilter & { orderBy?: 'risk' | 'coverage' | 'updated'; limit?: number; offset?: number }): EndpointRow[] {
    const conditions = this.endpointConditions(runId, filter)
    const orderBy = filter?.orderBy ?? 'risk'
    const order = orderBy === 'coverage'
      ? [sql`coalesce(${tables.endpoints.coveragePct}, -1) asc`, desc(tables.endpoints.riskScore), asc(tables.endpoints.id)]
      : orderBy === 'updated'
        ? [desc(tables.endpoints.updatedAt), asc(tables.endpoints.id)]
        : [desc(tables.endpoints.riskScore), sql`coalesce(${tables.endpoints.coveragePct}, 0) asc`, asc(tables.endpoints.id)]
    return this.session.db.select().from(tables.endpoints).where(and(...conditions))
      .orderBy(...order).limit(resolvePageLimit(filter?.limit, 500)).offset(resolvePageOffset(filter?.offset)).all()
  }

  /** C7: keyset walk over EVERY endpoint in `listEndpoints` risk order; O(pageSize) memory. Keys re-read per page: collect ids first if mutating risk/coverage mid-walk. */
  iterateEndpoints(runId: string, filter: EndpointFilter & { pageSize?: number } = {}): Generator<EndpointRow, void, undefined> {
    const t = tables.endpoints, conditions = this.endpointConditions(runId, filter), pageSize = resolvePageLimit(filter.pageSize, 500)
    return keysetWalk<EndpointRow>(pageSize, after => this.session.db.select().from(t).where(and(...conditions, after
      ? sql`(-${t.riskScore}, coalesce(${t.coveragePct}, 0), ${t.id}) > (${-after.riskScore}, ${after.coveragePct ?? 0}, ${after.id})`
      : undefined)).orderBy(desc(t.riskScore), sql`coalesce(${t.coveragePct}, 0) asc`, asc(t.id)).limit(pageSize).all())
  }

  private endpointConditions(runId: string, filter: EndpointFilter = {}): SQL[] {
    this.assertTenantRun(runId)
    const conditions = [eq(tables.endpoints.runId, runId)]
    if (filter?.origin) conditions.push(eq(tables.endpoints.origin, filter.origin))
    if (filter?.method) conditions.push(eq(tables.endpoints.method, filter.method.trim().toUpperCase()))
    if (filter?.source) conditions.push(eq(tables.endpoints.source, filter.source))
    if (filter?.untestedClass) {
      conditions.push(sql`NOT EXISTS (
        SELECT 1 FROM json_each(${tables.endpoints.testedClasses}) WHERE json_each.value = ${filter.untestedClass}
      )`)
    }
    if (filter?.minRiskScore !== undefined) {
      conditions.push(sql`${tables.endpoints.riskScore} >= ${filter.minRiskScore}`)
    }
    if (filter?.maxCoveragePct !== undefined) {
      conditions.push(sql`coalesce(${tables.endpoints.coveragePct}, 0) <= ${filter.maxCoveragePct}`)
    }
    return conditions
  }

  updateEndpointCoverage(endpointId: string, coveragePct: number | null, testedClasses?: readonly string[]): EndpointRow {
    return updateEndpointCoverageWith(this.host, endpointId, coveragePct, testedClasses)
  }

  /**
   * Persist harvested samples plus producer -> consumer `api_dependencies` edges for one exchange.
   * Called from Phase-0 HTTP recon, `crawlStateGraph` and worker exchanges (including unauth).
   */
  trackExchangeResources(input: {
    runId: string
    scopeRevision?: number
    exchange: ResourceHarvestExchange
    source?: EndpointSource
  }): ExtractedResourceRef[] {
    const ex = input.exchange
    const refs = extractResourceRefsFromExchange(ex)
    if (!refs.length) return []
    const ownerPersona = ex.personaHandle?.trim() || 'anonymous'
    const source = input.source ?? 'surface_probe'
    const origin = ex.origin
    const producerPath = normalizeEndpointTemplate(ex.pathAndQuery.split('?')[0] || '/')
    let producerEp: EndpointRow | null = null
    try {
      producerEp = this.upsertEndpoint({
        runId: input.runId,
        ...(typeof input.scopeRevision === 'number' ? { scopeRevision: input.scopeRevision } : {}),
        origin,
        method: ex.method.toUpperCase(),
        pathTemplate: producerPath,
        source,
      })
    } catch { /* best-effort graph edge inference */ }

    for (const ref of refs) {
      const resourceKey = ref.field.replace(/^(?:path|href|location|key):/, '') || 'id'
      try {
        this.recordResourceSample({
          runId: input.runId,
          ownerPersona,
          resourceKey,
          collectionPath: collectionPathFor(ref.endpoint),
          resourceId: ref.resourceId,
          origin,
          endpoint: ref.endpoint,
          method: ref.method,
          mediaType: ex.mediaType,
          authenticated: Boolean(ex.personaHandle),
        })
      } catch { /* sample persistence is additive/best-effort */ }
      if (!producerEp) continue
      try {
        const sampleHash = `sha256:${createHash('sha256').update(ref.resourceId).digest('hex').slice(0, 16)}`
        const originEndpoints = this.listEndpoints(input.runId, { origin })
        const basePrefix = producerPath.replace(/\/+$/, '')
        for (const cand of originEndpoints) {
          if (cand.id === producerEp.id) continue
          const tmpl = cand.pathTemplate
          const extendsBase = Boolean(basePrefix && basePrefix !== '/' &&
            tmpl.startsWith(`${basePrefix}/`) &&
            /(?::[a-zA-Z0-9_-]+|\{[a-zA-Z0-9_-]+\})/.test(tmpl.slice(basePrefix.length)))
          const matchesKey = Boolean(ref.field && !/^(?:path|href|location|key):/.test(ref.field) &&
            (tmpl.includes(`:${ref.field}`) || tmpl.includes(`{${ref.field}}`)))
          if (!extendsBase && !matchesKey) continue
          this.recordApiDependency({
            runId: input.runId,
            producerEndpointId: producerEp.id,
            consumerEndpointId: cand.id,
            resourceKey,
            sampleResourceIdHash: sampleHash,
            personaHandle: ex.personaHandle ?? null,
          })
        }
      } catch { /* best-effort dependency edge inference */ }
    }
    return refs
  }

  /** Record one exercised request against its normalized route template and recompute real coverage (404s never self-register unrecorded routes). */
  noteEndpointProbe(input: NoteEndpointProbeInput): EndpointRow | null {
    return noteEndpointProbeWith(this.host, input)
  }

  /** Lazily built, frozen host port for the free-function sub-modules; forwarders stay late-bound. */
  private get host(): FindingsFacadeHost {
    return this.facadeHost ??= Object.freeze({
      session: this.session, recentRouteNon404: this.recentRouteNon404,
      assertTenantRun: (...a) => this.assertTenantRun(...a), resolveRunOriginPolicy: (...a) => this.resolveRunOriginPolicy(...a),
      findDuplicateChainFinding: (...a) => this.findDuplicateChainFinding(...a),
      preserveMergedSecondaryReceipts: (...a) => this.preserveMergedSecondaryReceipts(...a),
      isAuthorizedHostBackingKind: (...a) => this.isAuthorizedHostBackingKind(...a),
      isScriptHarnessCaller: (...a) => this.isScriptHarnessCaller(...a),
      assertConfirmationEvidence: (...a) => this.assertConfirmationEvidence(...a),
      upsertEndpoint: (...a) => this.upsertEndpoint(...a), updateEndpointCoverage: (...a) => this.updateEndpointCoverage(...a),
    } satisfies FindingsFacadeHost)
  }

  private facadeHost?: FindingsFacadeHost

  protected preserveMergedSecondaryReceipts(runId: string, winner: Finding, sources: readonly SecondaryReceiptSource[]): Finding {
    const specCache = new Map<string, { spec: unknown; proofReceipt?: unknown } | undefined>()
    const exCache = new Map<string, { id: string; method: string; pathAndQuery: string; status: number } | undefined>()
    return preserveSecondaryCompositeReceipts(
      winner,
      sources,
      specId => {
        if (!specCache.has(specId)) specCache.set(specId, this.session.db
          .select({ spec: tables.replaySpecs.spec, proofReceipt: tables.replaySpecs.proofReceipt })
          .from(tables.replaySpecs).where(and(eq(tables.replaySpecs.runId, runId), eq(tables.replaySpecs.id, specId))).get())
        return specCache.get(specId)
      },
      exId => {
        if (!exCache.has(exId)) exCache.set(exId, this.session.db.select({
          id: tables.brokerExchanges.id, method: tables.brokerExchanges.method,
          pathAndQuery: tables.brokerExchanges.pathAndQuery, status: tables.brokerExchanges.status,
        }).from(tables.brokerExchanges).where(and(eq(tables.brokerExchanges.runId, runId), eq(tables.brokerExchanges.id, exId))).get())
        return exCache.get(exId)
      },
      MAX_SECONDARY_COMPOSITE_RECEIPTS,
    )
  }
}

/** W2-D narrow findings port: operator triage and patch-proposal review of one `FindingsRepository`. */
export type FindingsRepo = Pick<FindingsRepository, 'triageFinding' | 'updatePatchProposalReview'>

export function findingsRepo(owner: { readonly findingsRepo: FindingsRepository }): FindingsRepo {
  const repo = owner.findingsRepo
  return Object.freeze({
    triageFinding: repo.triageFinding.bind(repo),
    updatePatchProposalReview: repo.updatePatchProposalReview.bind(repo),
  })
}
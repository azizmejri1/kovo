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
 * (`RECORD_COVERAGE_CONTRACT`), chain-finding upserts, endpoint inventory, and secondary composite
 * receipt preservation.
 *
 * Strictly depends only on `store-session.ts` and `resource-harvest.ts` (never imports
 * `store.ts`, `store-projects.ts`, or `store-runs.ts`).
 */
import { createHash, randomUUID } from 'node:crypto'
import { and, asc, desc, eq, inArray, sql, type SQL } from 'drizzle-orm'
import type { CodeLocation, EndpointSource, Finding, OwaspCategory, VerificationTier } from '../../../domain.ts'
import { chainFindingDedupKey, type FindingProvenance } from '../../../report-summary.ts'
import {
  classifyCompositeChainOverlap, compositeChainOriginsEquivalent, compositeChainRichnessScore,
  extractCompositeChainDedupSignature, extractRowCompositeSignature, isGenericSharedAuthOrUtilityEndpoint,
  matchSubstantialUpstreamCompositeOverlap, mergeChainFindingWithCompositeUpgrade, sortChainDuplicateRows,
  type CompositeChainDedupSignature, type OriginPolicy,
} from '../../core/dedup/composite-chain-dedup.ts'
import { isTerminalRunStatus } from '../../run-status.ts'
import {
  RECORD_COVERAGE_CONTRACT, appendCoverageEvidenceMetadata, categoryToOwaspCoverageCategory,
  extractCoverageEvidenceMetadata, mergeRouteCoverageStatuses, normalizeOriginForCoverage,
  normalizeRouteForCoverage, validateRecordCoverageContractInput,
} from '../../coverage-category.ts'
import {
  FindingCodec, operatorSeverityOverrides, operatorTriageStatuses, type FindingQueryFilter,
  type OperatorSeverityOverride, type OperatorTriage, type OperatorTriageStatus, type RunFindingRollup,
  type TriagedFinding,
} from '../../core/dedup/finding-codec.ts'
import { normalizeEndpointTemplate } from '../../core/dedup/finding-fingerprint.ts'
import { redact, redactHeaders, type NamedSecret, type SecretMatch } from '../../redact.ts'
import {
  RESOURCE_STATIC_ASSET_RE, collectionPathFor, extractResourceRefsFromExchange, type ExtractedResourceRef,
  type ResourceHarvestExchange,
} from '../../resource-harvest.ts'
import * as tables from '../schema.ts'
import {
  DEFAULT_EXCHANGE_RETENTION_DAYS, InvariantError, assertConfirmedVerificationClass, capUtf8Bytes, resolvePageLimit,
  resolvePageOffset, sanitizeSecretMatches, verificationClassForFinding, type BrokerExchange, type CoverageEntry,
  type DbSession, type EndpointRow, type Fact, type FindingProvenanceOptions, type PruneOptions, type PruneResult,
  type Run,
} from '../store-session.ts'
import { type FactFilter, keysetWalk, type EndpointFilter } from './findings-queries.ts'
import { type SecondaryReceiptSource, isConfirmedFloorFinding } from './findings-mutations.ts'
import { FindingsInventoryRepository } from './findings-inventory.ts'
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

interface PreservedReadbackEndpoint { exchangeId: string; method: string; pathAndQuery: string; status?: number }

type SpecLookup = (specId: string) => { spec: unknown; proofReceipt?: unknown } | undefined

type ExchangeLookup = (exchangeId: string) => { id: string; method: string; pathAndQuery: string; status: number } | undefined

function isValidCompositeReceiptObj(raw: unknown): raw is Record<string, unknown> {
  if (!raw || typeof raw !== 'object') return false
  const r = raw as { chainId?: unknown; hops?: unknown }
  return typeof r.chainId === 'string' && r.chainId.trim().length > 0 && Array.isArray(r.hops) && r.hops.length >= 1
}

function normalizeReadbackPathForSecondary(raw: unknown): string {
  if (typeof raw !== 'string') return ''
  const t = raw.trim()
  if (!t) return ''
  if (/^https?:\/\//i.test(t)) { try { return new URL(t).pathname.trim() } catch { return '' } }
  return t.split('#')[0]!.split('?')[0]!.trim()
}

function extractVerified2xxReadbacksForSecondary(
  receipt: Record<string, unknown>,
  ev: Record<string, unknown> | null | undefined,
  specRow: { spec: unknown; proofReceipt?: unknown } | undefined,
  lookupExchange: ExchangeLookup,
): { readbacks: PreservedReadbackEndpoint[]; transcriptSummary: PreservedReadbackEndpoint[] } {
  const rawIds = (receipt.terminalImpact as { postChainReadbackExchangeIds?: unknown } | undefined)?.postChainReadbackExchangeIds
  const citedIds = [...new Set((Array.isArray(rawIds) ? rawIds : []).filter((id): id is string => typeof id === 'string' && id.trim().length > 0))]
  if (!citedIds.length) return { readbacks: [], transcriptSummary: [] }
  const resolved = new Map<string, PreservedReadbackEndpoint>()
  const rejected = new Set<string>()
  const indexItems = (items: unknown, requireExplicit2xx: boolean, ignoreProofStepIds = false): void => {
    if (!Array.isArray(items)) return
    for (const item of items) {
      if (!item || typeof item !== 'object') continue
      const rec = item as Record<string, unknown>
      const id = typeof rec.exchangeId === 'string' && rec.exchangeId.trim() ? rec.exchangeId.trim() : typeof rec.id === 'string' && rec.id.trim() ? rec.id.trim() : ''
      if (!id || (ignoreProofStepIds && /^proof_\d+$/i.test(id))) continue
      const resp = rec.response && typeof rec.response === 'object' ? rec.response as Record<string, unknown> : null
      const st = [rec.status, rec.statusCode, rec.expectedStatus, resp?.status, resp?.statusCode].find(v => typeof v === 'number' && Number.isFinite(v)) as number | undefined
      if (st !== undefined ? (st < 200 || st >= 300) : requireExplicit2xx) { rejected.add(id); resolved.delete(id); continue }
      const req = rec.request && typeof rec.request === 'object' ? rec.request as Record<string, unknown> : null
      const method = typeof (rec.method ?? req?.method) === 'string' ? String(rec.method ?? req?.method).trim().toUpperCase() : ''
      const path = normalizeReadbackPathForSecondary(rec.pathAndQuery ?? rec.path ?? rec.route ?? rec.url ?? req?.pathAndQuery ?? req?.path ?? req?.route ?? req?.url)
      if (!method || !path) { rejected.add(id); resolved.delete(id); continue }
      if (!rejected.has(id) && !resolved.has(id)) resolved.set(id, { exchangeId: id, method, pathAndQuery: path, ...(st !== undefined ? { status: st } : {}) })
    }
  }
  const scan = (c: unknown, seen = new Set<object>()): void => {
    if (!c || typeof c !== 'object' || seen.has(c)) return
    seen.add(c)
    const o = c as Record<string, unknown>
    indexItems(o.steps, true, true)
    indexItems(o.transcriptSummary, true)
    indexItems(o.exchanges, true)
    indexItems(o.postChainReadbackEndpoints, false)
    for (const k of ['receipt', 'evidence', 'verification', 'compositeVerification']) scan(o[k], seen)
  }
  scan(ev); scan(specRow?.spec); scan(specRow?.proofReceipt)
  const readbacks: PreservedReadbackEndpoint[] = []
  const transcriptSummary: PreservedReadbackEndpoint[] = []
  for (const id of citedIds) {
    if (rejected.has(id)) continue
    let hit = resolved.get(id)
    if (!hit) {
      const ex = lookupExchange(id)
      if (ex) {
        if (ex.status < 200 || ex.status >= 300) { rejected.add(id); continue }
        const path = normalizeReadbackPathForSecondary(ex.pathAndQuery)
        const method = ex.method.trim().toUpperCase()
        if (method && path) hit = { exchangeId: id, method, pathAndQuery: path, status: ex.status }
      }
    }
    if (hit) {
      readbacks.push(hit)
      if (typeof hit.status === 'number') transcriptSummary.push(hit)
    }
  }
  return { readbacks, transcriptSummary }
}

function computeSecondaryReceiptKey(ev: Record<string, unknown> | null | undefined, receipt: Record<string, unknown>, readbacks: readonly PreservedReadbackEndpoint[]): string {
  const sig = extractCompositeChainDedupSignature({ origin: null, evidence: { ...(ev ?? {}), compositeReceipt: receipt } })
  const hops = receipt.hops as Array<Record<string, unknown>>
  const hopKeyOf = (h: Record<string, unknown> | undefined): string => {
    const t = h?.target && typeof h.target === 'object' ? h.target as Record<string, unknown> : null
    const p = normalizeReadbackPathForSecondary(t?.pathAndQuery ?? t?.path ?? t?.url)
    if (!p) return ''
    const m = typeof t?.method === 'string' && t.method.trim() ? t.method.trim().toUpperCase() : '*'
    return `${m} ${normalizeEndpointTemplate(p)}`
  }
  const termHopId = (receipt.terminalImpact as { terminalHopId?: unknown } | undefined)?.terminalHopId
  const termHop = (typeof termHopId === 'string' ? hops.find(h => h?.hopId === termHopId) : undefined) ?? hops[hops.length - 1]
  const termKey = sig?.terminalKey ?? hopKeyOf(termHop)
  const hopKeys = sig && sig.nonGenericHopKeys.size > 0
    ? [...sig.nonGenericHopKeys].sort().join(',')
    : [...new Set(hops.map(hopKeyOf).filter(Boolean))].sort().join(',')
  const baseSig = `${hops.length}|${termKey}|${hopKeys}`
  const rawIds = (receipt.terminalImpact as { postChainReadbackExchangeIds?: unknown } | undefined)?.postChainReadbackExchangeIds
  const rbKey = readbacks.length > 0
    ? [...new Set(readbacks.map(r => `${r.method} ${normalizeEndpointTemplate(r.pathAndQuery)}`))].sort().join(',')
    : [...new Set((Array.isArray(rawIds) ? rawIds : []).filter((id): id is string => typeof id === 'string' && id.trim().length > 0))].sort().join(',')
  return rbKey ? `${baseSig}|rb:${rbKey}` : baseSig
}

function preserveSecondaryCompositeReceipts(
  winner: Finding,
  sources: readonly SecondaryReceiptSource[],
  lookupSpec: SpecLookup,
  lookupExchange: ExchangeLookup,
): Finding {
  if (winner.status !== 'confirmed') return winner
  const winnerEv = (winner as Finding & { evidence?: Record<string, unknown> }).evidence
  if (!winnerEv || typeof winnerEv !== 'object') return winner
  const primarySpecId = winner.replaySpecId ?? null
  const primarySpec = primarySpecId ? lookupSpec(primarySpecId) : undefined
  const primaryReceipt = isValidCompositeReceiptObj(winnerEv.compositeReceipt) ? winnerEv.compositeReceipt : null
  const primaryReadbacks = primaryReceipt ? extractVerified2xxReadbacksForSecondary(primaryReceipt, winnerEv, primarySpec, lookupExchange).readbacks : []
  const primaryKey = primaryReceipt ? computeSecondaryReceiptKey(winnerEv, primaryReceipt, primaryReadbacks) : null
  const seen = new Set<string>(primaryKey ? [primaryKey] : [])
  const currentList = Array.isArray(winnerEv.secondaryCompositeReceipts) ? winnerEv.secondaryCompositeReceipts : []
  const collected: Array<Record<string, unknown>> = []
  let addedCount = 0
  const ingestExisting = (list: unknown): void => {
    if (!Array.isArray(list)) return
    for (const item of list) {
      if (!item || typeof item !== 'object') continue
      const rec = item as Record<string, unknown>
      if (!isValidCompositeReceiptObj(rec.compositeReceipt)) continue
      const ver = rec.compositeVerification as { confirmed?: unknown } | undefined
      if (ver && typeof ver === 'object' && ver.confirmed === false) continue
      const specId = typeof rec.replaySpecId === 'string' && rec.replaySpecId.trim() ? rec.replaySpecId.trim() : null
      const rb = extractVerified2xxReadbacksForSecondary(rec.compositeReceipt, rec, specId ? lookupSpec(specId) : undefined, lookupExchange).readbacks
      const key = computeSecondaryReceiptKey(rec, rec.compositeReceipt, rb)
      if (seen.has(key)) continue
      seen.add(key)
      collected.push(typeof rec.chainSignature === 'string' && rec.chainSignature ? rec : { ...rec, chainSignature: key })
    }
  }
  ingestExisting(currentList)
  const initialCount = collected.length
  for (const src of sources) {
    if (src.finding.status !== 'confirmed') continue
    const srcEv = (src.finding as Finding & { evidence?: Record<string, unknown> }).evidence
    ingestExisting(srcEv?.secondaryCompositeReceipts)
    const specId = src.replaySpecId ?? src.finding.replaySpecId ?? null
    const specRow = specId ? lookupSpec(specId) : undefined
    const receipt = isValidCompositeReceiptObj(srcEv?.compositeReceipt)
      ? srcEv.compositeReceipt
      : isValidCompositeReceiptObj((specRow?.proofReceipt as Record<string, unknown> | null)?.compositeReceipt)
        ? (specRow!.proofReceipt as Record<string, unknown>).compositeReceipt as Record<string, unknown>
        : isValidCompositeReceiptObj((specRow?.spec as Record<string, unknown> | null)?.compositeReceipt)
          ? (specRow!.spec as Record<string, unknown>).compositeReceipt as Record<string, unknown>
          : null
    if (!receipt) continue
    let ver: unknown = srcEv?.compositeVerification ?? srcEv?.verification
    if (ver && typeof ver === 'object' && (ver as { confirmed?: unknown }).confirmed === false) continue
    if (!ver && specRow) {
      const sv = (specRow.proofReceipt as Record<string, unknown> | null)?.compositeVerification ?? (specRow.spec as Record<string, unknown> | null)?.compositeVerification
      if (sv && typeof sv === 'object' && (sv as { confirmed?: unknown }).confirmed === true) ver = sv
    }
    const { readbacks, transcriptSummary } = extractVerified2xxReadbacksForSecondary(receipt, srcEv, specRow, lookupExchange)
    const key = computeSecondaryReceiptKey(srcEv, receipt, readbacks)
    if (seen.has(key)) continue
    seen.add(key)
    addedCount += 1
    const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null)
    collected.push({
      chainSignature: key,
      chainId: str(receipt.chainId),
      hopCount: (receipt.hops as unknown[]).length,
      compositeReceipt: receipt,
      ...(ver ? { compositeVerification: ver } : {}),
      ...(specId ? { replaySpecId: specId } : {}),
      ...(readbacks.length ? { postChainReadbackEndpoints: readbacks } : {}),
      ...(transcriptSummary.length ? { transcriptSummary } : {}),
      ...(srcEv?.hopActors !== undefined ? { hopActors: srcEv.hopActors } : {}),
      ...(str(srcEv?.terminalEndpoint) ? { terminalEndpoint: str(srcEv?.terminalEndpoint) } : {}),
      ...(str(srcEv?.terminalOracleFamily) ? { terminalOracleFamily: str(srcEv?.terminalOracleFamily) } : {}),
    })
  }
  if (addedCount === 0 && collected.length === initialCount && currentList.length === collected.length) return winner
  const secondaryCompositeReceipts = collected
    .sort((a, b) => (
      (Array.isArray(b.postChainReadbackEndpoints) && b.postChainReadbackEndpoints.length ? 1 : 0)
      - (Array.isArray(a.postChainReadbackEndpoints) && a.postChainReadbackEndpoints.length ? 1 : 0)
    ) || (Number(b.hopCount ?? 0) - Number(a.hopCount ?? 0))
      || String(a.chainSignature ?? '').localeCompare(String(b.chainSignature ?? '')))
    .slice(0, MAX_SECONDARY_COMPOSITE_RECEIPTS)
  return { ...winner, evidence: { ...winnerEv, secondaryCompositeReceipts } } as Finding
}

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
      const pruned = this.pruneExchangeRows({ runId, olderThanMs: retentionDays * 24 * 60 * 60_000, keepLatest, batchSize: options.batchSize, now, emitEvent: false })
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
  ): {
    verifiedExchangeIds: string[]
    inferredRouteFromExchange: string | null
    distinctPersonas: string[]
    distinctExchanges: number
    statuses: number[]
    allDenial403Or404: boolean
  } {
    const targetOrigins = new Set((Array.isArray(origins) ? origins : [origins]).map(normalizeOriginForCoverage))
    const ids = [...new Set((candidateExchangeIds ?? []).map(id => id.trim()).filter(Boolean))]
    if (!ids.length && !assignmentId) {
      return { verifiedExchangeIds: [], inferredRouteFromExchange: null, distinctPersonas: [], distinctExchanges: 0, statuses: [], allDenial403Or404: false }
    }
    const matchedRows = db.select({
      id: tables.brokerExchanges.id,
      origin: tables.brokerExchanges.origin,
      method: tables.brokerExchanges.method,
      pathAndQuery: tables.brokerExchanges.pathAndQuery,
      personaHandle: tables.brokerExchanges.personaHandle,
      status: tables.brokerExchanges.status,
    })
      .from(tables.brokerExchanges)
      .where(and(
        eq(tables.brokerExchanges.runId, runId),
        ids.length > 0
          ? inArray(tables.brokerExchanges.id, ids)
          : eq(tables.brokerExchanges.assignmentId, assignmentId!),
      ))
      .all()
    const rowById = new Map(matchedRows.map(r => [r.id, r]))
    const orderedRows = ids.length > 0
      ? ids.map(id => rowById.get(id)).filter((r): r is NonNullable<typeof r> => Boolean(r))
      : matchedRows
    const verifiedExchangeIds: string[] = []
    const seenIds = new Set<string>()
    const personas = new Set<string>()
    const statuses: number[] = []
    let inferredRouteFromExchange: string | null = null
    for (const row of orderedRows) {
      if (!targetOrigins.has(normalizeOriginForCoverage(row.origin))) continue
      if (seenIds.has(row.id)) continue
      seenIds.add(row.id)
      verifiedExchangeIds.push(row.id)
      personas.add(row.personaHandle?.trim() || 'unauthenticated')
      statuses.push(row.status)
      if (!inferredRouteFromExchange) {
        const pathOnly = row.pathAndQuery.split('?')[0] || '/'
        inferredRouteFromExchange = `${row.method.toUpperCase()} ${pathOnly}`
      }
    }
    return {
      verifiedExchangeIds,
      inferredRouteFromExchange,
      distinctPersonas: [...personas],
      distinctExchanges: verifiedExchangeIds.length,
      statuses,
      allDenial403Or404: verifiedExchangeIds.length > 0 && statuses.every(s => s === 403 || s === 404),
    }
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

  /**
   * Resolve monotonic provenance for a persisted finding:
   *  - `floor` rows stay `floor`,
   *  - `chain_from_floor` requires >=1 confirmed floor parent AND a distinct dedupe key,
   *  - everything else is `agent_only`.
   */
  private resolveFindingProvenance(
    runId: string,
    finding: Finding,
    targetRow: typeof tables.findings.$inferSelect | undefined,
    requested: FindingProvenance | undefined,
    parentFindingIds: readonly string[] | null | undefined,
  ): FindingProvenance {
    if (isConfirmedFloorFinding(targetRow)) return 'floor'
    if (requested === 'floor') return 'floor'
    if (requested === 'chain_from_floor' || (parentFindingIds?.length ?? 0) > 0) {
      return this.chainFromFloorIsValid(runId, finding, parentFindingIds) ? 'chain_from_floor' : 'agent_only'
    }
    return 'agent_only'
  }

  private chainFromFloorIsValid(
    runId: string,
    finding: Finding,
    parentFindingIds: readonly string[] | null | undefined,
  ): boolean {
    const ids = [...new Set((parentFindingIds ?? []).filter(id => typeof id === 'string' && id.length > 0))]
    if (!ids.length) return false
    const rows = this.session.db.select().from(tables.findings).where(and(
      eq(tables.findings.runId, runId),
      inArray(tables.findings.id, ids),
    )).all()
    const floorParents = rows.filter(row =>
      row.provenance === 'floor'
      && row.verificationClass === 'runtime_confirmed'
      && row.finding.status === 'confirmed')
    if (!floorParents.length) return false
    // A chain must prove a distinct downstream target/privilege boundary: the dedupe key must
    // differ from every floor parent, otherwise it is the same finding re-discovered.
    const incomingKey = finding.fingerprintHash ?? chainFindingDedupKey(finding)
    return floorParents.some(parent => {
      const parentKey = parent.fingerprintHash ?? parent.finding.fingerprintHash ?? chainFindingDedupKey(parent.finding)
      return parentKey !== incomingKey
    })
  }

  upsertChainFinding(
    run: Run,
    assetId: string,
    finding: Finding,
    replaySpecId: string,
    sourceOrigins: string[],
    options: FindingProvenanceOptions & { originPolicy?: OriginPolicy } = {},
  ) {
    const originPolicy = this.resolveRunOriginPolicy(run.id, options.originPolicy) // asserts the tenant run; derived before the tx so pending exchanges flush
    return this.session.transaction(() => {
      const byId = this.session.db.select().from(tables.findings).where(eq(tables.findings.id, finding.id)).get()
      const dupRow = this.findDuplicateChainFinding(run.id, run.goalRevision, finding, byId?.id, originPolicy)

      // When a finding updates by ID and a separate duplicate row already exists for the same (origin, cwe),
      // merge into the canonical duplicate row (especially if confirmed) and remove the redundant row.
      const incoming: Finding = {
        ...finding,
        // A4: keep resolveProofChainShape single-hop proofs kind-less; legacy callers default to chain
        findingKind: finding.findingKind ?? (
          ((ev?: { multiStepChain?: unknown; hopCount?: unknown }) => ev?.multiStepChain === false
            || (typeof ev?.hopCount === 'number' && ev.hopCount < 2))(
            (finding as { evidence?: { multiStepChain?: unknown; hopCount?: unknown } }).evidence,
          ) ? undefined : 'multi_step_chain'
        ),
        replaySpecId,
      }

      const targetRow = (() => {
        if (byId && dupRow) {
          // Keep whichever row is confirmed first, otherwise keep dupRow as the canonical earlier record
          return byId.finding.status === 'confirmed' && dupRow.finding.status !== 'confirmed' ? byId : dupRow
        }
        return byId ?? dupRow
      })()

      const redundantRow = byId && dupRow
        ? (targetRow?.id === byId.id ? dupRow : byId)
        : undefined

      // Monotonicity: a floor-confirmed row is immutable. An agent re-discovery of the same
      // canonical dedupe key is suppressed as a no-op — never overwritten, never duplicated.
      // Pending or static_verified floor rows remain monotonically upgradable once runtime proof arrives.
      const targetIsFloorConfirmed = isConfirmedFloorFinding(targetRow)
      if (targetRow && targetIsFloorConfirmed && options.provenance !== 'floor') {
        this.session.event(
          run.id,
          'finding.floor_preserved',
          `Ignored agent re-discovery of floor-confirmed finding "${targetRow.finding.title}" (${targetRow.id}); floor rows are immutable.`,
          { findingId: targetRow.id, suppressedFindingId: finding.id, provenance: 'floor' },
        )
        return targetRow.finding
      }

      const rawStoredFinding: Finding = targetRow
        ? this.preserveMergedSecondaryReceipts(run.id, mergeChainFindingWithCompositeUpgrade(targetRow.finding, incoming, originPolicy), [
          { finding: targetRow.finding, replaySpecId: targetRow.replaySpecId },
          { finding: incoming, replaySpecId },
          ...(redundantRow ? [{ finding: redundantRow.finding, replaySpecId: redundantRow.replaySpecId }] : []),
        ])
        : incoming
      const targetIsConfirmed = Boolean(targetRow && targetRow.finding.status === 'confirmed')
      const preservesConfirmedIdentity = targetIsConfirmed && targetRow!.finding.status === rawStoredFinding.status
      const storedFinding: Finding = preservesConfirmedIdentity && targetRow
        ? {
            ...rawStoredFinding,
            cwe: targetRow.finding.cwe,
            origin: targetRow.finding.origin,
            title: targetRow.finding.title,
            category: targetRow.finding.category,
            severity: targetRow.finding.severity,
            ...(targetRow.finding.fingerprintHash !== undefined ? { fingerprintHash: targetRow.finding.fingerprintHash } : {}),
          }
        : rawStoredFinding

      if (storedFinding.status === 'confirmed') {
        if (storedFinding.verificationTier === 'static_verified') {
          storedFinding.verificationTier = 'runtime_confirmed'
        }
        if (targetRow?.finding.status === 'static_verified' && !incoming.runtimeProofGap) {
          storedFinding.runtimeProofGap = null
        }
      }

      const parentFindingIds = options.parentFindingIds
        ? [...new Set(options.parentFindingIds.filter(id => typeof id === 'string' && id.length > 0))]
        : (targetRow?.parentFindingIds ?? null)
      const provenance = this.resolveFindingProvenance(
        run.id, storedFinding, targetRow, options.provenance, parentFindingIds,
      )
      const canonicalSpecId = storedFinding.replaySpecId ?? replaySpecId
      const verificationClass = verificationClassForFinding(storedFinding, options.verificationClass)
      assertConfirmedVerificationClass(storedFinding.status, verificationClass)
      // Hard gate: never persist a confirmed claim whose own evidence is not confirming. This is the
      // chokepoint for every chain finding write (inline replay, floor, receipt promotion). It throws
      // a typed InvariantError so an inconclusive result structurally cannot become confirmed.
      if (storedFinding.status === 'confirmed') {
        if (options.backingKind === 'harness_assisted') {
          throw new InvariantError(
            'invariant.harness_assisted_confirmation',
            `Invariant: harness_assisted findings cannot persist as runtime_confirmed for ${storedFinding.id}.`,
          )
        }
        const hasAuthorizedBacking = this.isAuthorizedHostBackingKind(options.backingKind)
        const requireReceiptOnly =
          !hasAuthorizedBacking
          && (options.requireReceiptOrBackingKind === true || this.isScriptHarnessCaller())
        this.assertConfirmationEvidence(run.id, {
          findingId: storedFinding.id,
          replaySpecId: canonicalSpecId,
          verification: storedFinding.verification,
          findingKind: storedFinding.findingKind,
          verificationTier: storedFinding.verificationTier,
          provenance: options.provenance === 'floor'
            ? 'floor'
            : (targetIsFloorConfirmed ? 'floor' : null),
          status: options.provenance === 'floor'
            ? storedFinding.status
            : (targetRow?.finding.status ?? storedFinding.status),
          requireReceiptOnly,
        })
      }

      const verificationTier: VerificationTier | null = storedFinding.verificationTier ??
          (storedFinding.status === 'static_verified'
            ? 'static_verified'
            : storedFinding.status === 'confirmed'
              ? 'runtime_confirmed'
              : targetRow?.verificationTier ?? null)

      if (verificationTier) storedFinding.verificationTier = verificationTier
      // A finding promoted to runtime-confirmed must not retain the static tier marker.
      if (storedFinding.status === 'confirmed' && storedFinding.verificationTier === 'static_verified') {
        storedFinding.verificationTier = 'runtime_confirmed'
      }

      const existingOperatorTriage = targetRow ? (targetRow.finding as TriagedFinding).operatorTriage : undefined
      const persistedFinding = {
        ...storedFinding,
        ...(existingOperatorTriage !== undefined ? { operatorTriage: existingOperatorTriage } : {}),
        provenance,
        ...(parentFindingIds?.length ? { parentFindingIds } : {}),
        verificationStatus: verificationClass,
      } as Finding

      const cleanOrigins = [...new Set([
        storedFinding.origin,
        ...(targetRow?.sourceOrigins ?? []),
        ...(redundantRow?.sourceOrigins ?? []),
        ...sourceOrigins,
      ])]

      let finalCanonical: TriagedFinding
      if (targetRow) {
        const encoded = FindingCodec.toUpdateColumns({
          finding: persistedFinding,
          replaySpecId: canonicalSpecId,
          sourceOrigins: cleanOrigins,
          verificationTier: storedFinding.verificationTier ?? verificationTier,
          fingerprintHash: storedFinding.fingerprintHash ?? targetRow.fingerprintHash ?? null,
          supersededByFindingId: storedFinding.supersededByFindingId ?? targetRow.supersededByFindingId ?? null,
          counterevidence: storedFinding.counterevidence ?? targetRow.counterevidence ?? null,
          confidenceRationale: storedFinding.confidenceRationale ?? targetRow.confidenceRationale ?? null,
          severityChangeConditions: storedFinding.severityChangeConditions ?? targetRow.severityChangeConditions ?? null,
          codeLocations: storedFinding.codeLocations ?? targetRow.codeLocations ?? null,
          provenance,
          parentFindingIds: parentFindingIds?.length ? parentFindingIds : null,
          verificationClass,
        })
        this.session.client.prepare(`
          UPDATE findings
          SET replay_spec_id = ?, source_origins = ?, verification_tier = ?, fingerprint_hash = ?,
              superseded_by_finding_id = ?, counterevidence = ?, confidence_rationale = ?,
              severity_change_conditions = ?, code_locations = ?, provenance = ?,
              parent_finding_ids = ?, verification_class = ?, status = ?, severity = ?,
              cwe = ?, origin = ?, triage_status = ?, finding = ?
          WHERE id = ?
        `).run(
          encoded.replay_spec_id ?? null,
          encoded.source_origins ?? JSON.stringify(cleanOrigins),
          encoded.verification_tier ?? null,
          encoded.fingerprint_hash ?? null,
          encoded.superseded_by_finding_id ?? null,
          encoded.counterevidence ?? null,
          encoded.confidence_rationale ?? null,
          encoded.severity_change_conditions ?? null,
          encoded.code_locations ?? null,
          encoded.provenance ?? provenance,
          encoded.parent_finding_ids ?? null,
          encoded.verification_class,
          encoded.status,
          encoded.severity,
          encoded.cwe,
          encoded.origin,
          encoded.triage_status,
          encoded.finding,
          targetRow.id,
        )
        finalCanonical = encoded.canonical
      } else {
        const encoded = FindingCodec.toRow({
          id: storedFinding.id,
          runId: run.id,
          assetId,
          goalRevision: run.goalRevision,
          checkId: 'chain',
          caseId: storedFinding.id,
          findingKind: 'multi_step_chain',
          replaySpecId: canonicalSpecId,
          sourceOrigins: cleanOrigins,
          verificationTier: storedFinding.verificationTier ?? verificationTier,
          fingerprintHash: storedFinding.fingerprintHash ?? null,
          supersededByFindingId: storedFinding.supersededByFindingId ?? null,
          counterevidence: storedFinding.counterevidence ?? null,
          confidenceRationale: storedFinding.confidenceRationale ?? null,
          severityChangeConditions: storedFinding.severityChangeConditions ?? null,
          codeLocations: storedFinding.codeLocations ?? null,
          provenance,
          parentFindingIds: parentFindingIds?.length ? parentFindingIds : null,
          verificationClass,
          finding: persistedFinding,
        })
        this.session.client.prepare(`
          INSERT INTO findings (
            id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind,
            replay_spec_id, provenance, parent_finding_ids, verification_class,
            source_origins, verification_tier, fingerprint_hash, superseded_by_finding_id,
            counterevidence, confidence_rationale, severity_change_conditions, code_locations,
            status, severity, cwe, origin, triage_status, finding
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          encoded.id,
          encoded.run_id,
          encoded.asset_id,
          encoded.goal_revision,
          encoded.check_id,
          encoded.case_id,
          encoded.finding_kind,
          encoded.replay_spec_id,
          encoded.provenance,
          encoded.parent_finding_ids,
          encoded.verification_class,
          encoded.source_origins,
          encoded.verification_tier,
          encoded.fingerprint_hash,
          encoded.superseded_by_finding_id,
          encoded.counterevidence,
          encoded.confidence_rationale,
          encoded.severity_change_conditions,
          encoded.code_locations,
          encoded.status,
          encoded.severity,
          encoded.cwe,
          encoded.origin,
          encoded.triage_status,
          encoded.finding,
        )
        finalCanonical = encoded.canonical
      }
      if (targetRow) {
        if (finding.id !== targetRow.id) {
          this.session.db.update(tables.replaySpecs).set({ findingId: targetRow.id })
            .where(and(eq(tables.replaySpecs.runId, run.id), eq(tables.replaySpecs.findingId, finding.id))).run()
        }
        if (redundantRow && redundantRow.id !== targetRow.id) {
          this.session.db.update(tables.replaySpecs).set({ findingId: targetRow.id })
            .where(and(eq(tables.replaySpecs.runId, run.id), eq(tables.replaySpecs.findingId, redundantRow.id))).run()
        }
      }
      if (redundantRow && redundantRow.id !== targetRow?.id) {
        this.session.db.delete(tables.findings).where(eq(tables.findings.id, redundantRow.id)).run()
      }

      this.session.event(run.id, finalCanonical.status === 'pending' ? 'finding.proposed' : 'finding.verified',
        `[${finalCanonical.status}] ${finalCanonical.severity.toUpperCase()} ${finalCanonical.title} (${finalCanonical.origin})`, {
          findingId: finalCanonical.id,
          status: finalCanonical.status,
          severity: finalCanonical.severity,
          origin: finalCanonical.origin,
          replaySpecId: canonicalSpecId,
          deduplicated: Boolean(dupRow),
          provenance,
          verificationClass,
        })
      return finalCanonical
    }, { behavior: 'immediate' })
  }

  // --- v4 Application State Graph, Second-Order Canaries, Lab Telemetry & Benchmarks ---

  upsertEndpoint(input: {
    runId: string
    scopeRevision?: number
    origin: string
    method: string
    pathTemplate: string
    source: EndpointSource
    framework?: string | null
    authRequirement?: string | null
    ownershipGuard?: string | null
    sinkKinds?: readonly string[]
    testedClasses?: readonly string[]
    coveragePct?: number | null
    riskScore?: number
    codeLocation?: CodeLocation | null
  }): EndpointRow {
    this.assertTenantRun(input.runId)
    const method = input.method.trim().toUpperCase()
    const pathTemplate = input.pathTemplate.trim()
    const now = Date.now()
    const clampRisk = (v: number) =>
      Number.isFinite(v)
        ? Math.max(0, Math.min(100, Math.round(v)))
        : v === Infinity ? 100 : v === -Infinity ? 0 : 50
    const clampCoverage = (v: number | null | undefined) =>
      typeof v === 'number' && Number.isFinite(v) ? Math.max(0, Math.min(100, v)) : null

    return this.session.transaction(() => {
      const resolvedScopeRev = typeof input.scopeRevision === 'number' && Number.isFinite(input.scopeRevision)
        ? Math.max(0, Math.round(input.scopeRevision))
        : (this.session.db.select({ scopeRevision: tables.runs.scopeRevision }).from(tables.runs).where(eq(tables.runs.id, input.runId)).get()?.scopeRevision ?? 1)
      const existing = this.session.db.select().from(tables.endpoints).where(and(
        eq(tables.endpoints.runId, input.runId),
        eq(tables.endpoints.origin, input.origin),
        eq(tables.endpoints.method, method),
        eq(tables.endpoints.pathTemplate, pathTemplate),
      )).get()
      if (existing) {
        const nextSinks = [...new Set([...existing.sinkKinds, ...(input.sinkKinds ?? [])])]
        const nextTested = [...new Set([...existing.testedClasses, ...(input.testedClasses ?? [])])]
        const nextRisk = clampRisk(Math.max(existing.riskScore, input.riskScore ?? existing.riskScore))
        const nextCov = input.coveragePct !== undefined ? clampCoverage(input.coveragePct) : existing.coveragePct
        return this.session.db.update(tables.endpoints).set({
          scopeRevision: Math.max(existing.scopeRevision, resolvedScopeRev),
          framework: input.framework ?? existing.framework,
          authRequirement: input.authRequirement ?? existing.authRequirement,
          ownershipGuard: input.ownershipGuard ?? existing.ownershipGuard,
          sinkKinds: nextSinks,
          testedClasses: nextTested,
          coveragePct: nextCov,
          riskScore: nextRisk,
          codeLocation: input.codeLocation ?? existing.codeLocation,
          updatedAt: now,
        }).where(eq(tables.endpoints.id, existing.id)).returning().get()!
      }
      return this.session.db.insert(tables.endpoints).values({
        id: randomUUID(),
        runId: input.runId,
        scopeRevision: resolvedScopeRev,
        origin: input.origin,
        method,
        pathTemplate,
        source: input.source,
        framework: input.framework ?? null,
        authRequirement: input.authRequirement ?? null,
        ownershipGuard: input.ownershipGuard ?? null,
        sinkKinds: [...new Set(input.sinkKinds ?? [])],
        testedClasses: [...new Set(input.testedClasses ?? [])],
        coveragePct: clampCoverage(input.coveragePct),
        riskScore: clampRisk(input.riskScore ?? 50),
        codeLocation: input.codeLocation ?? null,
        createdAt: now,
        updatedAt: now,
      }).returning().get()
    }, { behavior: 'immediate' })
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

  updateEndpointCoverage(
    endpointId: string,
    coveragePct: number | null,
    testedClasses?: readonly string[],
  ): EndpointRow {
    return this.session.transaction(() => {
      const existing = this.session.db.select().from(tables.endpoints).where(eq(tables.endpoints.id, endpointId)).get()
      if (!existing) throw new Error('Endpoint not found.')
      this.session.requireRun(existing.runId)
      const nextCov = typeof coveragePct === 'number' && Number.isFinite(coveragePct)
        ? Math.max(0, Math.min(100, coveragePct))
        : coveragePct === null ? null : existing.coveragePct
      const nextTested = testedClasses
        ? [...new Set([...existing.testedClasses, ...testedClasses])]
        : existing.testedClasses
      return this.session.db.update(tables.endpoints).set({
        coveragePct: nextCov,
        testedClasses: nextTested,
        updatedAt: Date.now(),
      }).where(eq(tables.endpoints.id, endpointId)).returning().get()!
    }, { behavior: 'immediate' })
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

  private isUnrecorded404Probe(runId: string, origin: string, method: string, pathAndQuery: string, status?: number): boolean {
    if (typeof status === 'number') return status === 404
    const tmpl = normalizeEndpointTemplate(pathAndQuery.split('?')[0] || '/', { preserveCase: true })
    const recent = this.recentRouteNon404.get(`${runId}\0${origin.trim()}\0${method}\0${tmpl}`)
    if (recent !== undefined) return !recent
    const rows = this.session.db.select({ status: tables.brokerExchanges.status, pathAndQuery: tables.brokerExchanges.pathAndQuery }).from(tables.brokerExchanges)
      .where(and(eq(tables.brokerExchanges.runId, runId), eq(tables.brokerExchanges.origin, origin), eq(tables.brokerExchanges.method, method)))
      .orderBy(desc(tables.brokerExchanges.createdAt)).limit(200).all()
    const matched = rows.filter(r => normalizeEndpointTemplate(r.pathAndQuery.split('?')[0] || '/', { preserveCase: true }) === tmpl)
    return matched.length > 0 && matched.every(r => r.status === 404)
  }

  /** Record one exercised request against its normalized route template and recompute real coverage (404s never self-register unrecorded routes). */
  noteEndpointProbe(input: {
    runId: string; scopeRevision?: number; origin: string; method: string; pathAndQuery: string
    testedClass: string; source?: EndpointSource; riskScore?: number; status?: number
  }): EndpointRow | null {
    if (RESOURCE_STATIC_ASSET_RE.test(input.pathAndQuery)) return null
    try {
      this.assertTenantRun(input.runId)
      const method = input.method.trim().toUpperCase()
      const pathTemplate = normalizeEndpointTemplate(input.pathAndQuery.split('?')[0] || '/')
      const existing = this.session.db.select({ id: tables.endpoints.id }).from(tables.endpoints).where(and(
        eq(tables.endpoints.runId, input.runId), eq(tables.endpoints.origin, input.origin), eq(tables.endpoints.method, method), eq(tables.endpoints.pathTemplate, pathTemplate),
      )).get()
      if (!existing && this.isUnrecorded404Probe(input.runId, input.origin, method, input.pathAndQuery, input.status)) return null
      const ep = this.upsertEndpoint({
        runId: input.runId, origin: input.origin, method, pathTemplate, source: input.source ?? 'surface_probe',
        ...(typeof input.scopeRevision === 'number' ? { scopeRevision: input.scopeRevision } : {}),
        ...(typeof input.riskScore === 'number' ? { riskScore: input.riskScore } : {}),
      })
      return this.updateEndpointCoverage(ep.id, Math.min(100, new Set([...ep.testedClasses, input.testedClass]).size * 25), [input.testedClass])
    } catch { return null }
  }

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

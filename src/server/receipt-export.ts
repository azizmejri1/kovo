/**
 * v7 M4 Production Operations — Portable ProofReceipt Export.
 *
 * Produces a self-contained, deterministic, cryptographically signed JSON bundle
 * for a run containing:
 *  - Redacted (and optionally ZDR/PII-scrubbed) host-recorded transcript slices,
 *  - Each finding's ProofReceipt + verification summary + per-record SHA-256,
 *  - Minimal deterministic reproducer metadata (redacted steps + placeholder curl template),
 *  - Patch-retest proof verdicts (`retest_runs`),
 *  - Honest operational coverage-gap summary (`CoverageGapReport`).
 */
import { createHmac, createPrivateKey, createPublicKey, sign as cryptoSign, timingSafeEqual, verify as cryptoVerify } from 'node:crypto'
import type { KeyObject } from 'node:crypto'
import { and, desc, eq, sql } from 'drizzle-orm'
import { normalizeCurlHttpMethod, quotePosixShellArg } from '../shared/curl-parser.ts'
import { isCurrentGoalRevisionFinding, projectRunFindings } from '../findings-view.ts'
import type { FindingsViewInputRow } from '../findings-view.ts'
import { buildCoverageGapReport } from './discovery/audit/coverage-gaps.ts'
import { FindingCodec } from './core/dedup/finding-codec.ts'
import { personaSecrets, resolveRunPersonas } from './boundary/custody/vault.ts'
import type { ProofReceipt } from './proof-receipt.ts'
import { isZdrModeEnabled } from './redact.ts'
import type { NamedSecret } from './redact.ts'
import { brokerExchanges, facts as factsTable, findings as findingsTable, replaySpecs, retestRuns } from './storage/schema.ts'
import { canonicalJson } from './core/scope/policy.ts'
import type { Store } from './store.ts'
import { compositeRecordDigest, recordDigest, scrubText, sha256Hex } from './app/export/receipt-export-common.ts'
import {
  VALID_EDGE_KINDS,
  VALID_REPLAY_MODES,
  buildPortableCompositeReceiptRecord,
  isPortableCompositeReceiptRecord,
} from './app/export/receipt-export-composite.ts'
import {
  buildFindingTranscript,
  buildReceiptExportVerification,
  buildVerifiedReplaySpecExport,
  scrubPersistedProofReceipt,
} from './app/export/receipt-export-records.ts'
import {
  buildPortablePatchRetests,
  extractStoreCompositeReceipts,
  isKnownCompositeVerdict,
  loadRetestCompositeArtifacts,
} from './app/export/receipt-export-retest.ts'
import { ed25519KeyId, loadOrCreateReceiptSigningKeyPair, payloadSigningBytes } from './app/export/receipt-export-signing.ts'
import type {
  CompositeReceiptExportInput,
  ExportRunReceiptOptions,
  PortableCompositeReceiptRecord,
  PortableReceiptRecord,
  PortableReproducerStep,
  ProofReceiptExportPayload,
  ReceiptBundleSignOptions,
  ReceiptBundleVerifyOptions,
  SignedProofReceiptBundle,
  VerifyProofReceiptBundleResult,
} from './app/export/receipt-export-types.ts'

export type {
  BuildPortableCompositeContext,
  CompositeReceiptExportInput,
  ExportRunReceiptOptions,
  PortableCompositeEdgeBinding,
  PortableCompositeHopSummary,
  PortableCompositeReceiptRecord,
  PortablePatchRetestProof,
  PortableReceiptRecord,
  PortableReproducerStep,
  PortableTranscriptSlice,
  ProofReceiptExportPayload,
  ReceiptBundleAlgorithm,
  ReceiptBundleSignOptions,
  ReceiptBundleVerifyOptions,
  ReceiptSigningKeyPair,
  SignedProofReceiptBundle,
  VerifyProofReceiptBundleResult,
} from './app/export/receipt-export-types.ts'
export {
  buildPortableCompositeReceiptRecord,
  isPortableCompositeReceiptRecord,
  orderCompositeHops,
} from './app/export/receipt-export-composite.ts'
export { extractStoreCompositeReceipts, loadRetestCompositeArtifacts } from './app/export/receipt-export-retest.ts'
export { loadOrCreateReceiptSigningKeyPair } from './app/export/receipt-export-signing.ts'

/** Return the workspace's Ed25519 public key for verifying default-signed receipt bundles. */
export function getReceiptSigningPublicKey(storage: Store): KeyObject {
  return loadOrCreateReceiptSigningKeyPair(storage).publicKey
}

function resolveDefaultSigningOptions(storage: Store): ReceiptBundleSignOptions {
  const fromEnv = (process.env.KOVO_RECEIPT_SIGNING_KEY ?? '').trim()
  if (fromEnv.length >= 16) {
    if (fromEnv.startsWith('-----BEGIN ')) {
      const privateKey = createPrivateKey(fromEnv)
      if (privateKey.asymmetricKeyType !== 'ed25519') {
        throw new Error('KOVO_RECEIPT_SIGNING_KEY PEM must be an Ed25519 private key.')
      }
      const publicKey = createPublicKey(privateKey)
      return { algorithm: 'ed25519', privateKey, keyId: ed25519KeyId(publicKey) }
    }
    return { algorithm: 'hmac-sha256', secret: fromEnv, keyId: 'env:kovo-receipt-signing-key' }
  }
  const pair = loadOrCreateReceiptSigningKeyPair(storage)
  return { algorithm: 'ed25519', privateKey: pair.privateKey, keyId: pair.keyId }
}

export function buildCommandHint(steps: readonly PortableReproducerStep[]): string {
  const primary = steps[steps.length - 1]
  if (!primary) return '# No HTTP exchange recorded for this receipt.'
  const method = normalizeCurlHttpMethod(primary.method)
  const parts = ['curl', '-i', '-X', quotePosixShellArg(method)]
  if (primary.personaHandle) {
    parts.push('-H', quotePosixShellArg(`Authorization: Bearer <token:${primary.personaHandle}>`))
  }
  for (const [key, value] of Object.entries(primary.headers ?? {})) {
    const lower = key.toLowerCase()
    if (lower === 'host') continue
    if (primary.personaHandle && lower === 'authorization') continue
    parts.push('-H', quotePosixShellArg(`${key}: ${String(value)}`))
  }
  if (typeof primary.body === 'string' && primary.body.length > 0) {
    parts.push('--data-raw', quotePosixShellArg(primary.body))
  }
  parts.push(quotePosixShellArg(`${primary.origin}${primary.pathAndQuery}`))
  return parts.join(' ')
}

/**
 * Build and cryptographically sign a portable JSON bundle of all confirmed ProofReceipts
 * (plus redacted transcripts, minimal reproducer metadata, patch-retest proofs, and honest
 * coverage gaps) for one run.
 */
export function exportRunReceiptBundle(
  storage: Store,
  runId: string,
  options: ExportRunReceiptOptions = {},
): SignedProofReceiptBundle {
  const run = storage.run(runId)
  const runTenant = storage.getRunTenant(run.id)
  if (options.tenantId !== undefined) {
    storage.assertRunTenantAccess(run.id, options.tenantId)
  }

  const zdr = options.zdr ?? isZdrModeEnabled()
  const nowMs = options.now ?? Date.now()
  const secrets = (() => {
    try {
      return personaSecrets(resolveRunPersonas(storage, run.projectId, run.approvedPersonaIds))
    } catch {
      return [] as NamedSecret[]
    }
  })()

  const findingRows = storage.db.select().from(findingsTable).where(eq(findingsTable.runId, run.id)).all()
    .filter(row => isCurrentGoalRevisionFinding(row, run.goalRevision))
  const specRows = storage.db.select().from(replaySpecs).where(eq(replaySpecs.runId, run.id)).all()
  const exchangeRows = storage.db.select().from(brokerExchanges).where(eq(brokerExchanges.runId, run.id)).all()
  const retestRows = storage.db.select().from(retestRuns)
    .where(eq(retestRuns.runId, run.id))
    .orderBy(desc(retestRuns.createdAt), desc(sql`rowid`))
    .all()

  const specsById = new Map(specRows.map(s => [s.id, s]))
  const specsByFindingId = new Map(specRows.map(s => [s.findingId, s]))
  const exchangesById = new Map(exchangeRows.map(e => [e.id, e]))
  const retestsByFinding = new Map<string, typeof retestRows>()
  for (const rt of retestRows) {
    const arr = retestsByFinding.get(rt.findingId) ?? []
    arr.push(rt)
    retestsByFinding.set(rt.findingId, arr)
  }

  const retestArtifactsById = loadRetestCompositeArtifacts(storage, run.id, retestRows)

  const approvedSet = new Set(run.approved)
  const approvedOrigins = run.candidates.filter(c => approvedSet.has(c.id)).map(c => c.origin)
  const hasScope = approvedOrigins.length > 0 || run.scopeRevision > 0
  const provenanceAllowedOrigins = [...(run.authOrigins ?? []), ...(run.assetOrigins ?? [])]
  const taintedFactIds = storage.db
    .select({ id: factsTable.id })
    .from(factsTable)
    .where(and(eq(factsTable.runId, run.id), eq(factsTable.tainted, true)))
    .all()
    .map(f => f.id)

  type EnrichedReceiptRow = FindingsViewInputRow & {
    row: (typeof findingRows)[number]
    finding: ReturnType<typeof FindingCodec.fromRow>
    specRow: (typeof specRows)[number] | undefined
  }
  const enrichedRows: EnrichedReceiptRow[] = [...findingRows]
    .sort((a, b) => a.id.localeCompare(b.id))
    .map(row => {
      const f = FindingCodec.fromRow(row)
      const specRow = (row.replaySpecId ? specsById.get(row.replaySpecId) : undefined) ?? specsByFindingId.get(row.id)
      const rawProof = specRow?.proofReceipt as Record<string, unknown> | null | undefined
      const hasCompositeReceipt = Boolean(rawProof && (rawProof.compositeReceipt || (Array.isArray(rawProof.hops) && typeof rawProof.chainId === 'string')))
      const hasReceipt = Boolean(rawProof && 'receipt' in rawProof && rawProof.receipt)
      const hasOobBacking = Boolean(hasReceipt && ((specRow?.proofReceipt?.receipt?.oobEventIds?.length ?? 0) > 0))
      const replaySpecKind = specRow?.spec && typeof specRow.spec === 'object'
        ? String((specRow.spec as { kind?: unknown }).kind ?? '')
        : null
      return {
        ...f,
        assetId: row.assetId,
        sourceOrigins: row.sourceOrigins,
        hasReceipt,
        hasCompositeReceipt,
        hasOobBacking,
        replaySpecKind,
        row,
        finding: f,
        specRow,
      }
    })

  const view = projectRunFindings(enrichedRows, {
    ...(hasScope ? { approvedOrigins, approvedAssetIds: approvedSet, provenanceAllowedOrigins } : {}),
    ...(taintedFactIds.length > 0 ? { taintedFactIds } : {}),
  })

  const records: PortableReceiptRecord[] = []
  for (const item of view.items) {
    if (item.excludedReason !== undefined) continue
    // Only runtime-confirmed rows may be signed into a ProofReceipt bundle; a persisted
    // receipt on a needs_review/unverified row never promotes it into the confirmed export.
    if (item.disposition !== 'confirmed') continue
    const { row, finding: f, specRow } = item.finding
    const persistedReceipt = specRow?.proofReceipt && 'receipt' in (specRow.proofReceipt as object)
      ? specRow.proofReceipt
      : undefined

    const rawExchangeIds = persistedReceipt?.receipt.exchangeIds?.length
      ? persistedReceipt.receipt.exchangeIds
      : (f.exchangeIds ?? [])

    const receipt: ProofReceipt | null = persistedReceipt ? scrubPersistedProofReceipt(persistedReceipt, secrets, zdr) : null
    const verification = buildReceiptExportVerification(persistedReceipt, f, secrets, zdr)

    const { transcriptSlices, reproSteps } = buildFindingTranscript(rawExchangeIds, exchangesById, secrets, zdr)
    const patchRetests = buildPortablePatchRetests(retestsByFinding.get(row.id) ?? [], retestArtifactsById, secrets, zdr)

    const verifiedSummary = buildVerifiedReplaySpecExport(specRow, receipt)
    const baseRecord: Omit<PortableReceiptRecord, 'recordSha256'> = {
      findingId: row.id,
      title: scrubText(f.title, secrets, zdr),
      severity: f.severity,
      effectiveSeverity: item.effectiveSeverity,
      cwe: f.cwe ?? null,
      status: f.status,
      disposition: item.disposition,
      backingKind: item.backingKind,
      origin: f.origin,
      replaySpecId: specRow?.id ?? null,
      proofKind: specRow?.proofKind ?? null,
      proofRuntime: specRow?.proofRuntime ?? null,
      proofScriptSha256: specRow?.proofScriptSha256 ?? null,
      ...(verifiedSummary ? { verifiedReplaySpec: verifiedSummary } : {}),
      receipt,
      verification,
      transcriptSlices,
      reproducer: { vulnClass: receipt?.vulnClass ?? (f.category || 'unknown'), targetOrigin: receipt?.target.origin ?? f.origin, steps: reproSteps, commandHint: buildCommandHint(reproSteps) },
      patchRetests,
    }
    records.push({ ...baseRecord, recordSha256: recordDigest(baseRecord) })
  }

  const findingsMetaById = new Map(
    findingRows.map(row => [row.id, { title: row.finding.title, severity: row.finding.severity, cwe: row.finding.cwe ?? null }]),
  )
  // Store-derived composites pass the same gate as single-hop records: only findings that survived
  // the view (current goalRevision, in scope, untainted, not superseded, runtime-confirmed) may sign
  // a composite into the bundle. Every composite (store or supplied) must keep all hops in scope.
  const signedFindingIds = new Set(records.map(r => r.findingId))
  const approvedOriginSet = hasScope ? new Set(approvedOrigins) : undefined
  const hopsInScope = (item: CompositeReceiptExportInput) =>
    !approvedOriginSet || item.receipt.hops.every(h => approvedOriginSet.has(h.target.origin))
  // chainId is model-supplied and non-unique across findings: key by (findingId, chainId).
  const compositeKey = (item: CompositeReceiptExportInput) => `${item.findingId ?? ''}\u0000${item.receipt.chainId}`
  const compositeInputs = new Map<string, CompositeReceiptExportInput>()
  for (const extracted of extractStoreCompositeReceipts(specRows, retestRows, findingsMetaById, retestArtifactsById)) {
    if (!extracted.findingId || !signedFindingIds.has(extracted.findingId) || !hopsInScope(extracted)) continue
    compositeInputs.set(compositeKey(extracted), extracted)
  }
  for (const supplied of options.compositeReceipts ?? []) {
    if (!hopsInScope(supplied)) continue
    if (!supplied.findingId) {
      // A finding-less explicit override replaces every store composite carrying the same chainId.
      for (const [key, item] of compositeInputs) {
        if (item.receipt.chainId === supplied.receipt.chainId) compositeInputs.delete(key)
      }
    }
    compositeInputs.set(compositeKey(supplied), supplied)
  }
  const compositeReceipts: PortableCompositeReceiptRecord[] = [...compositeInputs.values()]
    .map(item => buildPortableCompositeReceiptRecord(item, { secrets, zdr, exchangesById }))
    .sort((a, b) => a.chainId.localeCompare(b.chainId) || (a.findingId ?? '').localeCompare(b.findingId ?? ''))

  const coverageGaps = buildCoverageGapReport(storage, run.id, { secrets, zdr, now: nowMs })
  const payload: ProofReceiptExportPayload = {
    schemaVersion: 1,
    exportedAt: new Date(nowMs).toISOString(),
    runId: run.id,
    tenantId: runTenant,
    zdrRedacted: zdr,
    receiptCount: records.length,
    findingsSummary: {
      reportable: view.counts.reportable,
      confirmed: view.counts.confirmed,
      advisories: view.counts.advisories,
      suppressed: view.counts.suppressed,
      excluded: view.counts.excluded,
    },
    records,
    ...(compositeReceipts.length > 0 ? { compositeReceipts } : {}),
    coverageGaps,
  }
  const payloadSha256 = sha256Hex(canonicalJson(payload))
  const signing: ReceiptBundleSignOptions = options.signing ?? resolveDefaultSigningOptions(storage)
  const bytes = payloadSigningBytes(payload, payloadSha256, {
    algorithm: signing.algorithm,
    keyId: signing.keyId ?? null,
  })
  const signature = signing.algorithm === 'hmac-sha256'
    ? createHmac('sha256', signing.secret).update(bytes).digest('base64url')
    : cryptoSign(null, bytes, signing.privateKey).toString('base64url')

  storage.appendTenantAuditLog({
    tenantId: runTenant,
    runId: run.id,
    actor: options.actor ?? 'operator',
    action: 'receipt.exported',
    resourceKind: 'run',
    resourceId: run.id,
    outcome: 'exported',
    detail: {
      receiptCount: records.length,
      ...(compositeReceipts.length > 0 ? { compositeReceiptCount: compositeReceipts.length } : {}),
      zdrRedacted: zdr,
      algorithm: signing.algorithm,
    },
    now: nowMs,
  })

  return {
    payload,
    payloadSha256,
    algorithm: signing.algorithm,
    ...(signing.keyId ? { keyId: signing.keyId } : {}),
    signature,
  }
}

/**
 * Independently verify a portable `SignedProofReceiptBundle` — checks every single-hop and
 * composite record SHA-256, the bundle payload SHA-256, and the cryptographic signature
 * (HMAC-SHA256 or Ed25519).
 */
export function verifyProofReceiptBundle(
  bundle: unknown,
  options: ReceiptBundleVerifyOptions,
): VerifyProofReceiptBundleResult {
  if (!bundle || typeof bundle !== 'object') {
    return { valid: false, reason: 'Receipt bundle must be a JSON object.', verifiedRecords: 0 }
  }
  const candidate = bundle as Partial<SignedProofReceiptBundle>
  if (
    !candidate.payload ||
    typeof candidate.payload !== 'object' ||
    candidate.payload.schemaVersion !== 1 ||
    !Array.isArray(candidate.payload.records) ||
    typeof candidate.payloadSha256 !== 'string' ||
    typeof candidate.signature !== 'string' ||
    (candidate.keyId !== undefined && typeof candidate.keyId !== 'string') ||
    (candidate.algorithm !== 'hmac-sha256' && candidate.algorithm !== 'ed25519')
  ) {
    return { valid: false, reason: 'Receipt bundle is malformed.', verifiedRecords: 0 }
  }
  if (
    typeof candidate.payload.receiptCount !== 'number'
    || !Number.isInteger(candidate.payload.receiptCount)
    || candidate.payload.receiptCount !== candidate.payload.records.length
  ) {
    return {
      valid: false,
      reason: `Bundle receiptCount (${String(candidate.payload.receiptCount)}) does not match records.length (${candidate.payload.records.length}).`,
      verifiedRecords: 0,
    }
  }
  if (options.algorithm && candidate.algorithm !== options.algorithm) {
    return { valid: false, reason: `Bundle algorithm "${candidate.algorithm}" does not match expected "${options.algorithm}".`, verifiedRecords: 0 }
  }

  const computedPayloadHash = sha256Hex(canonicalJson(candidate.payload))
  if (computedPayloadHash !== candidate.payloadSha256) {
    return { valid: false, reason: 'Bundle payload SHA-256 mismatch (payload was modified).', verifiedRecords: 0 }
  }

  for (const rec of candidate.payload.records) {
    const { recordSha256, ...rest } = rec
    const expectedRecHash = recordDigest(rest)
    if (expectedRecHash !== recordSha256) {
      return { valid: false, reason: `Record SHA-256 mismatch for finding ${rec.findingId}.`, verifiedRecords: 0 }
    }
  }

  const rawComposites = candidate.payload.compositeReceipts
  if (rawComposites !== undefined) {
    if (!Array.isArray(rawComposites)) {
      return { valid: false, reason: 'Composite receipts field is malformed.', verifiedRecords: 0 }
    }
    for (const comp of rawComposites) {
      if (!isPortableCompositeReceiptRecord(comp) || !VALID_REPLAY_MODES.has(comp.replayMode)) {
        return { valid: false, reason: 'Composite receipt record is malformed.', verifiedRecords: 0 }
      }
      if (comp.compositeVerdict !== undefined && comp.compositeVerdict !== null && !isKnownCompositeVerdict(comp.compositeVerdict)) {
        return { valid: false, reason: `Composite receipt ${comp.chainId} contains an invalid compositeVerdict.`, verifiedRecords: 0 }
      }
      for (const edge of comp.causalEdges) {
        if (!edge || typeof edge !== 'object' || !VALID_EDGE_KINDS.has(edge.kind)) {
          return { valid: false, reason: `Composite receipt ${comp.chainId} contains an invalid causal edge kind.`, verifiedRecords: 0 }
        }
      }
      const { recordSha256, ...rest } = comp
      const expectedCompHash = compositeRecordDigest(rest)
      if (expectedCompHash !== recordSha256) {
        return { valid: false, reason: `Composite receipt SHA-256 mismatch for chain ${comp.chainId}.`, verifiedRecords: 0 }
      }
    }
  }

  const providedSig = Buffer.from(candidate.signature, 'base64url')
  if (providedSig.length === 0) {
    return { valid: false, reason: 'Bundle signature is empty.', verifiedRecords: 0 }
  }
  const bytes = payloadSigningBytes(candidate.payload, candidate.payloadSha256, {
    algorithm: candidate.algorithm,
    keyId: candidate.keyId ?? null,
  })
  if (candidate.algorithm === 'hmac-sha256') {
    if (!options.secret) {
      return { valid: false, reason: 'HMAC secret is required to verify receipt bundle.', verifiedRecords: 0 }
    }
    const expectedSig = createHmac('sha256', options.secret).update(bytes).digest()
    if (expectedSig.length !== providedSig.length || !timingSafeEqual(expectedSig, providedSig)) {
      return { valid: false, reason: 'Bundle HMAC signature verification failed.', verifiedRecords: 0 }
    }
  } else {
    if (!options.publicKey) {
      return { valid: false, reason: 'Ed25519 public key is required to verify receipt bundle.', verifiedRecords: 0 }
    }
    let ok = false
    try {
      ok = cryptoVerify(null, bytes, options.publicKey, providedSig)
    } catch {
      ok = false
    }
    if (!ok) {
      return { valid: false, reason: 'Bundle Ed25519 signature verification failed.', verifiedRecords: 0 }
    }
  }

  return rawComposites !== undefined
    ? {
        valid: true,
        verifiedRecords: candidate.payload.records.length,
        verifiedCompositeRecords: rawComposites.length,
      }
    : { valid: true, verifiedRecords: candidate.payload.records.length }
}

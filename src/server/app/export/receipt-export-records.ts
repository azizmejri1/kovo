/**
 * Portable ProofReceipt export — single-hop finding record pieces: redacted receipt/verification,
 * transcript slices + reproducer steps, verified replay-spec summary, and the curl command hint.
 */
import { summarizeVerifiedReplaySpec } from '../../../replay-spec.ts'
import type { FindingCodec } from '../../core/dedup/finding-codec.ts'
import type { ProofReceipt } from '../../proof-receipt.ts'
import type { NamedSecret } from '../../redact.ts'
import type { ReplayProofReceiptRow, brokerExchanges } from '../../storage/schema.ts'
import { scrubBodyPreview, scrubHeaders, scrubText } from './receipt-export-common.ts'
import type {
  PortableReceiptRecord,
  PortableReproducerStep,
  PortableTranscriptSlice,
} from './receipt-export-types.ts'

export function buildVerifiedReplaySpecExport(
  specRow:
    | {
        spec: unknown
        proofKind?: string | null
        proofRuntime?: string | null
        proofScriptSha256?: string | null
      }
    | undefined,
  receipt: ProofReceipt | null,
): PortableReceiptRecord['verifiedReplaySpec'] {
  if (!specRow) return undefined
  const summary = summarizeVerifiedReplaySpec(specRow.spec, {
    proofKind: specRow.proofKind,
    proofRuntime: specRow.proofRuntime,
    proofScriptSha256: specRow.proofScriptSha256,
  })
  return { ...summary, ...(receipt?.vulnClass ? { vulnClass: receipt.vulnClass } : {}) }
}

/** Redact a persisted single-hop `ProofReceipt` for portable export. */
export function scrubPersistedProofReceipt(
  persistedReceipt: ReplayProofReceiptRow,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): ProofReceipt {
  return {
    vulnClass: persistedReceipt.receipt.vulnClass,
    target: {
      origin: persistedReceipt.receipt.target.origin,
      ...(persistedReceipt.receipt.target.method
        ? { method: persistedReceipt.receipt.target.method }
        : {}),
      ...(persistedReceipt.receipt.target.pathAndQuery
        ? { pathAndQuery: scrubText(persistedReceipt.receipt.target.pathAndQuery, secrets, zdr) }
        : {}),
      ...(persistedReceipt.receipt.target.param
        ? { param: persistedReceipt.receipt.target.param }
        : {}),
    },
    exchangeIds: [...persistedReceipt.receipt.exchangeIds],
    oobEventIds: [...persistedReceipt.receipt.oobEventIds],
    browserTraceIds: [...persistedReceipt.receipt.browserTraceIds],
    claimedDelta: scrubText(persistedReceipt.receipt.claimedDelta, secrets, zdr),
    ...(persistedReceipt.receipt.oracleEvents
      ? { oracleEvents: [...persistedReceipt.receipt.oracleEvents] }
      : {}),
    ...(persistedReceipt.receipt.resourceTenant
      ? { resourceTenant: persistedReceipt.receipt.resourceTenant }
      : {}),
    ...(persistedReceipt.receipt.expectControlDenied !== undefined
      ? { expectControlDenied: persistedReceipt.receipt.expectControlDenied }
      : {}),
  }
}

/** Redacted verification summary: the persisted receipt verdict, or a legacy unreceipted fallback. */
export function buildReceiptExportVerification(
  persistedReceipt: ReplayProofReceiptRow | undefined,
  f: Pick<
    ReturnType<typeof FindingCodec.fromRow>,
    'category' | 'verification' | 'reason' | 'check'
  >,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): PortableReceiptRecord['verification'] {
  return persistedReceipt
    ? {
        confirmed: persistedReceipt.verification.confirmed,
        vulnClass: persistedReceipt.verification.vulnClass,
        rule: persistedReceipt.verification.rule,
        reason: scrubText(persistedReceipt.verification.reason, secrets, zdr),
        observed: scrubText(persistedReceipt.verification.observed, secrets, zdr),
        expected: scrubText(persistedReceipt.verification.expected, secrets, zdr),
      }
    : {
        confirmed: false,
        vulnClass: f.category || 'unknown',
        rule: 'legacy_unreceipted',
        reason: scrubText(f.verification ?? f.reason, secrets, zdr),
        observed: scrubText(f.check?.observed ?? f.reason, secrets, zdr),
        expected: scrubText(f.check?.expected ?? 'denied or safe control behavior', secrets, zdr),
      }
}

/** Redacted transcript slices and reproducer steps for a finding's cited broker exchanges. */
export function buildFindingTranscript(
  rawExchangeIds: readonly string[],
  exchangesById: ReadonlyMap<string, typeof brokerExchanges.$inferSelect>,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): { transcriptSlices: PortableTranscriptSlice[]; reproSteps: PortableReproducerStep[] } {
  const transcriptSlices: PortableTranscriptSlice[] = []
  const reproSteps: PortableReproducerStep[] = []
  for (const exId of new Set(rawExchangeIds)) {
    const ex = exchangesById.get(exId)
    if (!ex) continue
    const safePath = scrubText(ex.pathAndQuery, secrets, zdr)
    const safeReqHeaders = scrubHeaders(ex.reqHeaders, secrets, zdr)
    const safeRespHeaders = scrubHeaders(ex.respHeaders, secrets, zdr)
    const safePreview = scrubBodyPreview(ex.bodyPreview, secrets, zdr)
    transcriptSlices.push({
      exchangeId: ex.id,
      origin: ex.origin,
      finalOrigin: ex.finalOrigin,
      method: ex.method,
      pathAndQuery: safePath,
      personaHandle: ex.personaHandle,
      status: ex.status,
      mediaType: ex.mediaType,
      reqHeaders: safeReqHeaders,
      respHeaders: safeRespHeaders,
      bodyPreview: safePreview,
      bodySha256: ex.bodySha256,
      durationMs: ex.durationMs,
      capturedAt: new Date(ex.createdAt).toISOString(),
    })
    reproSteps.push({
      method: ex.method,
      origin: ex.origin,
      pathAndQuery: safePath,
      personaHandle: ex.personaHandle,
      headers: safeReqHeaders,
      observedStatus: ex.status,
    })
  }
  return { transcriptSlices, reproSteps }
}

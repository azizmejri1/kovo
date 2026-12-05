/**
 * Portable ProofReceipt export — public bundle/record/option types (split from `receipt-export.ts`).
 */
import type { KeyLike, KeyObject } from 'node:crypto'
import type {
  CanonicalSeverity,
  FindingBackingKind,
  FindingDisposition,
} from '../../../findings-view.ts'
import type { VerifiedReplaySpecSummary } from '../../../replay-spec.ts'
import type {
  CausalEdgeKind,
  CompositeProofReceipt,
  CompositeReceiptVerification,
  HopSurface,
  ReplayMode,
} from '../../composite-receipt.ts'
import type { CoverageGapReport } from '../../discovery/audit/coverage-gaps.ts'
import type { CompositePatchRetestVerdict } from '../../remediation/patch-workflow.ts'
import type { ProofReceipt } from '../../proof-receipt.ts'
import type { NamedSecret } from '../../redact.ts'
import type { brokerExchanges } from '../../storage/schema.ts'

export type ReceiptBundleAlgorithm = 'hmac-sha256' | 'ed25519'

export type ReceiptBundleSignOptions =
  | { algorithm: 'hmac-sha256'; secret: string | Buffer; keyId?: string }
  | { algorithm: 'ed25519'; privateKey: KeyLike | string | Buffer; keyId?: string }

export interface ReceiptBundleVerifyOptions {
  algorithm?: ReceiptBundleAlgorithm
  secret?: string | Buffer
  publicKey?: KeyLike | string | Buffer
}

export interface PortableTranscriptSlice {
  exchangeId: string
  origin: string
  finalOrigin: string
  method: string
  pathAndQuery: string
  personaHandle: string | null
  status: number
  mediaType: string
  reqHeaders: Record<string, string>
  respHeaders: Record<string, string>
  bodyPreview: string
  bodySha256: string
  durationMs: number
  capturedAt: string
}

export interface PortableReproducerStep {
  method: string
  origin: string
  pathAndQuery: string
  personaHandle: string | null
  headers: Record<string, string>
  observedStatus: number
  body?: string | null
}

export interface PortablePatchRetestProof {
  retestId: string
  verdict: 'reproduced' | 'fixed' | 'inconclusive'
  summary: string
  exchangeIds: string[]
  testedAt: string
  compositeVerdict?: CompositePatchRetestVerdict
  patchBrokeHopId?: string | null
}

export interface PortableReceiptRecord {
  findingId: string
  title: string
  severity: string
  effectiveSeverity: CanonicalSeverity
  cwe: string | null
  status: string
  disposition: FindingDisposition
  backingKind: FindingBackingKind
  origin: string
  replaySpecId: string | null
  proofKind: string | null
  proofRuntime: string | null
  proofScriptSha256: string | null
  verifiedReplaySpec?: VerifiedReplaySpecSummary & { vulnClass?: string | null }
  receipt: ProofReceipt | null
  verification: {
    confirmed: boolean
    vulnClass: string
    rule: string
    reason: string
    observed: string
    expected: string
  }
  transcriptSlices: PortableTranscriptSlice[]
  reproducer: {
    vulnClass: string
    targetOrigin: string
    steps: PortableReproducerStep[]
    commandHint: string
  }
  patchRetests: PortablePatchRetestProof[]
  recordSha256: string
}

export interface CompositeReceiptExportInput {
  findingId?: string | null
  title?: string | null
  severity?: string | null
  cwe?: string | null
  receipt: CompositeProofReceipt
  verification?: Partial<
    Pick<CompositeReceiptVerification, 'confirmed' | 'modeBVerified' | 'reason' | 'verifiedEdges'>
  >
  /** Optional actor persona handles keyed by hopId when known outside broker_exchanges. */
  hopActors?: Readonly<Record<string, string | null>>
  /** Optional hopId where a post-patch DAG retest broke the chain. */
  patchBrokeHopId?: string | null
  /** Optional post-patch retest verdict if retested. */
  patchRetestVerdict?: 'reproduced' | 'fixed' | 'inconclusive' | null
  /** Optional structured multi-hop composite verdict (`fixed` | `still_vulnerable` | `inconclusive` | `precondition_changed`). */
  compositeVerdict?: CompositePatchRetestVerdict | null
}

export interface PortableCompositeHopSummary {
  hopId: string
  order: number
  surface: HopSurface
  actor: string | null
  origin: string
  method: string | null
  pathAndQuery: string | null
  param: string | null
  claimedDelta: string
  exchangeIds: string[]
  oobEventIds: string[]
  browserTraceIds: string[]
  producedCapabilities: string[]
  consumedCapabilities: string[]
  entityId: string | null
}

export interface PortableCompositeEdgeBinding {
  kind: CausalEdgeKind
  fromHopId: string
  toHopId: string
  verified: boolean | null
  bindingDetail: {
    capabilityHandle?: string
    valueDigest?: string
    sourceExchangeId?: string
    targetExchangeId?: string
    sourceCapabilityId?: string
    derivedCapabilityId?: string
    alg?: string
    entityId?: string
    ablationExchangeIds?: string[]
    mutationKind?: string
    correlationId?: string
    channel?: 'poll_convergence' | 'oob_relay' | 'browser_trace' | 'async_job'
    oobEventId?: string
    browserTraceId?: string
    pollRecordId?: string
  }
}

export interface PortableCompositeReceiptRecord {
  chainId: string
  findingId: string | null
  title: string | null
  severity: string | null
  cwe: string | null
  terminalVulnClass: string
  replayMode: ReplayMode
  confirmed: boolean
  modeBVerified: boolean
  verificationReason: string | null
  hopCount: number
  hops: PortableCompositeHopSummary[]
  causalEdges: PortableCompositeEdgeBinding[]
  terminalImpact: {
    terminalHopId: string
    claimedImpact: string
    preChainControlExchangeIds: string[]
    postChainReadbackExchangeIds: string[]
    modeAFailureExchangeId: string | null
  }
  patchBrokeHopId: string | null
  patchRetestVerdict: 'reproduced' | 'fixed' | 'inconclusive' | null
  compositeVerdict?: CompositePatchRetestVerdict | null
  transcriptSlices: PortableTranscriptSlice[]
  recordSha256: string
}

export interface ProofReceiptExportPayload {
  schemaVersion: 1
  exportedAt: string
  runId: string
  tenantId: string
  zdrRedacted: boolean
  receiptCount: number
  findingsSummary?: {
    reportable: number
    confirmed: number
    advisories: number
    suppressed: number
    excluded: number
  }
  records: PortableReceiptRecord[]
  compositeReceipts?: PortableCompositeReceiptRecord[]
  coverageGaps: CoverageGapReport
}

export interface SignedProofReceiptBundle {
  payload: ProofReceiptExportPayload
  payloadSha256: string
  algorithm: ReceiptBundleAlgorithm
  keyId?: string
  signature: string
}

export interface ExportRunReceiptOptions {
  /** When supplied, strictly enforces tenant isolation before reading run data. */
  tenantId?: string
  /** Scrub PII (emails, SSNs, cards, phones) in addition to credentials. Defaults to ZDR env setting. */
  zdr?: boolean
  /** Cryptographic signing configuration. Defaults to HMAC-SHA256 keyed by workspace session/env secret. */
  signing?: ReceiptBundleSignOptions
  /** Actor recorded in the append-only tenant audit log. */
  actor?: string
  /** Optional multi-hop CompositeProofReceipt records to bundle alongside single-hop receipts. */
  compositeReceipts?: readonly CompositeReceiptExportInput[]
  now?: number
}

export interface VerifyProofReceiptBundleResult {
  valid: boolean
  reason?: string
  verifiedRecords: number
  verifiedCompositeRecords?: number
}

export interface ReceiptSigningKeyPair {
  privateKey: KeyObject
  publicKey: KeyObject
  keyId: string
  privateKeyPath: string
  publicKeyPath: string
}

export interface BuildPortableCompositeContext {
  secrets?: readonly NamedSecret[]
  zdr?: boolean
  exchangesById?: ReadonlyMap<string, typeof brokerExchanges.$inferSelect>
}

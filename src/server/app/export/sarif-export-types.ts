/**
 * SARIF 2.1.0 export input/output shapes, re-exported verbatim by the `sarif-export.ts` facade.
 */
import type { Finding, OwaspCategory } from '../../../domain.ts'
import type { OperatorTriageOverlay } from '../../../findings-view.ts'
import type { CompositeProofReceipt } from '../../composite-receipt.ts'
import type {
  CompositeReceiptExportInput,
  PortableCompositeReceiptRecord,
} from '../../receipt-export.ts'
import type { NamedSecret } from '../../redact.ts'

export interface SarifCodeLocation {
  repo?: string
  file: string
  startLine: number
  endLine?: number
  snippet?: string
  label?: string
}

export type SarifCompositeReceiptInput =
  | CompositeProofReceipt
  | PortableCompositeReceiptRecord
  | CompositeReceiptExportInput

export interface SarifCodeFlowOptions {
  secrets?: readonly NamedSecret[]
  zdr?: boolean
}

export interface SarifFindingInput extends Omit<
  Finding,
  | 'status'
  | 'codeLocations'
  | 'verificationTier'
  | 'fingerprintHash'
  | 'counterevidence'
  | 'confidenceRationale'
  | 'severityChangeConditions'
  | 'runtimeProofGap'
> {
  status: Finding['status'] | 'static_verified'
  verificationTier?: 'runtime_confirmed' | 'static_verified' | 'baseline_confirmed'
  verificationStatus?: string | null
  provenance?: string | null
  sourceOrigins?: string[] | null
  assetId?: string | null
  operatorTriage?: OperatorTriageOverlay | null
  hasReceipt?: boolean
  hasCompositeReceipt?: boolean
  hasOobBacking?: boolean
  replaySpecKind?: string | null
  runtimeProofGap?: string | null
  fingerprintHash?: string | null
  counterevidence?: string | null
  confidenceRationale?: string | null
  severityChangeConditions?: string | null
  codeLocations?: SarifCodeLocation[] | null
  endpoint?: string | null
  compositeReceipt?: SarifCompositeReceiptInput | null
}

export interface SarifPatchInput {
  id: string
  findingId: string
  repo: string
  status: 'draft' | 'approved' | 'rejected' | 'withheld'
  callerCompatibility?: 'attacker_only' | 'needs_operator_step' | 'breaks_callers'
  diff: string
  fixBefore?: string
  fixAfter?: string
  codeLocations?: SarifCodeLocation[] | null
  reviewNotes?: string | null
  dynamicRetestVerdict?: 'fixed' | 'reproduced' | 'skipped'
}

export interface SarifCoverageInput {
  origin: string
  category: OwaspCategory | string
  status: 'reported' | 'no_issue_found' | 'ruled_out' | 'not_applicable' | 'needs_follow_up'
  summary: string
  enforcingControl?: string | null
  proofGapReason?: string | null
  linkedFindingId?: string | null
}

export interface SarifReportingDescriptor {
  id: string
  name: string
  shortDescription: { text: string }
  fullDescription: { text: string }
  help: { text: string; markdown: string }
  defaultConfiguration: { level: 'error' | 'warning' | 'note' | 'none' }
  properties: {
    'security-severity'?: string
    tags: string[]
    precision?: 'very-high' | 'high' | 'medium' | 'low'
  }
}

export interface SarifArtifactLocation {
  uri: string
}

export interface SarifRegion {
  startLine: number
  endLine?: number
  snippet?: { text: string }
}

export interface SarifLocation {
  physicalLocation?: {
    artifactLocation: SarifArtifactLocation
    region: SarifRegion
  }
  logicalLocations?: Array<{
    name: string
    fullyQualifiedName: string
    kind: string
  }>
  message?: { text: string }
}

export interface SarifThreadFlowLocation {
  executionOrder: number
  location: SarifLocation
  kinds?: string[]
  importance?: 'essential' | 'important' | 'unimportant'
  properties?: {
    kovo: Record<string, unknown>
  }
}

export interface SarifThreadFlow {
  id: string
  message?: { text: string }
  locations: SarifThreadFlowLocation[]
}

export interface SarifCodeFlow {
  message?: { text: string }
  threadFlows: SarifThreadFlow[]
}

export interface SarifArtifactChange {
  artifactLocation: SarifArtifactLocation
  replacements: Array<{
    deletedRegion: { startLine: number; startColumn?: number; endLine?: number; endColumn?: number }
    insertedContent: { text: string }
  }>
}

export interface SarifFix {
  description: { text: string }
  artifactChanges: SarifArtifactChange[]
}

export interface SarifSuppression {
  kind: 'inSource' | 'external'
  status?: 'accepted' | 'underReview' | 'rejected'
  justification?: string
  properties?: Record<string, unknown>
}

export interface SarifResult {
  ruleId: string
  ruleIndex: number
  kind: 'fail' | 'pass' | 'notApplicable' | 'open' | 'informational' | 'review'
  level: 'error' | 'warning' | 'note' | 'none'
  message: { text: string }
  locations: SarifLocation[]
  codeFlows?: SarifCodeFlow[]
  partialFingerprints?: Record<string, string>
  fixes?: SarifFix[]
  suppressions?: SarifSuppression[]
  properties: {
    kovo: Record<string, unknown>
  }
}

export interface SarifRun {
  tool: {
    driver: {
      name: string
      fullName: string
      semanticVersion: string
      informationUri: string
      rules: SarifReportingDescriptor[]
    }
  }
  invocations: Array<{
    executionSuccessful: boolean
    endTimeUtc: string
  }>
  results: SarifResult[]
  properties: Record<string, unknown>
}

export interface SarifLog {
  $schema: 'https://json.schemastore.org/sarif-2.1.0.json'
  version: '2.1.0'
  runs: SarifRun[]
}

export interface SarifBuildInput {
  runId: string
  reportVersion: number
  goal: string
  capabilityTier: number
  scopeRevision: number
  goalRevision: number
  approvedOrigins: readonly string[]
  provenanceAllowedOrigins?: readonly string[]
  taintedFactIds?: readonly string[] | ReadonlySet<string>
  findings: readonly SarifFindingInput[]
  coverageEntries?: readonly SarifCoverageInput[]
  patches?: readonly SarifPatchInput[]
  compositeReceipts?: readonly SarifCompositeReceiptInput[]
  replaySpecShaById?: ReadonlyMap<string, string>
  approvedExchangeIds?: ReadonlySet<string>
  executionSuccessful?: boolean
  generatedAtIso?: string
  secrets?: readonly NamedSecret[]
  zdr?: boolean
  /**
   * Opt-in: also emit unverified leads as `kind: 'review'`, `level: 'none'` rows under disjoint
   * `KOVO-LEAD-*` rules. Default `false` — leads only appear as `runs[0].properties.unverifiedLeadsCount`.
   */
  includeLeads?: boolean
}

export interface ExportReportSarifOptions {
  compositeReceipts?: readonly SarifCompositeReceiptInput[]
  zdr?: boolean
  includeLeads?: boolean
}

/**
 * Public parameter / result types of the agent-script proof runner (re-exported by the
 * `agent-script-proof.ts` facade) plus the per-attempt capture record shared by its sub-modules.
 */
import type { Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import type { CompositeVerifyOptions, HostSignedTranscript } from '../../composite-receipt.ts'
import type {
  DerivedCapabilityMeta,
  DerivedCapabilityVault,
} from '../../boundary/custody/derived.ts'
import type { V8CompositeProofBundle } from '../../kernel/receipts/composite-script.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type {
  buildAgentScriptReceipt,
  ProofReceipt,
  ReceiptVerification,
  ScriptProofExchange,
} from '../../proof-receipt.ts'
import type { TerminalOracleResult } from '../../terminal-oracle-registry.ts'
import type {
  TranscriptStore,
  VerifyReason,
  VerifyRpcSessionOptions,
  VerifyTranscriptRecord,
  VerifyVerdict,
} from '../rpc/verify-rpc.ts'
import type { RetestFailureReason } from '../../retest-health.ts'
import type { WorkerBackend } from '../../runtime/sandbox/worker-backend.ts'

export interface AgentScriptProofParams {
  script: string
  runtime: 'ts'
  title?: string
  broker: RequestBroker
  grant: Grant
  backend: WorkerBackend
  runId: string
  assignmentId: string
  targetOrigins: readonly string[]
  signal: AbortSignal
  timeoutMs?: number
  canaryBroker?: CanaryBroker
  /** Shared per-run Layer-1 DerivedCapabilityVault across worker sessions. */
  capabilityVault?: DerivedCapabilityVault
  /** Alias for `capabilityVault`. */
  v8Vault?: DerivedCapabilityVault
  /** Host-enforced composite receipt verification options. */
  compositeVerifyOptions?: Omit<CompositeVerifyOptions, 'signingKey'>
  /** Explicit opt-in to run Attempt 2 and compare cross-attempt fingerprints (default: false — 1x clean host-signed replay). */
  doubleReplay?: boolean
  /** Class-aware repair hint surfaced on `claims_missing` / execution failures (default: the AuthZ usage hint). */
  usageHint?: string
  /** Run-scoped tenancy mint ledger: script `ctx.canary.mint({ purpose })` mints land where the transcript adjudicator reads them (session-local when omitted). */
  hostMintLedger?: VerifyRpcSessionOptions['hostMintLedger']
  /** Run FindingSink for host-settled universal `ctx.prove.*` confirmations (absent => verdict returned to the script only). */
  findingSink?: VerifyRpcSessionOptions['findingSink']
  /** Run exchange recorder: exchanges cited by a sink-persisted universal `ctx.prove.*` receipt persist through it. */
  exchangeRecorder?: VerifyRpcSessionOptions['exchangeRecorder']
  /** Run Plane-1 captured wire templates: `ctx.prove.*({ captureId })` request specs seed from them. */
  capturedWireStore?: VerifyRpcSessionOptions['capturedWireStore']
  /** The run's out-of-root FS sentinel view (default: the shared LabRunner's launch profile for this run). */
  fsSentinel?: VerifyRpcSessionOptions['fsSentinel']
  /** Submission oracle / vulnClass: `ctx.prove.*` calls that omit a class resolve their claim class from it. */
  defaultVulnClass?: VerifyRpcSessionOptions['defaultVulnClass']
}

export type AgentScriptVerifyReason = VerifyReason | RetestFailureReason

export interface AgentScriptVerifyVerdict extends Omit<VerifyVerdict, 'reason'> {
  reason: AgentScriptVerifyReason
}

export interface AgentScriptProofResult {
  verdict: AgentScriptVerifyVerdict
  /** Host-recorded exchanges of the last passing attempt (empty when no attempt passed). */
  exchanges: ScriptProofExchange[]
  /** Present only when the claims map onto a single-hop receipt rule AND `verifyReceipt` confirms it. */
  receipt: { receipt: ProofReceipt; verification: ReceiptVerification } | null
  /** Present when the script submits a multi-hop `CompositeProofReceipt`. */
  compositeReceipt: V8CompositeProofBundle | null
  vulnClass: string | null
  transcriptDigests: string[]
  sealedCapabilities: DerivedCapabilityMeta[]
  transcriptRecords: VerifyTranscriptRecord[]
  hostTranscript: HostSignedTranscript | null
  /** Script-declared attribution (never evidence by itself). */
  claimTitle: string | null
  severity: string | null
  description: string | null
}

/** Host-side capture of one fresh worker attempt (recorded by the attempt opener, read by the outcome builder). */
export type AgentScriptAttemptCapture = {
  claims: Record<string, unknown>[]
  transcript: TranscriptStore
  factLog: HostFactLog
  hostTranscript: HostSignedTranscript | null
  composites: V8CompositeProofBundle[]
  /** A2: host-keyed production single-hop envelope evaluator bound to this attempt's RPC session. */
  evaluateSingleHop: (
    built: NonNullable<ReturnType<typeof buildAgentScriptReceipt>>,
  ) => TerminalOracleResult
  title: string | null
  severity: string | null
  description: string | null
}

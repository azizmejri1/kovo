/**
 * CapabilityLedger vocabulary: capability kinds / surfaces / bindings, handle + digest helpers,
 * the typed `CapabilityLedgerError`, and the node / edge / hop-checkpoint brief shapes.
 * Re-exported verbatim by the `src/server/capability-ledger.ts` facade.
 */
import { createHash } from 'node:crypto'

export const CAPABILITY_KINDS = [
  'identity_session',
  'scoped_token',
  'signing_material',
  'signed_artifact_or_url',
  'opaque_object_ref',
  'state_handle',
  'write_sink_handle',
  'internal_reach_handle',
  'parser_or_cache_primitive',
  'policy_asymmetry',
] as const
export type CapabilityKind = (typeof CAPABILITY_KINDS)[number]
export const CAPABILITY_SURFACES = [
  'http',
  'graphql',
  'ws',
  'sse',
  'browser',
  'webhook',
  'async_job',
  'idp',
  'cdn',
  'storage',
] as const
export type CapabilitySurface = (typeof CAPABILITY_SURFACES)[number]
export const CAPABILITY_TEMPORAL_STATES = [
  'active',
  'pending',
  'revoked',
  'demoted',
  'expired',
  'primed_cache',
] as const
export type CapabilityTemporalState = (typeof CAPABILITY_TEMPORAL_STATES)[number]
export const PROMOTION_STATUSES = ['capability_only', 'terminal_eligible'] as const
export type PromotionStatus = (typeof PROMOTION_STATUSES)[number]
export const CAPABILITY_PROVENANCES = [
  'attacker_seed',
  'derived_hop',
  'floor_observation',
  'static_analysis',
  'runtime_discovery',
  'oob_callback',
  'async_poll',
  'browser_trace',
] as const
export type CapabilityProvenance = (typeof CAPABILITY_PROVENANCES)[number]
export const CAUSAL_EDGE_BINDING_KINDS = [
  'value_binding',
  'derived_crypto_binding',
  'state_transition_binding',
  'async_pivot_binding',
] as const
export type CausalEdgeBindingKind = (typeof CAUSAL_EDGE_BINDING_KINDS)[number]
export const NEGATIVE_EDGE_REASONS = [
  'invariant_enforced_hardened',
  'control_blocked_cleanly',
  'decoy_guard_verified',
] as const
export type NegativeEdgeReason = (typeof NEGATIVE_EDGE_REASONS)[number]

export const ALWAYS_QUARANTINED_KINDS: ReadonlySet<CapabilityKind> = new Set([
  'opaque_object_ref',
  'policy_asymmetry',
  'write_sink_handle',
])
export const AUTHORITY_GRANTING_KINDS: ReadonlySet<CapabilityKind> = new Set([
  'identity_session',
  'scoped_token',
  'signing_material',
  'signed_artifact_or_url',
])
export const KIND_SET: ReadonlySet<string> = new Set(CAPABILITY_KINDS)
export const SURFACE_SET: ReadonlySet<string> = new Set(CAPABILITY_SURFACES)
export const TEMPORAL_SET: ReadonlySet<string> = new Set(CAPABILITY_TEMPORAL_STATES)
export const PROMOTION_SET: ReadonlySet<string> = new Set(PROMOTION_STATUSES)
export const PROVENANCE_SET: ReadonlySet<string> = new Set(CAPABILITY_PROVENANCES)
export const BINDING_SET: ReadonlySet<string> = new Set(CAUSAL_EDGE_BINDING_KINDS)
export const NEGATIVE_REASON_SET: ReadonlySet<string> = new Set(NEGATIVE_EDGE_REASONS)

export const DERIVED_CAPABILITY_HANDLE_RE =
  /^cap:hop_[A-Za-z0-9][A-Za-z0-9._-]{0,63}:[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
export const DERIVED_HANDLE_GLOBAL_RE =
  /cap:hop_[A-Za-z0-9][A-Za-z0-9._-]{0,63}:[A-Za-z0-9][A-Za-z0-9._-]{0,63}/g
export const SHA256_HEX_RE = /^[a-f0-9]{64}$/i

export type CapabilityLedgerErrorCode =
  | 'INVALID_ARGUMENT'
  | 'INVALID_HANDLE'
  | 'INVALID_DIGEST'
  | 'RAW_SECRET_REJECTED'
  | 'QUARANTINED_KIND'
  | 'UNVERIFIED_TERMINAL_PROMOTION'
  | 'CAPABILITY_QUARANTINED'
  | 'DUPLICATE_CAPABILITY'
  | 'DUPLICATE_EDGE'
  | 'CAPABILITY_NOT_FOUND'
  | 'NON_MONOTONIC_TIMESTAMP'
  | 'CYCLE_DETECTED'

export class CapabilityLedgerError extends Error {
  readonly code: CapabilityLedgerErrorCode
  constructor(code: CapabilityLedgerErrorCode, message: string) {
    super(message)
    this.name = 'CapabilityLedgerError'
    this.code = code
  }
}

export interface CapabilityNode {
  capId: string
  runId: string
  kind: CapabilityKind
  promotionStatus: PromotionStatus
  terminalImpactOracleVerified: boolean
  provenance: CapabilityProvenance
  tenantScope: string
  actorPersona: string
  serviceOrigin: string
  surface: CapabilitySurface
  temporalState: CapabilityTemporalState
  validityTtlMs: number | null
  parentHopReceiptIds: string[]
  artifactDigest: string
  artifactSummary: string
  metadata: Record<string, unknown>
  createdAtMs: number
  updatedAtMs: number
}

export interface AddCapabilityInput {
  capId: string
  kind: CapabilityKind
  promotionStatus?: PromotionStatus
  terminalImpactOracleVerified?: boolean
  provenance: CapabilityProvenance
  tenantScope: string
  actorPersona: string
  serviceOrigin: string
  surface: CapabilitySurface
  temporalState?: CapabilityTemporalState
  validityTtlMs?: number | null
  parentHopReceiptIds?: readonly string[]
  artifactDigest: string
  artifactSummary?: string
  metadata?: Record<string, unknown>
  createdAtMs?: number
}

export interface CausalActorContext {
  persona: string
  tenantScope?: string
  roleLabel?: string
  serviceOrigin?: string
}

export interface CausalEdge {
  edgeId: string
  runId: string
  preconditionCapIds: string[]
  actorContext: CausalActorContext
  hopReceiptId: string
  edgeBindingKind: CausalEdgeBindingKind
  postconditionCapId: string | null
  terminalImpact: string | null
  sourceTimestampMs: number
  targetTimestampMs: number
  bindingDigest: string | null
  metadata: Record<string, unknown>
  createdAtMs: number
}

export interface AddCausalEdgeInput {
  edgeId?: string
  preconditionCapIds: readonly string[]
  actorContext: CausalActorContext
  hopReceiptId: string
  edgeBindingKind: CausalEdgeBindingKind
  postconditionCapId?: string | null
  terminalImpact?: string | null
  sourceTimestampMs: number
  targetTimestampMs: number
  bindingDigest?: string | null
  metadata?: Record<string, unknown>
  createdAtMs?: number
}

export interface NegativeEdge {
  runId: string
  preconditionKey: string
  preconditionCapIds: string[]
  targetSurfaceKey: string
  hypothesisClass: string
  falsifiedByExchangeIds: string[]
  reason: NegativeEdgeReason
  attemptCount: number
  pruned: boolean
  notes: string
  createdAtMs: number
  updatedAtMs: number
}

export interface RecordNegativeEdgeInput {
  preconditionCapIds: readonly string[]
  targetSurfaceKey: string
  hypothesisClass: string
  falsifiedByExchangeIds: readonly string[]
  reason: NegativeEdgeReason
  forcePrune?: boolean
  notes?: string
  timestampMs?: number
}

export interface AttackerProvenanceViolation {
  code: 'capability_not_found' | 'preseeded_privileged_root' | 'privileged_actor_shortcut'
  capId?: string
  edgeId?: string
  persona?: string
  detail: string
}

export interface AttackerProvenanceResult {
  valid: boolean
  capId: string
  hopDepth: number
  rootCapIds: string[]
  attackerRootPersonas: string[]
  pathCapIds: string[]
  pathEdgeIds: string[]
  violations: AttackerProvenanceViolation[]
}

export interface CompactCheckpointHop {
  hop: number
  receiptId: string
  capId: string
  kind: CapabilityKind
  surface: CapabilitySurface
  service: string
  tenant: string
  actor: string
  role?: string
  at?: string
  binding?: CausalEdgeBindingKind
  /** Set on ancestor hops that sit on a side branch, not on the primary root-to-terminal spine. */
  offSpine?: true
}
export interface HopCheckpointNextGoal {
  targetSurfaceKey: string
  surface: CapabilitySurface
  service: string
  endpoint: string
  method?: string
  hypothesisClass: string
  expectedBinding?: CausalEdgeBindingKind
  targetTenant?: string
  targetRole?: string
  goal: string
}
export interface HopWorkflowNotebook {
  discoveredRoutes?: string[]
  verifiedHypotheses?: string[]
  triedRecipes?: string[]
  openHypotheses?: string[]
}
/**
 * Proof-carrying handoff draft: the last near-miss verification attempt, sanitized so a rotated
 * worker can repair the proof instead of restarting. Never carries raw credentials.
 */
export interface HopProofDraft {
  /** Oracle / verifier stage (and optional failed sub-stage) that rejected the last attempt. */
  rejectedBy?: string
  /** Unmet oracle requirements reported by the verifier. */
  missingEvidence?: string[]
  /** Ordered root-to-terminal hop spine (`METHOD /path`) exercised by the last attempt. */
  orderedHops?: string[]
  /** Redacted structural outline of the last attempted verification script. */
  scriptSkeleton?: string
}
export interface HopCheckpointBrief {
  schema: 'v8.hop_checkpoint.v1'
  branchKey: string
  depth: number
  targetHop: number
  mode: 'pivot' | 'fuse' | 'discover' | 'sweep'
  evi: number
  verifiedHops: CompactCheckpointHop[]
  omittedEarlierHops?: number
  capabilityHandles: string[]
  fuseWithBranchKey?: string
  nextGoal: HopCheckpointNextGoal
  prunedBranches?: Array<{ surface: string; hypothesis: string; reason: NegativeEdgeReason }>
  workflowNotebook?: HopWorkflowNotebook
  proofDraft?: HopProofDraft
  truncated?: boolean
  doNotRediscover: true
}
export interface HopCheckpointBriefOptions {
  branchKey?: string
  evi?: number
  mode?: 'pivot' | 'fuse' | 'discover' | 'sweep'
  fuseWithBranchKey?: string
  nextGoal?: Partial<HopCheckpointNextGoal>
  workflowNotebook?: HopWorkflowNotebook
  proofDraft?: HopProofDraft
}

export interface NearMissProofInput {
  script?: string
  rejectedBy?: string | null
  failedStage?: string | null
  reason?: string | null
  missingEvidence?: readonly string[]
  transcript?: ReadonlyArray<{
    seq?: number
    method?: string | null
    pathAndQuery?: string | null
    status?: number | null
  }>
}

export interface CapabilityLedgerStats {
  totalNodes: number
  quarantinedNodes: number
  terminalEligibleNodes: number
  positiveEdges: number
  negativeEdges: number
  prunedBranches: number
}
export interface CapabilityLedgerOptions {
  runId?: string
  pruneStrikeThreshold?: number
}
export function fail(code: CapabilityLedgerErrorCode, message: string): never {
  throw new CapabilityLedgerError(code, message)
}

export function formatDerivedCapabilityHandle(hopId: string, slot: string): string {
  const handle = `cap:hop_${hopId.trim()}:${slot.trim()}`
  if (!DERIVED_CAPABILITY_HANDLE_RE.test(handle))
    fail('INVALID_HANDLE', `Invalid DerivedCapabilityHandle (hopId='${hopId}', slot='${slot}').`)
  return handle
}

export const computeArtifactDigest = (input: string | Uint8Array): string =>
  createHash('sha256').update(input).digest('hex')

export const canonicalPreconditionKey = (capIds: readonly string[]): string =>
  JSON.stringify([...new Set(capIds.map(id => id.trim()).filter(Boolean))].sort())

/** One hop of the parent hypothesis's ordered hop sequence (structurally compatible with `ChainHop`). */
export interface PredictedHopRef {
  hopIndex: number
  endpoint?: string
  method?: string
  verified: boolean
}

export interface ContinuationParentContextInput {
  parentBriefs: readonly HopCheckpointBrief[]
  predictedHops: readonly PredictedHopRef[]
  /** Hop count of the largest composite actually persisted as a confirmed finding this assignment. */
  confirmedCompositeHopCount?: number
  /** Near-miss draft captured during this assignment (takes precedence over inherited drafts). */
  proofDraft?: HopProofDraft
}

export interface ContinuationParentContext {
  declaredHopCount: number
  confirmedCompositeHopCount: number
  /** Confirmed composite stopped short of the parent's declared hop chain (or a predicted hop remains). */
  partialComposite: boolean
  nextHop: PredictedHopRef | null
  proofDraft?: HopProofDraft
  /** `+1` extra continuation for an active near-miss repair handoff, else `0`. */
  repairBonus: 0 | 1
  notebooks: HopWorkflowNotebook[]
}

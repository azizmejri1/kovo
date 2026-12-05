/**
 * Shared pure TypeScript interfaces for the C17 Swarm + Matrix Sweep + Verification Engine.
 *
 * Holds the minimal surviving structural types formerly spread across the retired v9–v11
 * waterfall modules (`asset-triage`, `causal-autocompiler`, `lead-market`, `workflow-synthesizer`,
 * `prove-hypothesis-types`, `domain-state-materializer`). Pure type declarations only — zero runtime code.
 */
import type { z } from 'zod'
import type { httpChainReplaySpecSchema } from '../../replay-spec.ts'
import type { CausalEdgeBinding } from '../composite-receipt.ts'
import type { ExtractedRolePremise } from '../discovery/audit/policy-model-extractor.ts'
import type { FrontierStoreOptions } from '../storage/repos/frontier-store.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'

export type SecurityInvariantKind =
  | 'tenant_isolation'
  | 'privilege_boundary'
  | 'credential_revocation'
  | 'state_conservation'
  | 'trust_boundary_forgery'
  | 'input_execution_safety'

export interface SecurityInvariant {
  readonly id: string
  readonly kind: SecurityInvariantKind
  readonly targetRouteKeys: readonly string[]
  readonly requiredEvidence: readonly string[]
  readonly priority: number
}

export interface CrossServiceSecretFlow {
  readonly identifier: string
  readonly kind: string
  readonly services: readonly string[]
}

export type HighSignalLeadKind = 'confirmed_config_match' | 'high_sibling_diff'

export interface CodeAuditHypothesis {
  readonly id: string
  readonly origin?: string
  readonly method?: string
  readonly pathTemplate?: string
  readonly routeOrAction?: string
  readonly file?: string
  readonly line?: number
  readonly sinkKind?: string
  readonly authCheck?: string
  readonly ownershipCheck?: string
  readonly assetKey?: string
  readonly category?: string
  readonly priority?: number
  readonly summary: string
  readonly detail?: string
  readonly leadSignal?: HighSignalLeadKind
}

export type HypothesisEvidenceSource =
  | 'static_matrix'
  | 'sibling_diff'
  | 'sca_config'
  | 'llm_audit'
  | 'data_access_obligation'
export type CodeGuidedAuthState = 'anon' | 'self_register' | 'user' | 'cross_tenant' | 'admin'

/** Defensive QA verification guidance attached to a code-guided dossier (zero exploit payloads). */
export interface VerificationHint {
  readonly requiredHeaders?: readonly string[]
  readonly actionId?: string
  readonly selfRegisterEndpoint?: string
  readonly controlVsVariant?: string
  readonly inspectSignal?: string
}
/** Backwards-compatible extension of `CodeAuditHypothesis` carrying rich code-guided dossier fields. */
export interface CodeGuidedHypothesis extends CodeAuditHypothesis {
  readonly appId?: string
  readonly basePath?: string
  readonly anomalyKind?: string
  readonly authStrength?: string
  readonly relatedFiles?: readonly string[]
  readonly evidenceSource: HypothesisEvidenceSource
  readonly authState?: CodeGuidedAuthState
  readonly verificationHint?: VerificationHint
  /** sca_config only (advisory package name). */
  readonly packageName?: string
  readonly advisoryId?: string
  /** Explicit role-restriction premise (`intra_tenant_rbac_bfla` sibling RBAC divergence dossiers only). */
  readonly rolePremise?: ExtractedRolePremise
}

export interface CrownJewelAsset {
  readonly assetId: string
  readonly category: string
  readonly title: string
  readonly origins: readonly string[]
  readonly routes: readonly GridRoute[]
  readonly principals: readonly GridPrincipal[]
  readonly invariants: readonly SecurityInvariant[]
  readonly crossServiceSecretFlows: readonly CrossServiceSecretFlow[]
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly asymmetryCount: number
  readonly score: number
}

export interface DerivedCryptoBindingRecord {
  kind: 'hmac' | 'hash'
  alg?: string
  inputHandles: string[]
  outputHandle: string
  bindingLocation?: string
}

export interface BrokerExchangeRecord {
  exchangeId: string
  seq: number
  timestamp?: number
  origin: string
  method: string
  path: string
  status: number
  query?: Record<string, string>
  headers?: Record<string, string>
  body?: unknown
  personaId?: string
  consumedCapabilities?: string[]
  mintedCapabilities?: string[]
  derivedCryptoBindings?: DerivedCryptoBindingRecord[]
  responseJson?: unknown
  isRaceBurst?: boolean
  hostExchangeId?: string
  responseHeaders?: Record<string, string>
  responseBody?: string
}

export interface CapabilityNodeRecord {
  capabilityId: string
  handle?: string
  kind?: string
  mintedByExchangeId?: string
  bindingLocation?: string
  sourceSelector?: string
  consumedByExchangeIds?: string[]
  consumedByExchangeId?: string
  secretValueForRedaction?: string
  derivation?: { kind: 'hmac' | 'hash'; alg?: string; inputHandles: string[] }
}

export type ImpactTier =
  | 'privileged_state_mutation'
  | 'resource_mutation'
  | 'read_disclosure'
  | 'intermediate'
export type CompiledReplaySpec = z.output<typeof httpChainReplaySpecSchema>

export interface ReplayRequestDescriptor {
  origin: string
  method: string
  path: string
  query?: Record<string, string>
  headers?: Record<string, string>
  body?: unknown
  personaId?: string
}

export interface CompiledHop {
  hopId: string
  exchangeId: string
  hostExchangeId?: string
  seq: number
  origin: string
  method: string
  path: string
  status: number
  personaId?: string
  consumedCapabilities: string[]
  mintedCapabilities: string[]
  derivations: DerivedCryptoBindingRecord[]
}

export interface TerminalCandidateRank {
  exchangeId: string
  score: number
  impactTier: ImpactTier
  provenanceDepth: number
  signals: string[]
}

export interface ReadbackDescriptor {
  source: 'observed' | 'synthesized'
  exchangeId?: string
  hostExchangeId?: string
  request: ReplayRequestDescriptor
  expectedStatus: number[]
}

export interface TerminalSelection {
  exchangeId: string
  hostExchangeId?: string
  origin: string
  method: string
  path: string
  status: number
  resourceFamily: string
  impactTier: ImpactTier
  forced: boolean
  elevatedFromReadExchangeId?: string
  candidateRanking: TerminalCandidateRank[]
  readbacks: { preMutation?: ReadbackDescriptor; postMutation?: ReadbackDescriptor }
}

export interface ControlDescriptor {
  source: 'observed' | 'synthesized'
  exchangeId?: string
  hostExchangeId?: string
  observedStatus?: number
  request: ReplayRequestDescriptor
  expectedStatus: number[]
  nextActionDenial?: 'auth_redirect' | 'rsc_auth_denial'
  semanticDenialOutcome?: 'denied' | 'not_found'
}

export interface CompileDiagnostics {
  maxDepth: number
  cycleBreaks: Array<{ atExchangeId: string; backEdgeToExchangeId: string; capabilityId: string }>
  depthTruncations: Array<{ atExchangeId: string; requestedDepth: number; capabilityId: string }>
  prunedExchangeCount: number
  prunedExchangeIds: string[]
  redactedSecretCount: number
  droppedCredentialHeaders: string[]
}

export interface CompiledReplayDraft {
  replaySpec: CompiledReplaySpec
  causalEdges: CausalEdgeBinding[]
  hops: CompiledHop[]
  terminal: TerminalSelection
  control: ControlDescriptor
  kovoVerifySnippet: string
  diagnostics: CompileDiagnostics
}

export type LeadOracleKind =
  | 'authz'
  | 'injection'
  | 'oob_ssrf'
  | 'browser_xss'
  | 'race_conservation'
  | 'crypto_replay'
  | 'sca_corroborated'
  | 'workflow_logic'

export interface ExecutableLeadInput {
  readonly id?: string
  readonly operationKey: string
  readonly origin: string
  readonly method?: string
  readonly pathTemplate?: string
  readonly vulnClass: string
  readonly targetOracle: LeadOracleKind
  readonly expectedValue?: number
  readonly expectedCostUsd?: number
  readonly evidenceStrength?: number
  readonly requiredPersonas?: readonly string[]
  readonly handlerFileLine?: string
  readonly obligationKind?: string
  readonly missingCheck?: string
  readonly summary: string
  readonly source?: string
  readonly specialistId?: string
  readonly parentLeadId?: string
}

export type EntityPurpose = 'victim_seed' | 'attacker_mutation' | 'control' | 'parent_fk'
export type EntityHandleScope = 'proof_plan' | 'world_seed'
export type EntityRecipeSource =
  | 'wire_exemplar'
  | 'observed_create'
  | 'flash_mint_spec'
  | 'explicit'

export interface ProofOperationRef {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: unknown
  readonly query?: Readonly<Record<string, string>>
  readonly slotPath?: string
  readonly operationKey?: string
}

export interface EntityRecipe {
  readonly entityKind: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly contentType?: string
  readonly bodyTemplate?: unknown
  readonly canarySlot?: string
  readonly readbackPath?: string
  readonly source: EntityRecipeSource
}

export interface BoundEntityHandle {
  readonly entityId: string
  readonly entityKind: string
  readonly canary: string
  readonly createExchangeId: string
  readonly anchorExchangeId: string
  readonly readbackExchangeId?: string
  readonly createHasEchoJson: boolean
  readonly tenant: string
  readonly persona: string
  readonly purpose: EntityPurpose
  readonly scope: EntityHandleScope
  readonly planId: string
}

export interface BaselineHandle {
  readonly victimListExchangeId: string
  readonly attackerListExchangeId: string
  readonly victimBaselineId: string
  readonly entityKind: string
}

export interface ScopedProofLedger {
  readonly planId: string
  readonly handles: readonly BoundEntityHandle[]
  readonly baselines: readonly BaselineHandle[]
  readonly referencedWorldSeeds: readonly BoundEntityHandle[]
}

export interface CanaryDagNode {
  readonly nodeId?: string
  readonly parentNodeId?: string | null
  readonly depth?: number
  readonly resourceId: string
  readonly entity: string
  readonly canary?: string
  readonly tenancyCanary: string
  readonly createdExchangeId: string
  readonly attestExchangeId?: string
  readonly tenantId: string
  readonly ownerPrincipalId: string
  readonly parentEntityId?: string
  readonly scope?: EntityHandleScope
}

export interface WorldSetupResponse {
  readonly status: number
  readonly exchangeId: string
  readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string
}

export interface WorldSetupRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
  readonly principalId: string
  readonly arm?: 'setup' | 'control'
  readonly followRedirects?: boolean
}

export type WorldSetupTransport = (req: WorldSetupRequest) => Promise<WorldSetupResponse>

export type AssetFrontierStoreOptions = FrontierStoreOptions

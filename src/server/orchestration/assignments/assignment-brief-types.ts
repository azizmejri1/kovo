/**
 * Assignment brief budgets and input/output contract types (split from `assignment-brief.ts`).
 */

import type { CodeDataflowSlice } from '../../discovery/graph/program-graph.ts'
import type { PersonaMembershipInput, PersonaPrivilegeTier } from '../../persona-privilege.ts'

export const ASSIGNMENT_BRIEF_MAX_BYTES = 1536
/** Hard ceiling for any brief (compact or expanded with a code slice / hop checkpoint). */
export const ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE = 4096
/** Default budget for the rendered dataflow slice inside a brief. */
export const ASSIGNMENT_BRIEF_CODE_MAX_BYTES = 600
/** Budget when the coordinator asks for the expanded slice (`codeExpansion: 'full'`). */
export const ASSIGNMENT_BRIEF_CODE_EXPANDED_BYTES = 1600
/** Hard ceiling for an embedded v8 hop-checkpoint brief inside an assignment brief. */
export const ASSIGNMENT_BRIEF_HOP_CHECKPOINT_MAX_BYTES = 2048
export const HOP_CHECKPOINT_SCHEMA_V1 = 'v8.hop_checkpoint.v1' as const

export type MissionKind =
  | 'det_lead_upgrade'
  | 'workflow_skip'
  | 'business_logic'
  | 'chain_step_2'
  | 'multihop_chain'
  | 'second_order'
  | 'class_scan'

export interface AssignmentBriefRoute {
  /** Optional origin URL when routes span multiple approved public origins. */
  origin?: string
  method: string
  /** Path template only; any query string or fragment is stripped before rendering. */
  path: string
  /** Parameter NAMES only. Values are never rendered. */
  params?: readonly string[]
  /** Query | json | form | path | header | xml | graphql_var | ... */
  encoding?: string
  csrfRequired?: boolean
  /** Optional deterministic risk score (0-100) used for ordering. */
  riskScore?: number
}

export interface AssignmentBriefPersona {
  handle: string
  role?: string
  /** Optional explicit privilege level from PersonaVault config. */
  privilege?: string | null
  /** Optional explicit tenant identifier from PersonaVault config. */
  tenant?: string | null
  tenantRef?: string | null
  tenants?: readonly string[] | null
  memberships?:
    | readonly (string | PersonaMembershipInput)[]
    | Readonly<Record<string, string>>
    | null
  /** Original configured persona index used for deterministic same-tier tie-breaking. */
  configIndex?: number
  /** Resource IDs harvested for this persona (never tokens/cookies). */
  harvestedIds?: readonly string[]
}

export interface AssignmentBriefBaseline {
  status?: number
  topLevelKeys?: readonly string[]
  /** Short numeric/state fields only (counts, quantities, flags, enum states). */
  sampleNumericOrStateFields?: Record<string, string | number | boolean>
}

export interface AssignmentBriefConfirmedRef {
  method: string
  path: string
  param?: string | null
  cwe?: string | null
  origin?: string | null
  /** Read-only finding id so a worker can cite a confirmed floor finding as a chain primitive. */
  findingId?: string | null
}

export interface AssignmentBriefDetLead {
  probeClass: string
  exchangeId?: string | null
  signalSummary: string
  verifyFailureReason?: string | null
}

/**
 * Explicit settlement proof obligation for a hypothesis route: the exact mounted route, the
 * declared input names, the authorization context and the sink expression. Names only — never
 * values, bodies or secrets — so a specialist can build the replay spec without re-reading the
 * graph or guessing the route shape.
 */
export interface AssignmentBriefProofObligation {
  /** `METHOD /mounted/path` (as extracted), or a bare path. */
  route: string
  method?: string
  /** Parameter NAMES only. */
  params?: readonly string[]
  /** `guarded` / `unguarded` from the mounted middleware chain. */
  auth?: string
  /** `sinkKind@file:line` of the dataflow terminus. */
  sink?: string
  /** `route -> ... -> sink` hop locations, already bounded by the caller. */
  chain?: string
  /** Exact control actor for the differential (persona handle). */
  controlPersona?: string
  /** Exact variant actor for the differential (persona handle). */
  variantPersona?: string
  /** Explicit deliverable: invoke kovo_verify(<tool>) or record a coded proofGapReason. */
  deliverable?: string
}

export interface AssignmentBriefCheckpointHop {
  hop: number
  receiptId: string
  /** Opaque `cap:...` handle only; raw secret values are scrubbed/replaced. */
  capId: string
  kind?: string
  surface?: string
  service?: string
  tenant?: string
  actor?: string
  role?: string
  at?: string
  binding?: string
}

export interface AssignmentBriefCheckpointNextGoal {
  targetSurfaceKey?: string
  surface?: string
  service?: string
  endpoint: string
  method?: string
  hypothesisClass?: string
  expectedBinding?: string
  targetTenant?: string
  targetRole?: string
  goal: string
}

export interface AssignmentBriefPrunedBranch {
  surface: string
  hypothesis?: string
  reason: string
}

export interface AssignmentBriefWorkflowNotebook {
  discoveredRoutes?: readonly string[]
  verifiedHypotheses?: readonly string[]
  triedRecipes?: readonly string[]
  openHypotheses?: readonly string[]
}

export interface AssignmentBriefHopCheckpoint {
  schema?: string
  branchKey: string
  depth: number
  targetHop?: number
  mode?: 'pivot' | 'fuse' | 'discover' | 'sweep'
  evi?: number
  verifiedHops?: readonly AssignmentBriefCheckpointHop[]
  omittedEarlierHops?: number
  /** Opaque `cap:...` handles only; raw secrets are scrubbed. */
  capabilityHandles?: readonly string[]
  fuseWithBranchKey?: string
  nextGoal: AssignmentBriefCheckpointNextGoal
  prunedBranches?: readonly AssignmentBriefPrunedBranch[]
  workflowNotebook?: AssignmentBriefWorkflowNotebook
  /** Always rendered as `true` so specialists continue from parent hops instead of rediscovering Hop 1. */
  doNotRediscover?: true
}

export interface RenderedHopCheckpoint {
  schema: string
  branchKey: string
  depth: number
  targetHop: number
  mode: 'pivot' | 'fuse' | 'discover' | 'sweep'
  evi?: number
  verifiedHops: AssignmentBriefCheckpointHop[]
  omittedEarlierHops?: number
  capabilityHandles: string[]
  fuseWithBranchKey?: string
  nextGoal: AssignmentBriefCheckpointNextGoal
  prunedBranches?: AssignmentBriefPrunedBranch[]
  workflowNotebook?: {
    discoveredRoutes?: string[]
    verifiedHypotheses?: string[]
    triedRecipes?: string[]
    openHypotheses?: string[]
  }
  doNotRediscover: true
}

export interface FittedHopCheckpointResult {
  checkpoint: RenderedHopCheckpoint
  bytes: number
  truncated: boolean
}

export interface AssignmentBriefInput {
  missionKind: MissionKind
  origin: string
  routes?: readonly AssignmentBriefRoute[]
  linkedRoutes?: readonly AssignmentBriefRoute[]
  personas?: readonly AssignmentBriefPersona[]
  baseline?: AssignmentBriefBaseline
  alreadyConfirmedOnOrigin?: readonly AssignmentBriefConfirmedRef[]
  detLead?: AssignmentBriefDetLead
  /**
   * Compact white-box dataflow slice for the hypothesis route (built with
   * `buildCodeDataflowSlice`). Always hard-truncated before rendering.
   */
  codeSlice?: CodeDataflowSlice
  /**
   * Bounded v8 multi-hop checkpoint (`<= 2 KB`, opaque `cap:...` handles, verified parent hops,
   * next-hop pivot target, `doNotRediscover: true`). Always scrubbed and fitted before rendering.
   */
  hopCheckpoint?: AssignmentBriefHopCheckpoint
  /** One explicit proof obligation naming the route, auth context and sink chain. */
  proofObligation?: AssignmentBriefProofObligation
  /**
   * `compact` (default, 600 B slice, 1536 B brief) or `full` (1600 B slice, 4096 B brief) when
   * the planner/coordinator explicitly asks to expand the code evidence.
   */
  codeExpansion?: 'compact' | 'full'
  /** 1 hypothesis cluster (1-3 linked routes) or 1 det_lead, by default. */
  targetCount?: number
  turnBudget?: number
  /** Approved public origins for multi-service / cross-origin investigations. */
  publicOrigins?: readonly string[]
  /** Count of sealed capabilities already present in the run's CapabilityLedger. */
  sealedCapabilityCount?: number
  /** When true (or `KOVO_DECOUPLED_PROOF_PIPELINE=1`), omit `kovo_verify` boilerplate from the brief. */
  decoupledProofPipeline?: boolean
}

export interface AssignmentBriefResult {
  text: string
  bytes: number
  truncated: boolean
}

/**
 * Route evidence the settlement phase must name before a worker may conclude. `params` are
 * parameter NAMES only — values are never rendered, matching the brief's no-secret invariant.
 */
export interface SettlementSpecTarget {
  method: string
  /** Path template or observed request path; query string/fragment is stripped. */
  path: string
  params?: readonly string[]
  origin?: string
}

export interface AssignmentBriefMultiHopContract {
  attackerOriginRule: string
  continueChainRule: string
  optionalHelpers?: string
  modeATsRecipe: string
}

export interface WorkingState {
  publicOrigins: string[]
  routes: AssignmentBriefRoute[]
  linked: AssignmentBriefRoute[]
  personas: Array<{
    handle: string
    role?: string
    roleTier: PersonaPrivilegeTier
    elevated: boolean
    multiTenant: boolean
    revokedStale: boolean
    harvestedIds: string[]
  }>
  baseline?: { status?: number; keys: string[]; sample: Array<[string, string | number | boolean]> }
  confirmed: Array<Record<string, unknown>>
  detLead?: Record<string, unknown>
  code?: CodeDataflowSlice
  codeBudget: number
  hopCheckpoint?: RenderedHopCheckpoint
  hopCheckpointBudget: number
  multiHopProofContract?: AssignmentBriefMultiHopContract
  multiHopContractCompacted: boolean
  proofObligation?: Record<string, unknown>
  coverageContract?: string
}

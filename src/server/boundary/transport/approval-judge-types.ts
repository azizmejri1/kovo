import type { ApprovalPolicy } from '../../../domain.ts'
import type { LeaseMatchContext } from '../../approval-pattern.ts'
import type { EnvironmentMode } from '../../core/scope/policy.ts'
import type { MultipartRequestKind } from './approval-judge-request-shape.ts'

export type ApprovalPolicyMode = ApprovalPolicy
export type ApprovalDecisionKind = 'approve' | 'escalate_human' | 'deny'
export type ApprovalDecidedBy =
  | 'auto-review:rule'
  | 'auto-review:judge'
  | 'auto-review:policy'
  | 'auto-review:local-lab'
  | 'auto-review:environment'
  | 'auto-yolo'
  | 'operator'
export type ApprovalRiskLevel = 'low' | 'medium' | 'high'

export type SafetyJudgeLlmCall = (prompt: {
  systemPrompt: string
  userPrompt: string
}) => Promise<string>

export type ApprovalLeaseAuthorizer = (
  origin: string,
  method: string,
  pathAndQuery: string,
  personaHandle?: string | null,
  context?: LeaseMatchContext,
) => boolean

/**
 * Canonical host-assembled facts for a single Tier-3 approval evaluation (`R3-03`).
 * Built once from request structure + mutation classification and passed to both
 * `authorizeStateChange` and `evaluateTier3Approval` so callers cannot drift on
 * `hostFloor`, `isStructuralMutation`, `mutationKind`, override carriers, or compression.
 */
export interface ApprovalRequestFacts {
  origin: string
  method: string
  effectiveMethod: string
  pathAndQuery: string
  personaHandle?: string | null
  bodyPreview?: string | null
  headers?: Record<string, string>
  hasMultipart: boolean
  multipartKind: MultipartRequestKind
  isRceProof: boolean
  isRaceBurst: boolean
  hasCompressedBody: boolean
  hasMethodOverride: boolean
  isStructuralMutation?: boolean
  mutationKind?: string
  hostFloor: ApprovalRiskLevel
  environmentMode?: EnvironmentMode | null
  confirmedGraphqlEndpoints?: readonly string[]
}

export type ApprovalFailSafeReason =
  | 'judge_offline'
  | 'judge_unconfigured'
  | 'judge_provider_rate_limited'
  | 'judge_provider_quota'
  | 'judge_provider_auth'
  | 'judge_provider_server'
  | 'judge_provider_stall'
  | 'judge_provider_stream_drop'
  | 'judge_provider_context_overflow'
  | 'judge_invalid_response'
  | 'judge_provider_unavailable'

export interface Tier3ApprovalEvaluation {
  decision: ApprovalDecisionKind
  decidedBy: ApprovalDecidedBy
  riskLevel: ApprovalRiskLevel
  reason: string
  /** Optional explicit policy explanation when Stage 2 auto_review normalizes a low/medium verdict. */
  policyNote?: string
  /** Raw decision returned by the Stage 2 Safety Judge before host policy normalization. */
  originalJudgeDecision?: ApprovalDecisionKind
  /** Raw riskLevel explicitly returned by the Stage 2 Safety Judge (`null` if omitted or invalid). */
  originalRiskLevel?: ApprovalRiskLevel | null
  /** Effective host-derived risk floor enforced during Stage 2 evaluation. */
  hostFloor?: ApprovalRiskLevel
  usedLlm: boolean
  stage:
    | 'strict'
    | 'yolo'
    | 'environment_contract'
    | 'approved_pattern'
    | 'local_lab'
    | 'hard_escalation'
    | 'benign_fast_path'
    | 'safety_judge'
    | 'fail_safe'
  /** Structured flag distinguishing Safety Judge outage/misconfiguration from normal risk escalation. */
  failSafe?: boolean
  /** Machine-readable fail-safe cause for UI badges, audit records, and reports. */
  failSafeReason?: ApprovalFailSafeReason
  /** Redacted diagnostic summary when the Safety Judge failed safe. */
  failSafeDetail?: string
  /** Number of Stage-2 Safety Judge LLM attempts executed (1 normal, 2 after bounded transient retry). */
  judgeAttempts?: number
}

const RISK_LEVEL_RANK: Record<ApprovalRiskLevel, number> = {
  low: 0,
  medium: 1,
  high: 2,
}

export function maxApprovalRiskLevel(
  a: ApprovalRiskLevel,
  b: ApprovalRiskLevel,
): ApprovalRiskLevel {
  return RISK_LEVEL_RANK[a] >= RISK_LEVEL_RANK[b] ? a : b
}

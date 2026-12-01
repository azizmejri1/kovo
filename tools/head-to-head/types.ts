/**
 * Shared types and DeepSeek V4.1 Flash model-policy lock for the
 * Head-to-Head Comparison Harness (`kovo-v9` vs. `strix` vs. `shannon`).
 *
 * All scanner findings normalize into `UnifiedFinding`, which directly extends
 * `KovoBenchFinding` from `scripts/kovobench-adjudicate.ts` so normalized outputs
 * pipe into the 3-stage KB-1 adjudication pipeline with zero schema glue.
 */
import type {
  AdjudicationOutcome,
  AdjudicationReport,
  AdjudicationVerdict,
  HandlerSource,
  KovoBenchFinding,
  PairedCommitOracle,
  ReplaySpec,
} from '../../scripts/kovobench-adjudicate.ts'

export type {
  AdjudicationOutcome,
  AdjudicationReport,
  AdjudicationVerdict,
  HandlerSource,
  KovoBenchFinding,
  PairedCommitOracle,
  ReplaySpec,
}

export const TOOL_NAMES = ['kovo-v9', 'strix', 'shannon'] as const
export type ToolName = (typeof TOOL_NAMES)[number]

export const MODEL_PROVIDER_IDS = ['openscale', 'morph', 'openrouter'] as const
export type ModelProviderId = (typeof MODEL_PROVIDER_IDS)[number]

export const HEAD_TO_HEAD_MODES = ['dry-run', 'run', 'score'] as const
export type HeadToHeadMode = (typeof HEAD_TO_HEAD_MODES)[number]

export const DEEPSEEK_V41_FLASH_POLICY_LABEL = 'DeepSeek V4.1 Flash ONLY (OpenScale -> Morph -> OpenRouter)'

/**
 * Strict allowlist pattern for DeepSeek V4.1 Flash model identifiers across
 * OpenScale, Morph Ultra, OpenRouter, and LiteLLM-prefixed variants.
 * Any non-DeepSeek V4.1 Flash model (Claude, Gemini, OpenAI, etc.) fails closed.
 */
const ALLOWED_DEEPSEEK_V41_FLASH_RE =
  /^(?:(?:openai|openrouter|opencode-go|openscale|morph|deepseek)\/)?(?:deepseek\/)?(?:deepseek[-_]?v?4\.?1[-_]?flash(?:[-_.:][a-z0-9._-]+)?|morph[-_]?dsv41flash(?:[-_.:][a-z0-9._-]+)?)$/i

export class ModelPolicyViolationError extends Error {
  readonly requestedModel: string
  constructor(requestedModel: string) {
    super(
      `Model policy violation: "${requestedModel}" is forbidden. `
        + 'Head-to-head scanner execution is hard-locked to DeepSeek V4.1 Flash ONLY.',
    )
    this.name = 'ModelPolicyViolationError'
    this.requestedModel = requestedModel
  }
}

/** Returns true iff `modelId` is an allowed DeepSeek V4.1 Flash identifier. */
export function isAllowedDeepSeekV41FlashModel(modelId: string): boolean {
  const trimmed = modelId.trim()
  if (trimmed.length === 0) return false
  return ALLOWED_DEEPSEEK_V41_FLASH_RE.test(trimmed)
}

/** Fail-closed assertion enforcing the DeepSeek V4.1 Flash ONLY lock. */
export function assertDeepSeekV41FlashModel(modelId: string): string {
  const trimmed = modelId.trim()
  if (!isAllowedDeepSeekV41FlashModel(trimmed)) {
    throw new ModelPolicyViolationError(modelId)
  }
  return trimmed
}

export interface ModelProviderSpec {
  readonly id: ModelProviderId
  readonly label: string
  readonly defaultBaseUrl: string
  readonly baseUrlEnvVar: string
  readonly defaultModelId: string
  readonly litellmPrefix: string
  readonly apiKeyEnvVar: string
  /** Host-side secret file paths checked at runtime (never logged or copied). */
  readonly hostKeyPaths: readonly string[]
  /**
   * Optional env var naming ONE explicit Kovo model-profile credential id, read from
   * `<kovoDataDir>/credentials/<id>`. The multi-provider credential store is never scanned:
   * it also holds other providers' keys, pins, session tokens, and GitHub credentials.
   */
  readonly kovoCredentialIdEnvVar?: string
}

/**
 * Ordered DeepSeek V4.1 Flash provider failover ladder:
 *   1. OpenScale
 *   2. Morph Ultra
 *   3. OpenRouter
 */
export const DEEPSEEK_PROVIDER_LADDER: readonly ModelProviderSpec[] = [
  {
    id: 'openscale',
    label: 'OpenScale DeepSeek V4.1 Flash',
    defaultBaseUrl: 'https://api.openscale.ai/v1',
    baseUrlEnvVar: 'OPENSCALE_API_BASE',
    defaultModelId: 'deepseek-v4.1-flash',
    litellmPrefix: 'openai/',
    apiKeyEnvVar: 'OPENSCALE_API_KEY',
    hostKeyPaths: ['~/.config/guardian-fixtures/openscale.key'],
  },
  {
    id: 'morph',
    label: 'Morph Ultra DeepSeek V4.1 Flash',
    defaultBaseUrl: 'https://api.morphllm.com/v1',
    baseUrlEnvVar: 'MORPH_API_BASE',
    defaultModelId: 'morph-dsv41flash-1017',
    litellmPrefix: 'openai/',
    apiKeyEnvVar: 'MORPH_API_KEY',
    hostKeyPaths: ['~/.config/guardian-fixtures/morph.key'],
  },
  {
    id: 'openrouter',
    label: 'OpenRouter DeepSeek V4.1 Flash',
    defaultBaseUrl: 'https://openrouter.ai/api/v1',
    baseUrlEnvVar: 'OPENROUTER_API_BASE',
    defaultModelId: 'deepseek/deepseek-v4.1-flash-1017',
    litellmPrefix: 'openai/',
    apiKeyEnvVar: 'OPENROUTER_API_KEY',
    hostKeyPaths: ['~/.config/guardian-fixtures/openrouter.key'],
    kovoCredentialIdEnvVar: 'KOVO_H2H_OPENROUTER_CREDENTIAL_ID',
  },
] as const

export interface ExpectedVulnerability {
  id: string
  vulnClass?: string
  cwe?: string
  endpoint?: string
  description?: string
}

export interface HeadToHeadTarget {
  id: string
  name?: string
  /** Live authorized target URL (e.g. http://127.0.0.1:8080). */
  targetUrl: string
  /** Local repository path for white-box analysis (required by Shannon; optional for Kovo/Strix). */
  repoPath?: string
  /** True for clean-control targets with zero planted vulnerabilities (measures FP discipline). */
  isCleanControl?: boolean
  /** Known ground-truth vulnerabilities for recall computation (empty on clean controls). */
  expectedVulns?: ExpectedVulnerability[]
  /** Enables local-lab mode for Kovo (defaults to true for loopback/private targets). */
  localLab?: boolean
  /** Optional paired-commit references for KB-1 oracle verification. */
  parentCommit?: string
  fixCommit?: string
  /** Non-sensitive target metadata (stack, language, benchmark suite). */
  metadata?: Record<string, unknown>
}

export interface TargetManifest {
  suiteName?: string
  targets: HeadToHeadTarget[]
}

export type NormalizedSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type FindingConfidence = 'confirmed' | 'high' | 'medium' | 'low'
export type RunOutcomeStatus = 'completed' | 'partial' | 'timed_out' | 'failed' | 'dry_run'

/**
 * Common normalized finding emitted by all three tool adapters.
 * Directly extends `KovoBenchFinding` for zero-glue handoff to `scripts/kovobench-adjudicate.ts`.
 */
export interface UnifiedFinding extends KovoBenchFinding {
  tool: ToolName
  severity: NormalizedSeverity
  confidence: FindingConfidence
  /** True when the tool itself reported runtime/verified proof of the finding. */
  toolConfirmed: boolean
  /** Milliseconds from run start to discovery of this finding, when reported. */
  discoveredAtMs?: number | null
  /** Tool-native rule or check identifier. */
  sourceRuleId?: string
  /** Concise `file:line` location when available. */
  fileLocation?: string
  /** Sanitized finding description (credentials redacted). */
  description?: string
  /** Receipt or evidence reference IDs. */
  evidenceRefs?: string[]
}

export interface TokenUsage {
  inputTokens: number
  cachedInputTokens: number
  outputTokens: number
  totalTokens: number
  /** `cachedInputTokens / inputTokens` in [0, 1], or `null` when `inputTokens === 0`. */
  cacheHitRate: number | null
}

export interface ToolRunResult {
  tool: ToolName
  targetId: string
  targetUrl: string
  isCleanControl: boolean
  modelId: string
  provider: ModelProviderId | 'custom'
  status: RunOutcomeStatus
  startedAt: string
  finishedAt?: string
  wallTimeMs: number | null
  costUsd: number | null
  tokens: TokenUsage
  /** Earliest discovery latency (ms) for a finding in this run, when available. */
  timeToFirstFindingMs: number | null
  findings: UnifiedFinding[]
  rawOutputPath?: string
  warnings: string[]
  error?: string
}

export interface ToolScorecardMetrics {
  tool: ToolName
  runsTotal: number
  runsCompleted: number
  runsPartialOrTimedOut: number
  runsFailed: number
  totalFindings: number
  confirmedFindings: number
  knownTp: number
  expectedTpTotal: number
  /** `knownTp / expectedTpTotal` in [0, 1], or `null` when no expected vulns are defined. */
  confirmedRecall: number | null
  trueFp: number
  /** Adjudicated `CONFIRMED_NOVEL_VULN` count (excluded from FP denominator per KB-1). */
  confirmedNovelVulns: number
  harnessArtifacts: number
  needsHumanReview: number
  /** `knownTp / (knownTp + trueFp)` in [0, 1], or `null` when denominator is 0. */
  verifiedPrecision: number | null
  /** False positives raised on clean-control targets. */
  cleanControlFps: number
  cleanControlRuns: number
  totalCostUsd: number | null
  /** `totalCostUsd / (knownTp + confirmedNovelVulns)`, or `null` when cost missing or 0 confirmed TPs. */
  costPerConfirmedTpUsd: number | null
  medianTimeToFirstTpMs: number | null
  minTimeToFirstTpMs: number | null
  totalWallTimeMs: number | null
  tokens: TokenUsage
}

export interface TargetToolSummary {
  status: RunOutcomeStatus | 'not_run'
  findings: number
  knownTp: number
  novelVulns: number
  trueFp: number
  costUsd: number | null
  wallTimeMs: number | null
  timeToFirstTpMs: number | null
}

export interface TargetToolBreakdown {
  targetId: string
  isCleanControl: boolean
  expectedVulns: number
  byTool: Record<ToolName, TargetToolSummary>
}

export interface HeadToHeadScorecard {
  schema: 'kovo.head-to-head-scorecard/v1'
  generatedAt: string
  runId: string
  modelLock: string
  adjudicated: boolean
  tools: ToolScorecardMetrics[]
  perTarget: TargetToolBreakdown[]
}

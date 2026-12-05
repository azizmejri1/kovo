/**
 * Semantic-audit shared Zod schemas and interfaces (call graph, sink paths, git signals, warnings, suspects, audit context).
 * Split from `semantic-audit.ts`, which re-exports every public symbol unchanged.
 */
import { z } from 'zod'
import type { SpecialistProfile } from '../../../domain.ts'
import type { UsageCallback } from '../../core/ports/llm-judge.ts'
import type {
  SemanticAuditLlmPort,
  SemanticAuditSastFinding,
  SemanticAuditWorkerBackend,
  SemanticAuditWorkerSession,
} from '../../core/ports/semantic-audit-runtime.ts'
import type { NamedSecret } from '../../redact.ts'
import type { StaticWorkspaceSnapshot } from '../../static-workspace-snapshot.ts'
import type { Assignment, Run, Store } from '../../store.ts'
import type { ProgramGraph } from '../graph/program-graph.ts'
import type { ProjectSecuritySpec } from './semantic-audit.ts'

// ============================================================================
// Zod Schemas & TypeScript Interfaces
// ============================================================================

export const auditSinkKindSchema = z.enum([
  'api_route',
  'server_action',
  'webhook',
  'db_query',
  'outbound_fetch',
  'redirect',
  'postmessage_iframe',
  'upload_storage',
  'auth_config',
  'other',
])
export type AuditSinkKind = z.infer<typeof auditSinkKindSchema>

export const projectSecuritySpecSourceSchema = z.object({
  name: z.string().trim().min(1).max(120),
  kind: z.enum([
    'http_param',
    'http_header',
    'http_body',
    'cookie',
    'server_action_arg',
    'graphql_arg',
    'webhook_payload',
    'ws_message',
    'env_or_file',
  ]),
  patterns: z.array(z.string().trim().min(1).max(200)).min(1).max(16),
  framework: z.string().trim().max(64).optional(),
})

export const projectSecuritySpecSanitizerSchema = z.object({
  name: z.string().trim().min(1).max(120),
  protectsAgainst: z.array(z.string().trim().min(1).max(64)).min(1).max(8),
  patterns: z.array(z.string().trim().min(1).max(200)).min(1).max(16),
})

export const projectSecuritySpecSinkSchema = z.object({
  name: z.string().trim().min(1).max(120),
  sinkKind: auditSinkKindSchema,
  cwe: z
    .string()
    .trim()
    .regex(/^CWE-\d{1,5}$/)
    .optional(),
  patterns: z.array(z.string().trim().min(1).max(200)).min(1).max(16),
  severity: z.enum(['critical', 'high', 'medium', 'low']).default('high'),
})

export const projectSecuritySpecInvariantSchema = z.object({
  id: z.string().trim().min(1).max(80),
  description: z.string().trim().min(1).max(400),
  appliesTo: z.string().trim().min(1).max(160),
  requiredGuard: z.string().trim().min(1).max(160),
  cwe: z
    .string()
    .trim()
    .regex(/^CWE-\d{1,5}$/)
    .default('CWE-862'),
  severity: z.enum(['critical', 'high', 'medium', 'low']).default('high'),
})

export interface CallGraphNode {
  id: string
  file: string
  line: number
  endLine?: number
  symbol: string
  kind: 'entrypoint' | 'function' | 'middleware' | 'sink' | 'guard' | 'sanitizer'
  httpMethod?: string
  routePath?: string
  sinkKind?: AuditSinkKind
  guards: string[]
  sanitizers: string[]
  calls: string[]
  /** Sink taint qualification when source is available (`false` = constant/parameterized/safe). */
  taintQualified?: boolean
  taintReason?: string
}

export interface CallGraphEdge {
  fromId: string
  toId: string
  file: string
  line: number
}

export interface SemanticAuditWarning {
  stage:
    | 'stage1_context'
    | 'stage1_spec_llm'
    | 'stage1_dynamic_rules'
    | 'stage2_call_graph'
    | 'stage3_git_miner'
    | 'variant_sweep'
    | 'pipeline'
  repo?: string
  analyzer?: string
  message: string
}

export interface CallGraphIndex {
  repo: string
  filesScanned: number
  nodes: CallGraphNode[]
  edges: CallGraphEdge[]
  analyzerSource: 'worker_analyzer' | 'offline_script_fallback'
  /** Structured analyzer degradation warnings (replaces silent catch swallowing). */
  warnings?: SemanticAuditWarning[]
}

export interface SinkBackwardPath {
  entrypointId: string
  entrypointSymbol: string
  entrypointFile: string
  entrypointLine: number
  routeOrAction: string
  httpMethod?: string
  sinkId: string
  sinkSymbol: string
  sinkFile: string
  sinkLine: number
  sinkKind: AuditSinkKind
  callChain: string[]
  dominatingGuards: string[]
  partialGuards: string[]
  dominatingSanitizers: string[]
  /** Missing authorization/tenant guard on an auth-sensitive route. */
  isAuthUnguarded: boolean
  /** Missing input sanitizer on an injection-capable sink. */
  isInjectionUnsanitized: boolean
  /** Either independent finding above (aggregate, backwards-compatible). */
  isUnguardedPath: boolean
  /** Source-backed taint qualification (`false` = provably constant/parameterized/safe sink). */
  taintQualified?: boolean
  taintReason?: string
}

export interface GitSecurityCommitSignal {
  commitSha: string
  subject: string
  committedAt?: string
  matchedKeywords: string[]
  touchedFiles: string[]
  removedChecksOrGuards: string[]
  /** Exact removed-guard locations parsed from `git show --unified=3`. */
  removedGuardLocations?: Array<{ file: string; line: number; snippet: string }>
  candidatePatterns: Array<{
    file: string
    line: number
    snippet: string
    reason: string
  }>
}

export interface SemanticAuditLlmCall {
  (prompt: { systemPrompt: string; userPrompt: string }): Promise<string>
}

/** Host value tier used to bias suspect priority (same union the runtime prompt builder classifies into). */
export type HostTier = 'crown_jewel' | 'standard' | 'low_value_static'

/** `code_audit_suspect` fact payload persisted for each suspect (read back by the runtime agent prompts). */
export interface CodeAuditSuspectData {
  subkind: 'code_audit_suspect'
  repo: string
  file: string
  line: number
  routeOrAction: string
  authCheck: string
  ownershipCheck: string
  sinkKind: AuditSinkKind
  hypothesis: string
  recommendedTier: 1 | 2 | 3
}

export interface SemanticAuditPipelineOptions {
  suspectBudget?: number
  enableStage1Llm?: boolean
  enableStage3GitMiner?: boolean
  gitMaxCommits?: number
  gitDiffBase?: string
  persistToStore?: boolean
  /** Optional Phase A StaticWorkspaceSnapshot (overrides ctx.staticSnapshot when supplied). */
  staticSnapshot?: StaticWorkspaceSnapshot
}

export interface RepoContextSummary {
  repo: string
  filesScanned: number
  languages: string[]
  frameworks: string[]
  ormLibraries: string[]
  authLibraries: string[]
  snippets: Array<{ file: string; excerpt: string }>
  warnings?: SemanticAuditWarning[]
}

export interface ResolvedEntrypointHop {
  symbol: string
  file: string
  line: number
  kind: 'route' | 'function' | 'middleware' | 'sink'
}

export interface ResolvedEntrypoint {
  routePath: string
  httpMethod?: string
  symbol: string
  file: string
  line: number
  paramNames: string[]
  matchedBy: 'range' | 'nearest' | 'reverse' | 'none'
  reconciledEndpoint?: string
  /** Full route -> ... -> sink chain (route first, sink last) for briefs. */
  chain?: ResolvedEntrypointHop[]
  /** Union of route + hop guards, chain order, bounded. */
  guards?: string[]
  /** `chain.length - 1`; >= 6 when resolved through a deep Program Graph path. */
  depth?: number
  /** Terminal sink attached to the chain, when one was found. */
  sink?: { kind: AuditSinkKind; at: string }
}

// ============================================================================
// Suspect, stage-result and audit-context contracts
// ============================================================================

export interface SemanticAuditSuspect {
  id: string
  fingerprint: string
  stage:
    | 'stage1_dynamic_rule'
    | 'stage2_backward_taint'
    | 'stage3_git_miner'
    | 'stage3_variant_sweep'
  origin: string
  repo: string
  file: string
  line: number
  endLine?: number
  routeOrAction: string
  httpMethod?: string
  authCheck: string
  ownershipCheck: string
  sinkKind: AuditSinkKind
  cwe?: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  priorityScore: number
  recommendedTier: 1 | 2 | 3
  specialistProfile: SpecialistProfile
  hypothesis: string
  sourceToSinkTrace?: string
  invariantId?: string
  ruleId?: string
  /** Param names parsed from the enclosing route template (`:id`, `{order_id}`, `<int:id>`). */
  paramNames?: string[]
  /** Symbol of the resolved enclosing HTTP entrypoint. */
  entrypointSymbol?: string
  /** Phase-0 live endpoint that this suspect reconciles to (when discovered). */
  reconciledEndpoint?: string
  data: CodeAuditSuspectData
}

export interface GitHistoryMiningResult {
  repo: string
  available: boolean
  reason?: string
  commitsScanned: number
  securityCommits: GitSecurityCommitSignal[]
  suspects: SemanticAuditSuspect[]
  warnings?: SemanticAuditWarning[]
}

export interface VariantSweepResult {
  findingId: string
  repo: string
  queriesExecuted: number
  rejectedQueries: Array<{ id: string; reason: string }>
  rawMatches: SemanticAuditSastFinding[]
  newSuspects: SemanticAuditSuspect[]
  warnings?: SemanticAuditWarning[]
  durationMs: number
}

export interface SemanticAuditContext {
  run: Pick<
    Run,
    | 'id'
    | 'projectId'
    | 'goal'
    | 'goalRevision'
    | 'scopeRevision'
    | 'capabilityTier'
    | 'budgetUsd'
    | 'spentUsd'
    | 'budgetRequests'
    | 'spentRequests'
  >
  approvedOrigins: readonly string[]
  reposDir: string
  mountedRepos: readonly string[]
  backend: SemanticAuditWorkerBackend
  session?: SemanticAuditWorkerSession
  /** Reasoning-role LLM adapter bound to the caller's routed profiles (omit for the deterministic-only audit). */
  reasoningLlm?: SemanticAuditLlmPort
  llmCall?: SemanticAuditLlmCall
  /** Host value tiers keyed by origin; unlisted origins score as `standard` (no crown-jewel boost, no static penalty). */
  hostTiers?: Record<string, HostTier>
  secrets?: readonly NamedSecret[]
  storage?: Store
  assignment?: Assignment
  onUsage?: UsageCallback
  /** Live Phase-0 endpoints for reconciling code-derived routes to runnable HTTP targets. */
  liveEndpoints?: ReadonlyArray<{ method: string; path: string }>
  /** Mounted Program Graph for interprocedural AST/RBAC policy diffing & static leads (v7 M2). */
  programGraph?: ProgramGraph
  /** Optional Phase A StaticWorkspaceSnapshot (reuses file list, source cache, and ProgramGraph). */
  staticSnapshot?: StaticWorkspaceSnapshot
  signal: AbortSignal
}

export interface SemanticAuditPipelineResult {
  specsByRepo: Record<string, ProjectSecuritySpec>
  dynamicRulesCount: number
  rejectedDynamicRules: Array<{ ruleId: string; reason: string }>
  callGraphsByRepo: Record<
    string,
    { filesScanned: number; nodes: number; edges: number; source: CallGraphIndex['analyzerSource'] }
  >
  backwardPathsEvaluated: number
  gitMiningByRepo: Record<string, GitHistoryMiningResult>
  allSuspectsCount: number
  rankedSuspects: SemanticAuditSuspect[]
  persistedFactIds: string[]
  persistedEndpointIds: string[]
  /** Structured warnings emitted when any stage/analyzer degraded instead of failing silently. */
  warnings?: SemanticAuditWarning[]
  durationMs: number
}

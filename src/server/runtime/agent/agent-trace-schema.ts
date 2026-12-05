/**
 * Agentic trace schema: on-disk event/manifest shapes and writer API contracts.
 * Split out of `agent-trace.ts` (which re-exports everything here); no runtime imports.
 */
export const traceSchemaVersion = 1
/** Bounded sanitized preview per string/payload (bytes, UTF-8). */
export const maxTracePreviewBytes = 4 * 1024
/** Hard bound for one `events.jsonl` line. Oversize events drop inline previews first. */
export const maxTraceEventBytes = 128 * 1024

// ---------------------------------------------------------------------------------------------
// Event schema
// ---------------------------------------------------------------------------------------------

export interface ModelParams {
  temperature: number | null
  thinkingLevel: string | null
  maxTokens: number | null
  protocol: string | null
}

export interface Usage {
  input: number
  cachedInput: number
  output: number
  reasoning: number
  costUsd: number
}

/**
 * Bounded payload reference. Exactly one of:
 * - `inline`: sanitized preview (≤ {@link maxTracePreviewBytes}).
 * - `blob`: content-addressed full text (system prompt, tool schema, prompt prefix).
 * - `sha256` + `inline` + `truncated`: large body, hash-only plus a bounded preview.
 */
export interface TracePayload {
  sha256?: string
  blob?: string
  inline?: string
  bytes: number
  truncated: boolean
}

export interface ToolCallRecord {
  callId: string
  name: string
  args?: TracePayload
}

export interface TurnEvent {
  type: 'turn'
  seq: number
  ts: number
  runId: string
  assignmentId: string
  specialistProfile: string
  turnIdx: number
  promptPrefixHash: string | null
  deltaMessages?: TracePayload
  model: string
  modelParams: ModelParams
  ttftMs: number | null
  latencyMs: number | null
  usage: Usage
  stopReason: string | null
  outputTextHash: string | null
  toolCalls: ToolCallRecord[]
}

export interface ToolResultEvent {
  type: 'tool_result'
  seq: number
  ts: number
  assignmentId: string
  turnIdx: number
  callId: string
  name: string
  durationMs: number | null
  ok: boolean
  errorCode: string | null
  summaryJson?: TracePayload
  exchangeIds: string[]
  factIds: string[]
  findingIds: string[]
  verifierFeedback?: TracePayload
  /** HTTP requests issued by this tool call, when known (batching efficiency metric). */
  httpRequests: number | null
}

export interface PlannerDecisionEvent {
  type: 'planner_decision'
  seq: number
  ts: number
  roundIdx: number
  inputStateHash: string
  factsCount: number
  detLeadsCount: number
  alreadyConfirmedCount: number
  spawnedSteps: number
  k6DryStreak: number
  dynamicStepBudget: number
  durationMs: number
  costUsd: number
}

export const lifecycleKinds = ['lane_start', 'lane_end', 'checkpoint', 'verdict', 'abort'] as const
export type LifecycleKind = (typeof lifecycleKinds)[number]

export interface LifecycleEvent {
  type: 'lifecycle'
  seq: number
  ts: number
  kind: LifecycleKind
  payload: Record<string, unknown>
}

export type TraceEvent = TurnEvent | ToolResultEvent | PlannerDecisionEvent | LifecycleEvent

// ---------------------------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------------------------

export interface TraceManifest {
  traceSchemaVersion: number
  gitSha: string
  app: string
  seed: string | number | null
  mode: string
  model: string
  modelParams: ModelParams
  systemPromptHash: string | null
  toolSchemaHash: string | null
  startedAtMs: number
  endedAtMs: number | null
}

export interface TraceManifestInput {
  gitSha?: string
  app?: string
  seed?: string | number | null
  mode?: string
  model?: string
  modelParams?: Partial<ModelParams>
  systemPromptHash?: string
  toolSchemaHash?: string
  /** When supplied, stored as a blob and hashed into the manifest. */
  systemPrompt?: string
  toolSchema?: string
  startedAtMs?: number
  endedAtMs?: number | null
}

// ---------------------------------------------------------------------------------------------
// Writer API
// ---------------------------------------------------------------------------------------------

export interface TurnRecordInput {
  runId: string
  assignmentId: string
  specialistProfile: string
  turnIdx: number
  promptPrefix?: string
  promptPrefixHash?: string
  deltaMessages?: unknown
  model?: string
  modelParams?: Partial<ModelParams>
  ttftMs?: number | null
  latencyMs?: number | null
  usage?: Partial<Usage>
  stopReason?: string | null
  outputText?: string
  outputTextHash?: string | null
  toolCalls?: Array<{ callId: string; name: string; args?: unknown }>
}

export interface ToolResultRecordInput {
  assignmentId: string
  turnIdx: number
  callId: string
  name: string
  durationMs?: number | null
  ok?: boolean
  errorCode?: string | null
  summaryJson?: unknown
  exchangeIds?: readonly string[]
  factIds?: readonly string[]
  findingIds?: readonly string[]
  verifierFeedback?: unknown
  httpRequests?: number | null
}

export interface PlannerDecisionRecordInput {
  roundIdx: number
  inputStateHash: string
  factsCount?: number
  detLeadsCount?: number
  alreadyConfirmedCount?: number
  spawnedSteps?: number
  k6DryStreak?: number
  dynamicStepBudget?: number
  durationMs?: number
  costUsd?: number
}

export interface TraceSizeSummary {
  dir: string
  enabled: boolean
  events: number
  blobs: number
  bytes: number
  eventsBytes: number
  blobsBytes: number
  manifestBytes: number
}

export interface AgentTrace {
  readonly dir: string
  readonly enabled: boolean
  recordTurn(input: TurnRecordInput): void
  recordToolResult(input: ToolResultRecordInput): void
  recordPlannerDecision(input: PlannerDecisionRecordInput): void
  recordLifecycle(kind: LifecycleKind, payload?: Record<string, unknown>): void
  traceSize(): TraceSizeSummary
  closeTrace(): TraceSizeSummary
}

// ---------------------------------------------------------------------------------------------
// Env opt-in + reader
// ---------------------------------------------------------------------------------------------

export interface TraceEnvConfig {
  enabled: boolean
  dir: string | null
}

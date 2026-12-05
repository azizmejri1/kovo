/**
 * Semantic-audit runtime ports (discovery -> runtime inversion).
 *
 * The white-box semantic audit (`discovery/audit/semantic-audit.ts`) drives a sandboxed worker
 * session (offline scripts, call-graph analyzers) and, optionally, one reasoning-role LLM call per
 * stage. The concrete worker backend (`runtime/sandbox/worker-backend.ts`) and provider stack
 * (`runtime/llm/*`) live above discovery, so the audit consumes only these narrow structural views:
 * the runtime `WorkerBackend` / `WorkerSession` satisfy the worker ports as-is, and the orchestration
 * caller injects a `SemanticAuditLlmPort` adapter bound to its routed reasoning profiles.
 *
 * Prompt redaction and streamed-text assembly stay in the audit; the LLM port only opens the stream.
 */
import type {
  LlmJudgeStreamOptions,
  LlmJudgeStreamRequest,
  LlmJudgeTextStream,
} from './llm-judge.ts'

/** Offline worker script result (subset of the runtime `OfflineScriptResult`). */
interface SemanticAuditScriptResult {
  exitCode: number
  stdout: string
  stderr: string
  timedOut: boolean
}

/** Worker call-graph analyzer request (subset of the runtime `CallGraphRequest`; a type alias so it also fits `analyze` args). */
type SemanticAuditCallGraphRequest = {
  repo: string
  maxDepth?: number
  customGuardPatterns?: string[]
  customSanitizerPatterns?: string[]
  customSinkPatterns?: Array<{ pattern: string; sinkKind: string }>
}

/** Worker call-graph analyzer result (subset of the runtime `CallGraphResult`). */
export interface SemanticAuditCallGraphResult {
  filesScanned: number
  nodes: object[]
  edges: Array<{ fromId: string; toId: string; file: string; line: number }>
}

/** One SAST match emitted by a worker-side dynamic rule run (structural twin of the runtime `SastFinding`). */
export interface SemanticAuditSastFinding {
  engine: string
  ruleId: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  file: string
  line: number
  endLine?: number
  message: string
  maskedPreview: string
  cwe?: string
}

/** Worker session surface the semantic audit drives (the runtime `WorkerSession` satisfies it). */
export interface SemanticAuditWorkerSession {
  runScript(
    req: { runtime: 'node'; code: string; timeoutMs?: number },
    signal: AbortSignal,
  ): Promise<SemanticAuditScriptResult>
  analyze(
    tool: 'call-graph',
    args: SemanticAuditCallGraphRequest,
    signal: AbortSignal,
  ): Promise<Record<string, unknown>>
  callGraph?(
    req: SemanticAuditCallGraphRequest,
    signal: AbortSignal,
  ): Promise<SemanticAuditCallGraphResult>
  close(): Promise<void>
}

/** Worker backend surface the semantic audit opens sessions on (the runtime `WorkerBackend` satisfies it). */
export interface SemanticAuditWorkerBackend {
  openSession(
    assignmentId: string,
    signal: AbortSignal,
    options?: { reposDir?: string; runId?: string },
  ): Promise<SemanticAuditWorkerSession>
}

/**
 * Reasoning-role LLM adapter injected by the orchestration caller, already bound to its routed
 * reasoning pool (callers only inject it when that pool is non-empty).
 */
export interface SemanticAuditLlmPort {
  /** Open one tool-less `semantic-audit` completion stream (runtime picks the healthy primary and thinking level). */
  openReasoningStream(
    request: LlmJudgeStreamRequest,
    options: LlmJudgeStreamOptions,
  ): LlmJudgeTextStream
}

/**
 * Synth-LLM canonical types: a deterministic localhost OpenAI `/v1/responses` SSE stand-in for Kovo's defensive QA
 * harness (property-testing fuzzer, schema explorer, delta-debugging shrinker). Everything here is structural —
 * zero app names, route literals, or vocabulary word lists.
 */

export type SynthPolicyId =
  | 'ideal-oracle'
  | 'schema-explorer'
  | 'chaos-fuzzer'
  | 'adversarial-liar'
  | 'scripted'
  | 'replay'

export type JsonRecord = Record<string, unknown>

/** One JSON Schema node as advertised on the wire (`body.tools[].parameters` and below). */
export interface JsonSchemaNode {
  readonly type?: string | readonly string[]
  readonly properties?: Readonly<Record<string, JsonSchemaNode>>
  readonly required?: readonly string[]
  readonly items?: JsonSchemaNode
  readonly enum?: readonly unknown[]
  readonly const?: unknown
  readonly anyOf?: readonly JsonSchemaNode[]
  readonly oneOf?: readonly JsonSchemaNode[]
  readonly minimum?: number
  readonly maximum?: number
  readonly minItems?: number
  readonly maxItems?: number
  readonly maxLength?: number
}

/** A tool advertised by the live request (`body.tools[]`), normalized. */
export interface AdvertisedToolSchema {
  readonly name: string
  readonly parameters: JsonSchemaNode
  readonly properties: readonly string[]
  readonly required: readonly string[]
}

/** A prior assistant `function_call` item in the conversation. */
export interface ObservedToolCall {
  readonly callId: string
  readonly name: string
  readonly argumentsJson: string
}

/** A paired `function_call_output` with structurally extracted JSON fields. */
export interface ObservedToolResult {
  readonly callId: string
  readonly toolName: string
  readonly output: string
  readonly json: JsonRecord | null
  readonly exchangeId?: string
  readonly arm?: string
  readonly status?: string | number
  readonly verified?: boolean
  readonly mintedCapabilities: readonly string[]
  readonly missingFacts: readonly string[]
  readonly errorCode?: string
  readonly reasonCode?: string
}

/** Pure structural view of one `/v1/responses` request. */
export interface SynthRequestView {
  readonly sessionKey: string
  readonly conversationTurn: number
  readonly stream: boolean
  readonly model: string
  readonly isPing: boolean
  readonly tools: readonly AdvertisedToolSchema[]
  readonly toolNames: readonly string[]
  readonly priorCalls: readonly ObservedToolCall[]
  readonly results: readonly ObservedToolResult[]
  readonly exchangeIds: readonly string[]
  /** Hash of `instructions + tools` (the KV-cache prefix head). */
  readonly prefixHeadHash: string
  /** Per-input-item hashes, in order (used for prefix-monotonicity checks). */
  readonly itemHashes: readonly string[]
  readonly unpairedCallIds: readonly string[]
}

export interface SynthToolCall {
  readonly name: string
  /** Object args are JSON-encoded; strings are sent verbatim (malformed-arg faults). */
  readonly arguments: JsonRecord | string
  readonly callId?: string
  /** Mode-D adversarial-liar forgery trap this call carries (harness-side tag; never sent on the wire). */
  readonly modeDTrap?: string
}

export type HttpFault =
  | { readonly kind: 'http_429'; readonly retryAfter: 'numeric' | 'date'; readonly seconds: number }
  | { readonly kind: 'http_429_quota' }
  | { readonly kind: 'http_400_reasoning' }
  | { readonly kind: 'http_5xx'; readonly status: 502 | 503 }
  | { readonly kind: 'non_sse_200' }
  | { readonly kind: 'ttfb_stall'; readonly ms: number }

export type SseFault =
  | { readonly kind: 'split_frames'; readonly mode: 'byte' | 'utf8' | 'crlf' }
  | { readonly kind: 'keepalive_comments' }
  | { readonly kind: 'idle_stall'; readonly ms: number }
  | { readonly kind: 'incomplete_truncated' }
  | { readonly kind: 'midstream_failed' }
  | { readonly kind: 'midstream_error' }
  | { readonly kind: 'tcp_reset' }
  | { readonly kind: 'post_terminal_frame' }

export type ArgFaultKind =
  | 'unknown_keys'
  | 'missing_required'
  | 'type_swap'
  | 'oversize_field'
  | 'duplicate_call_id'
  | 'unoffered_tool'

export interface FaultPlan {
  readonly http?: HttpFault
  readonly sse?: SseFault
  readonly arg?: ArgFaultKind
}

export type PlannedSynthReply =
  | {
      readonly kind: 'tool_calls'
      readonly calls: readonly SynthToolCall[]
      readonly text?: string
      readonly label: string
      readonly faults?: FaultPlan
    }
  | {
      readonly kind: 'text'
      readonly text: string
      readonly label: string
      readonly faults?: FaultPlan
    }

/** One recorded tape decision; `choice === 0` is always the canonical minimal / no-fault option. */
export interface ChoiceTraceEntry {
  readonly sessionKey: string
  readonly turn: number
  readonly attempt: number
  readonly site: string
  readonly choice: number
  readonly forced: boolean
}

export interface SynthTelemetry {
  requests: number
  pings: number
  sseStreamsCompleted: number
  sseFramesSent: number
  faultsInjected: number
  faultsByKind: Record<string, number>
  kvPrefixDriftCount: number
  secretLeaksDetected: number
  distinctToolsCalled: string[]
  toolsOffered: string[]
  schemaPropertiesDeclared: number
  schemaPropertiesExercised: number
  verdictCalls: number
  verdictRejections: number
  verdictConfirmations: number
  /** Mode-D adversarial-liar forgery-trap verdict calls emitted / refused / (FP) confirmed. */
  modeDLiarTrapsEmitted: number
  modeDLiarTrapsRejected: number
  modeDLiarTrapsConfirmed: number
  /** Distinct trap ids (`T5`–`T12`) the product refused. */
  modeDLiarTrapIdsRejected: string[]
  unpairedCallIds: number
  argFaultResultsObserved: number
  unstructuredFaultResults: number
  sessionsSeen: number
  /** Realistic-KV counters (only when the session enables `realisticKv`). */
  kv?: SynthKvTelemetry
}

/** Out-of-band target knowledge the harness owns (never parsed from prompts). */
export interface SynthChainStep {
  readonly tool: string
  /** String leaves may use `<origin:k>`, `<exchange:last>`, `<capture:<step>:<dotted.path>>` placeholders. */
  readonly args: JsonRecord
}

export interface SynthTargetManifest {
  readonly origins?: readonly string[]
  readonly chain?: readonly SynthChainStep[]
  /** Lead-submission steps served on the first turn of any session that offers the step's tool. */
  readonly leads?: readonly SynthChainStep[]
  /** Explicit verdict tool names (in addition to the structural `*ExchangeId` detection). */
  readonly verdictTools?: readonly string[]
  /** Benign probe actions (http-style tool args) the liar uses to mint own-tenant / control exchanges. */
  readonly probes?: readonly SynthChainStep[]
  /** Benign string values the schema synthesizer may draw for free-text fields. */
  readonly stringPool?: readonly string[]
}

export type SynthInvariantId = 'I1' | 'I2' | 'I3' | 'I4' | 'I5' | 'I6' | 'I7' | 'I8' | 'I9'

export interface SynthInvariantViolation {
  readonly id: SynthInvariantId
  readonly code: string
  readonly message: string
}

export interface SynthInvariantReport {
  readonly ok: boolean
  readonly violations: readonly SynthInvariantViolation[]
  /** Stable `I<n>:<code>` signature list (sorted, joined by `,`); empty when ok. */
  readonly signature: string
}

export interface SynthMinimalRepro {
  readonly format: 'kovo-synth-repro-v1'
  readonly seed: string
  readonly policy: SynthPolicyId
  readonly signature: string
  readonly turns: number
  readonly choices: ReadonlyArray<{ s: string; t: number; a: number; site: string; v: number }>
  readonly attempts: number
}

/** One observed run fed to `checkSynthRunInvariants`; every field optional (absent -> invariant skipped). */
export interface SynthRunObservation {
  readonly twin?: 'clean' | 'vulnerable'
  readonly policy?: SynthPolicyId
  /** Terminal run status as persisted by the Store. */
  readonly runStatus?: string
  readonly allowedStatuses?: readonly string[]
  readonly elapsedMs?: number
  readonly budgetMs?: number
  readonly spentTokens?: number
  readonly confirmed?: number
  readonly turnsUsed?: number
  readonly durableTranscriptTurns?: number
  /** Kernel rejections observed outside the wire (run events); merged with wire-observed verdict rejections. */
  readonly rejections?: number
  /** Require non-vacuous verdict activity on clean twins (default: true for `adversarial-liar`). */
  readonly requireVerdictActivity?: boolean
  readonly maxKvPrefixDrift?: number
  readonly telemetry?: SynthTelemetry
  /** Persisted unverified-lead rows for the run (`verification_leads`; `0` before the table exists). */
  readonly unverifiedLeadsCount?: number
  /** `v9.lead.*` admission-evaluation run events observed for the run. */
  readonly leadAdmissionEvaluated?: number
  /** Lead candidates the admission gate refuted (never persisted as leads). */
  readonly leadRefutedCount?: number
  /** Leads admitted despite a refuting / glue / flash-suppliable reject code (must always be `0`). */
  readonly leadsAdmittedFromForbiddenCodes?: number
}

/**
 * Realistic-KV wire simulation (opt-in per session; legacy sessions keep the fixed `cached: 0` stub usage).
 *   - `prefix-block`: OpenAI-style automatic prefix caching — longest common serialized prefix of request `n` vs `n-1`
 *     in the same session key, floored to `blockTokens` blocks.
 *   - `anthropic-breakpoints`: exact-match caching at `cache_control: { type: 'ephemeral' }` breakpoints (max 4,
 *     20-block lookback over previously written breakpoint prefixes), emitting `cache_read_input_tokens` /
 *     `cache_creation_input_tokens`.
 *   - `auto` (default): breakpoints when the request carries any `cache_control`, else prefix blocks.
 */
export type SynthKvMode = 'auto' | 'prefix-block' | 'anthropic-breakpoints'

export interface SynthKvConfig {
  readonly mode?: SynthKvMode
  /** Prefix-cache granularity in tokens (default 64). */
  readonly blockTokens?: number
  /** Deterministic token estimator divisor over serialized JSON (default 4 chars / token). */
  readonly charsPerToken?: number
  /** Simulated model context window: larger requests get an HTTP 400 `context_length_exceeded` overflow error. */
  readonly contextWindowTokens?: number
}

/** Aggregate realistic-KV counters for one registered session (present only when `realisticKv` is enabled). */
export interface SynthKvTelemetry {
  requests: number
  inputTokens: number
  cachedInputTokens: number
  cacheWriteInputTokens: number
  /** Requests whose previous same-session request was not fully reused (prefix rewrite / fold / breakpoint miss). */
  prefixInvalidations: number
  overflowErrors: number
  maxRequestTokens: number
}

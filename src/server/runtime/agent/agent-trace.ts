/**
 * Kovo v5.1 — agentic trace capture (standalone, unwired).
 *
 * The trace is the fast-iteration substrate for agentic runs: every LLM turn, tool result,
 * planner decision, and lane lifecycle transition is appended to `events.jsonl` under
 * `.kovo/traces/<traceId>/`. Large repeated text (system prompt, tool schemas, prompt
 * prefixes) and bounded sanitized previews live in content-addressed `blobs/<sha256>`.
 *
 * Design constraints:
 * - No imports from the engine (`agent-session`, `execution`, `store`, probes, benchmarks) so
 *   both call sites can import this module without a cycle.
 * - Opt-in only (`KOVO_TRACE=1` or `KOVO_TRACE_DIR`), off by default.
 * - Best-effort: a trace failure must never break an agentic run. Failures are logged once per
 *   writer and the writer degrades to a no-op.
 * - Redaction happens before anything touches disk. The secret map is memory-only and is never
 *   serialized, so a resumed run can re-register the same values and get the same placeholders.
 */
import { execFileSync } from 'node:child_process'
import { appendFileSync, chmodSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { gunzipSync } from 'node:zlib'
import { defaultSecretRegistry, sanitizeValue, type SecretRegistry } from './agent-trace-redaction.ts'
import {
  lifecycleKinds,
  maxTraceEventBytes,
  maxTracePreviewBytes,
  traceSchemaVersion,
  type AgentTrace,
  type LifecycleEvent,
  type LifecycleKind,
  type PlannerDecisionEvent,
  type PlannerDecisionRecordInput,
  type ToolResultEvent,
  type ToolResultRecordInput,
  type TraceEvent,
  type TraceManifest,
  type TraceManifestInput,
  type TracePayload,
  type TraceSizeSummary,
  type TurnEvent,
  type TurnRecordInput,
} from './agent-trace-schema.ts'
import { dirUsage, ensureBlob } from './agent-trace-store.ts'
import {
  byteLength,
  dropInlinePayloads,
  finiteNumber,
  idList,
  normalizeModelParams,
  normalizeUsage,
  optionalNumber,
  sha256Hex,
  textValue,
  truncateUtf8,
} from './agent-trace-values.ts'

export { readTrace, type ReadTraceResult } from './agent-trace-reader.ts'
export { defaultSecretRegistry, SecretRegistry, type SecretRegistration } from './agent-trace-redaction.ts'
export {
  lifecycleKinds,
  maxTraceEventBytes,
  maxTracePreviewBytes,
  traceSchemaVersion,
  type AgentTrace,
  type LifecycleEvent,
  type LifecycleKind,
  type ModelParams,
  type PlannerDecisionEvent,
  type PlannerDecisionRecordInput,
  type ToolCallRecord,
  type ToolResultEvent,
  type ToolResultRecordInput,
  type TraceEnvConfig,
  type TraceEvent,
  type TraceManifest,
  type TraceManifestInput,
  type TracePayload,
  type TraceSizeSummary,
  type TurnEvent,
  type TurnRecordInput,
  type Usage,
} from './agent-trace-schema.ts'
export { sha256Hex, truncateUtf8 } from './agent-trace-values.ts'

const maxToolCalls = 16

/** Convenience wrapper around {@link defaultSecretRegistry}. */
export function registerSecret(kind: string, label: string, value: string): string | null {
  return defaultSecretRegistry.register(kind, label, value)
}

export function clearRegisteredSecrets(): void {
  defaultSecretRegistry.clear()
}

/** Redact `text` with the process-wide registry. */
export function redactTraceText(text: string): string {
  return defaultSecretRegistry.redact(text)
}

export interface AgentTraceOptions {
  dir: string
  manifest: TraceManifestInput
  /** Defaults to the process-wide registry. */
  secrets?: SecretRegistry
  /** Injectable clock for tests; defaults to `Date.now`. */
  now?: () => number
}

/** Read a blob back (transparently gunzips when compressed). Returns null when absent. */
export function readBlob(dir: string, sha: string): string | null {
  try {
    const buf = readFileSync(join(dir, 'blobs', sha))
    const plain = buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b ? gunzipSync(buf) : buf
    return plain.toString('utf8')
  } catch {
    return null
  }
}

function resolveGitSha(): string {
  const fromEnv = process.env.KOVO_GIT_SHA?.trim()
  if (fromEnv) return fromEnv
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], {
      encoding: 'utf8',
      timeout: 1_000,
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim()
  } catch {
    return 'unknown'
  }
}

class TraceWriter implements AgentTrace {
  readonly dir: string
  readonly enabled = true
  readonly #eventsPath: string
  readonly #secrets: SecretRegistry
  readonly #now: () => number
  #manifest: TraceManifest
  #seq = 1
  #written = 0
  #warned = false
  #closed = false

  constructor(dir: string, manifest: TraceManifest, secrets: SecretRegistry, now: () => number) {
    this.dir = dir
    this.#manifest = manifest
    this.#secrets = secrets
    this.#now = now
    this.#eventsPath = join(dir, 'events.jsonl')
  }

  static open(options: AgentTraceOptions): TraceWriter {
    const now = options.now ?? Date.now
    const secrets = options.secrets ?? defaultSecretRegistry
    const dir = options.dir
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    try {
      chmodSync(dir, 0o700)
    } catch {
      // best effort
    }
    mkdirSync(join(dir, 'blobs'), { recursive: true, mode: 0o700 })

    const input = options.manifest
    const systemPromptHash = input.systemPromptHash
      ?? (typeof input.systemPrompt === 'string' ? ensureBlob(dir, secrets.redact(input.systemPrompt)) : null)
    const toolSchemaHash = input.toolSchemaHash
      ?? (typeof input.toolSchema === 'string' ? ensureBlob(dir, secrets.redact(input.toolSchema)) : null)

    const manifest: TraceManifest = {
      traceSchemaVersion,
      gitSha: input.gitSha ?? resolveGitSha(),
      app: textValue(input.app, 'unknown') || 'unknown',
      seed: input.seed ?? null,
      mode: textValue(input.mode, 'unknown') || 'unknown',
      model: textValue(input.model, 'unknown') || 'unknown',
      modelParams: normalizeModelParams(input.modelParams),
      systemPromptHash,
      toolSchemaHash,
      startedAtMs: finiteNumber(input.startedAtMs ?? now()),
      endedAtMs: input.endedAtMs ?? null,
    }
    const writer = new TraceWriter(dir, manifest, secrets, now)
    writer.writeManifest()
    appendFileSync(writer.#eventsPath, '', { mode: 0o600 })
    return writer
  }

  recordTurn(input: TurnRecordInput): void {
    if (!this.enabled || this.#closed) return
    try {
      const promptPrefixHash = input.promptPrefixHash
        ?? (typeof input.promptPrefix === 'string'
          ? ensureBlob(this.dir, this.#secrets.redact(input.promptPrefix))
          : null)
      const event: TurnEvent = {
        type: 'turn',
        seq: this.#seq++,
        ts: this.#now(),
        runId: textValue(input.runId),
        assignmentId: textValue(input.assignmentId),
        specialistProfile: textValue(input.specialistProfile),
        turnIdx: finiteNumber(input.turnIdx),
        promptPrefixHash,
        deltaMessages: this.payloadFor(input.deltaMessages, { previewOnly: true }),
        model: textValue(input.model, this.#manifest.model) || this.#manifest.model,
        modelParams: normalizeModelParams(input.modelParams ?? this.#manifest.modelParams),
        ttftMs: optionalNumber(input.ttftMs),
        latencyMs: optionalNumber(input.latencyMs),
        usage: normalizeUsage(input.usage),
        stopReason: input.stopReason === undefined ? null : input.stopReason,
        outputTextHash: input.outputTextHash
          ?? (typeof input.outputText === 'string' ? sha256Hex(this.#secrets.redact(input.outputText)) : null),
        toolCalls: (input.toolCalls ?? []).slice(0, maxToolCalls).map((call) => ({
          callId: textValue(call.callId),
          name: textValue(call.name),
          args: this.payloadFor(call.args, { previewOnly: true }),
        })),
      }
      this.writeEvent(event)
    } catch (error) {
      this.fail(error)
    }
  }

  recordToolResult(input: ToolResultRecordInput): void {
    if (!this.enabled || this.#closed) return
    try {
      const event: ToolResultEvent = {
        type: 'tool_result',
        seq: this.#seq++,
        ts: this.#now(),
        assignmentId: textValue(input.assignmentId),
        turnIdx: finiteNumber(input.turnIdx),
        callId: textValue(input.callId),
        name: textValue(input.name),
        durationMs: optionalNumber(input.durationMs),
        ok: input.ok !== false,
        errorCode: input.errorCode === undefined ? null : input.errorCode,
        summaryJson: this.payloadFor(input.summaryJson, { previewOnly: true }),
        exchangeIds: idList(input.exchangeIds),
        factIds: idList(input.factIds),
        findingIds: idList(input.findingIds),
        verifierFeedback: this.payloadFor(input.verifierFeedback, { previewOnly: true }),
        httpRequests: optionalNumber(input.httpRequests),
      }
      this.writeEvent(event)
    } catch (error) {
      this.fail(error)
    }
  }

  recordPlannerDecision(input: PlannerDecisionRecordInput): void {
    if (!this.enabled || this.#closed) return
    try {
      const event: PlannerDecisionEvent = {
        type: 'planner_decision',
        seq: this.#seq++,
        ts: this.#now(),
        roundIdx: finiteNumber(input.roundIdx),
        inputStateHash: textValue(input.inputStateHash),
        factsCount: finiteNumber(input.factsCount),
        detLeadsCount: finiteNumber(input.detLeadsCount),
        alreadyConfirmedCount: finiteNumber(input.alreadyConfirmedCount),
        spawnedSteps: finiteNumber(input.spawnedSteps),
        k6DryStreak: finiteNumber(input.k6DryStreak),
        dynamicStepBudget: finiteNumber(input.dynamicStepBudget),
        durationMs: finiteNumber(input.durationMs),
        costUsd: finiteNumber(input.costUsd),
      }
      this.writeEvent(event)
    } catch (error) {
      this.fail(error)
    }
  }

  recordLifecycle(kind: LifecycleKind, payload: Record<string, unknown> = {}): void {
    if (!this.enabled || this.#closed) return
    try {
      const safeKind = lifecycleKinds.includes(kind) ? kind : 'checkpoint'
      const event: LifecycleEvent = {
        type: 'lifecycle',
        seq: this.#seq++,
        ts: this.#now(),
        kind: safeKind,
        payload: (sanitizeValue(payload, this.#secrets) as Record<string, unknown>) ?? {},
      }
      this.writeEvent(event)
    } catch (error) {
      this.fail(error)
    }
  }

  traceSize(): TraceSizeSummary {
    const all = dirUsage(this.dir)
    const blobs = dirUsage(join(this.dir, 'blobs'))
    let eventsBytes = 0
    let manifestBytes = 0
    try {
      eventsBytes = statSync(this.#eventsPath).size
    } catch {
      // best effort
    }
    try {
      manifestBytes = statSync(join(this.dir, 'manifest.json')).size
    } catch {
      // best effort
    }
    return {
      dir: this.dir,
      enabled: true,
      events: this.#written,
      blobs: blobs.files,
      bytes: all.bytes,
      eventsBytes,
      blobsBytes: blobs.bytes,
      manifestBytes,
    }
  }

  closeTrace(): TraceSizeSummary {
    if (!this.#closed) {
      this.#closed = true
      try {
        this.#manifest = { ...this.#manifest, endedAtMs: this.#now() }
        this.writeManifest()
      } catch (error) {
        this.fail(error)
      }
    }
    return this.traceSize()
  }

  private payloadFor(value: unknown, options: { previewOnly: boolean }): TracePayload | undefined {
    if (value === undefined || value === null) return undefined
    const sanitized = typeof value === 'string' ? this.#secrets.redact(value) : sanitizeValue(value, this.#secrets)
    if (sanitized === undefined || sanitized === null) return undefined
    const text = typeof sanitized === 'string' ? sanitized : JSON.stringify(sanitized)
    const bytes = byteLength(text)
    const sha256 = sha256Hex(text)
    if (bytes <= maxTracePreviewBytes) return { inline: text, bytes, truncated: false }
    if (!options.previewOnly) {
      try {
        return { blob: ensureBlob(this.dir, text), bytes, truncated: false }
      } catch {
        // fall through to hash + preview
      }
    }
    return {
      sha256,
      inline: truncateUtf8(text).text,
      bytes,
      truncated: true,
    }
  }

  private writeEvent(event: TraceEvent): void {
    let line = JSON.stringify(event)
    if (byteLength(line) > maxTraceEventBytes) {
      const reduced = dropInlinePayloads(event) as Record<string, unknown>
      reduced.truncated = true
      line = JSON.stringify(reduced)
    }
    if (byteLength(line) > maxTraceEventBytes) {
      line = JSON.stringify({
        type: event.type,
        seq: event.seq,
        ts: event.ts,
        truncated: true,
        oversizeBytes: byteLength(line),
      })
    }
    appendFileSync(this.#eventsPath, `${line}\n`, { mode: 0o600 })
    this.#written += 1
  }

  private writeManifest(): void {
    writeFileSync(join(this.dir, 'manifest.json'), `${JSON.stringify(this.#manifest, null, 2)}\n`, {
      mode: 0o600,
    })
  }

  private fail(error: unknown): void {
    if (this.#warned) return
    this.#warned = true
    const message = error instanceof Error ? error.message : String(error)
    try {
      console.warn(`[kovo-trace] disabled after write failure at ${this.dir}: ${message}`)
    } catch {
      // never throw from logging
    }
  }
}

class DisabledTrace implements AgentTrace {
  readonly dir: string
  readonly enabled = false

  constructor(dir: string) {
    this.dir = dir
  }

  recordTurn(): void {}
  recordToolResult(): void {}
  recordPlannerDecision(): void {}
  recordLifecycle(): void {}
  traceSize(): TraceSizeSummary {
    return {
      dir: this.dir,
      enabled: false,
      events: 0,
      blobs: 0,
      bytes: 0,
      eventsBytes: 0,
      blobsBytes: 0,
      manifestBytes: 0,
    }
  }
  closeTrace(): TraceSizeSummary {
    return this.traceSize()
  }
}

/**
 * Open a trace writer. Never throws: when the directory cannot be created the writer degrades
 * to a no-op so tracing can never take down an agentic run.
 */
export function createAgentTrace(options: AgentTraceOptions): AgentTrace {
  try {
    return TraceWriter.open(options)
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    try {
      console.warn(`[kovo-trace] disabled, could not open ${options.dir}: ${message}`)
    } catch {
      // never throw from logging
    }
    return new DisabledTrace(options.dir)
  }
}

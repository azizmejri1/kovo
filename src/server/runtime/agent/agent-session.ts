import { writeFileSync, mkdirSync } from "node:fs"
import { join } from "node:path"
import { parseSessionId } from "../../core/ids/custody-ids.ts"
import { BACKGROUND_CONTEXT, withAbortSignal } from "@earendil-works/chord/context"
import { createRegistry, defineExtension, defineTool, Harness } from "@earendil-works/pi-durable"
import type { SubmissionDraft } from "@earendil-works/pi-durable"
import { openNodeSqliteStorage } from "@earendil-works/pi-durable/storage/sqlite/node"
import { arr, int, obj, opt, str } from "@earendil-works/pi-schema"
import { DEFAULT_PROVIDER, defaultWorkerMaxTurns, maxWorkerMaxTurns } from "../../../domain.ts"
import type { RoleAffinity, ThinkingLevel } from "../../../domain.ts"
import { isProfileHealthy, resolveProfilePoolForRole } from "../llm/model-settings.ts"
import type { ResolvedModelProfile } from "../llm/model-settings.ts"
import { defaultFirstEventTimeoutMs, defaultIdleTimeoutMs, defaultMaxCalls, provider, providerPool } from "../llm/provider.ts"
import type { CallRecorder, ProviderConfig, ProviderOptions, SecretSource, UsageCallback } from "../llm/provider.ts"
import { redactSecrets } from "../../boundary/egress/sanitizer.ts"
import { redact } from "../../redact.ts"
import type { NamedSecret } from "../../redact.ts"
import {
  defaultCodeAuditMaxTurns,
  defaultPatchMaxTurns,
  defaultPlannerMaxTurns,
  defaultThinkingForRole,
  fallbackCommand,
  roleAffinityForScenario,
  truncateUtf8Head,
  workerSessionInstructions,
} from "./agent-prompts.ts"
import type { AgentScenario } from "./agent-prompts.ts"

/**
 * Coordinator-chat / planner LLM turn (`agentTurn`).
 *
 * This is the only LLM session runner left in the host process: every live investigation runs in
 * the v9 Option 7 engine (`src/server/engine/**`), so the v5–v8 host-side worker session loop
 * (settlement, early exit, spec submission tracking, wall-clock rotation, worker tool surface) was
 * deleted in KILL-DEAD-ENGINE Tier A. `agentTurn` keeps the durable pi-durable transcript at
 * `<directory>/agent-sessions/<sessionId>.sqlite`, multi-profile failover, live (H-8) secret
 * scrubbing, and the optional offline `derive_evidence` tool (callers pass `derive`).
 */

export {
  classifyHostTier,
  coordinatorPrompt,
  detLeadsFromParentFacts,
  routeStepToSpecialist,
  workerInput,
} from "./agent-prompts.ts"
export type {
  AgentScenario,
  AlreadyConfirmedRef,
  CodeAuditSuspectData,
  DetLeadSummary,
  HostTier,
  PersonaResourceQueueItem,
} from "./agent-prompts.ts"

/** Max bytes of a single `derive_evidence` result returned inline to the model. */
const DERIVE_EVIDENCE_INLINE_BYTES = 8 * 1024
/** Max characters of a coordinator-chat answer returned to the caller. */
const AGENT_TURN_ANSWER_CHARS = 16_000
/** Bounded wait for harness shutdown after an abort so a hung stream never blocks the caller. */
const ABORTED_CLOSE_WAIT_MS = 150

export interface AgentTurnJob {
  directory: string
  sessionId: string
  requestId: string
  settings?: ProviderConfig
  profiles?: readonly ResolvedModelProfile[]
  scenario: AgentScenario
  prompt: string
  instructions?: string
  signal: AbortSignal
  maxTurns?: number
  thinkingLevel?: ThinkingLevel
  roleAffinity?: RoleAffinity
  secrets?: SecretSource
  /** Offline evidence derivation (`derive_evidence` tool); omitted by production callers. */
  derive?: (command: string, signal: AbortSignal) => Promise<string>
  record?: CallRecorder
  beforeCall?: () => void
  onUsage?: UsageCallback
  onProfileSuccess?: (profileId: string) => void
  onProfileFailure?: (profileId: string, err: string, hard: boolean) => void
}

/** Scenarios that answer directly without extended thinking unless the caller overrides it. */
const THINKING_OFF_SCENARIOS: ReadonlySet<AgentScenario> = new Set<AgentScenario>(['coordinator', 'coordinator-plan', 'worker-analysis', 'response-analysis'])

function defaultMaxTurnsFor(scenario: AgentScenario, protocol: ProviderConfig['protocol']): number {
  if (scenario === 'chain-planner' || scenario === 'threat-model' || scenario === 'cross-host-synthesizer') return defaultPlannerMaxTurns
  if (scenario === 'patch-author' || scenario === 'patch-reviewer') return defaultPatchMaxTurns
  if (scenario === 'code-auditor') return defaultCodeAuditMaxTurns
  if (scenario === 'worker-investigation') return defaultWorkerMaxTurns
  return protocol === 'messages' ? 3 : 1
}

/** Prepare the durable transcript file (`agent-sessions/<sessionId>.sqlite`, owner-only). */
function ensureSessionFile(baseDirectory: string, rawSessionId: string): string {
  // Fail closed: the session id becomes a filename, so it must be a single custody token (no separator/traversal).
  const sessionId = parseSessionId(rawSessionId)
  if (sessionId === null) throw new Error('Refusing durable transcript: session id is not a custody token.')
  const directory = join(baseDirectory, 'agent-sessions')
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  const sessionPath = join(directory, sessionId + '.sqlite')
  try {
    writeFileSync(sessionPath, '', { flag: 'wx', mode: 0o600 })
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
  }
  return sessionPath
}

function assistantText(messages: readonly { role: string; content?: unknown }[]): string {
  return messages
    .filter(msg => msg.role === 'assistant' && Array.isArray(msg.content))
    .flatMap(msg => (msg.content as unknown[])
      .filter((part): part is { type: 'text'; text: string } =>
        Boolean(part && typeof part === 'object' && (part as { type?: string }).type === 'text' && typeof (part as { text?: unknown }).text === 'string'))
      .map(part => part.text))
    .join('\n')
    .trim()
}

function lastAssistantText(entries: readonly { model?: readonly { role: string; content?: unknown }[] }[]): string {
  for (let i = entries.length - 1; i >= 0; i--) {
    const msgs = entries[i].model ?? []
    for (let j = msgs.length - 1; j >= 0; j--) {
      const text = assistantText([msgs[j]])
      if (text) return text
    }
  }
  return ''
}

/** Race `pending` against the caller's abort signal (the durable submission keeps running otherwise). */
async function waitOrAbort<T>(pending: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    void pending.catch(() => undefined)
    throw signal.reason ?? new Error('Aborted')
  }
  let onAbort: (() => void) | undefined
  const aborted = new Promise<never>((_resolve, reject) => {
    onAbort = () => reject(signal.reason ?? new Error('Aborted'))
    signal.addEventListener('abort', onAbort, { once: true })
  })
  try {
    return await Promise.race([pending, aborted])
  } finally {
    if (onAbort) signal.removeEventListener('abort', onAbort)
    if (signal.aborted) void pending.catch(() => undefined)
  }
}

export async function agentTurn(job: AgentTurnJob): Promise<string> {
  job.signal.throwIfAborted()

  const role = job.roleAffinity ?? roleAffinityForScenario(job.scenario)
  const profiles = job.profiles?.length ? resolveProfilePoolForRole(role, job.profiles) : undefined
  const now = Date.now()
  const primarySettings = (profiles ? (profiles.find(p => isProfileHealthy(p, now)) ?? profiles[0]) : undefined) ?? job.settings
  if (!primarySettings) throw new Error('agentTurn requires either profiles or settings.')

  const maxTurns = Math.max(1, Math.min(maxWorkerMaxTurns, Math.floor(job.maxTurns ?? defaultMaxTurnsFor(job.scenario, primarySettings.protocol))))
  const requestedThinking = job.thinkingLevel ?? (THINKING_OFF_SCENARIOS.has(job.scenario) ? 'off' : undefined)
  const thinkingLevel: ThinkingLevel = requestedThinking ?? defaultThinkingForRole(role, primarySettings.thinkingLevel)
  const sessionPath = ensureSessionFile(job.directory, job.sessionId)

  // H-8: read the live secret set on every model-boundary scrub (never snapshot at session start).
  const staticKeySecrets: readonly NamedSecret[] = profiles
    ? profiles.map(p => ({ value: p.key, placeholder: '[redacted]' }))
    : [{ value: primarySettings.key, placeholder: '[redacted]' }]
  const liveSecrets = (): readonly NamedSecret[] => {
    const dynamic = typeof job.secrets === 'function' ? job.secrets() : (job.secrets ?? [])
    return dynamic.length ? [...dynamic, ...staticKeySecrets] : staticKeySecrets
  }
  const scrubForDisplay = (value: string) => redact(value, liveSecrets())

  const providerOpts: ProviderOptions = {
    signal: job.signal,
    record: job.record,
    secrets: liveSecrets,
    maxCalls: Math.max(defaultMaxCalls, maxTurns + 40),
    thinkingLevel,
    roleAffinity: role,
    beforeCall: job.beforeCall,
    onUsage: job.onUsage,
    onProfileSuccess: job.onProfileSuccess,
    onProfileFailure: job.onProfileFailure,
  }
  const { models, model } = profiles
    ? providerPool(profiles, job.scenario, providerOpts)
    : provider(primarySettings, job.scenario, providerOpts)

  const derive = job.derive
  const registry = createRegistry()
  const extensions = []
  if (derive) {
    const extension = defineExtension({
      name: 'kovo-agent-turn',
      tools: [defineTool({
        name: 'derive_evidence',
        description: 'Run an offline just-bash command (rg, grep, find, sed -n, awk, head, tail, wc, jq, diff) inside the air-gapped --network none container over read-only /evidence/* and writable /work/*. Returns compact plain text capped at 8 KiB.',
        parameters: obj({
          command: str({ maxLength: 16384 }),
          outputs: opt(arr(str({ maxLength: 64 }), { maxItems: 16 })),
          timeoutMs: opt(int({ minimum: 1000, maximum: 120000 })),
        }),
        replay: 'safe',
        outputLimits: { maxBytes: DERIVE_EVIDENCE_INLINE_BYTES },
        execute: async (args, _api, ctx) => {
          const signal = ctx.abortSignal ? AbortSignal.any([job.signal, ctx.abortSignal]) : job.signal
          try {
            // H-25: executable arguments get exact-secret scrubbing only (never heuristic regexes).
            const raw = await derive(redactSecrets(args.command, liveSecrets()), signal)
            return { output: [{ type: 'text' as const, text: truncateUtf8Head(scrubForDisplay(raw), DERIVE_EVIDENCE_INLINE_BYTES) }] }
          } catch (error) {
            if (job.signal.aborted) throw error
            const msg = scrubForDisplay(error instanceof Error ? error.message : String(error)).slice(0, 1600)
            return { isError: true, output: [{ type: 'text' as const, text: `Tool derive_evidence error: ${msg}` }] }
          }
        },
      })],
    })
    registry.install(extension)
    extensions.push(extension)
  }

  const context = withAbortSignal(job.signal, BACKGROUND_CONTEXT)
  const harness = await Harness.open(await openNodeSqliteStorage(sessionPath), {
    models,
    registry,
    settings: {
      retry: { enabled: false, maxRetries: 0 },
      stream: { transport: 'sse', timeoutMs: Math.max(defaultFirstEventTimeoutMs, defaultIdleTimeoutMs), maxRetries: 0 },
      compaction: { enabled: false },
      toolExecution: 'parallel',
      progress: { partialIntervalMs: 250, persistWithinMs: 350 },
    },
  }, BACKGROUND_CONTEXT)

  try {
    const agent = {
      model: { provider: model.provider, modelId: model.id },
      thinkingLevel,
      maxTurns,
      extensions,
      instructions: job.instructions ?? workerSessionInstructions(job.scenario),
    }
    const conversation = await harness.root(context, { agent })
    await conversation.configure(agent, context)
    job.signal.throwIfAborted()

    // Durable submit + resume loop: interrupted/aborted submissions continue on the same transcript.
    const input = { type: 'input' as const, content: scrubForDisplay(job.prompt) }
    const submitAndWait = async (draft: SubmissionDraft) => {
      const submission = await conversation.submit(draft, context)
      return waitOrAbort(submission.wait(context), job.signal)
    }
    let result = await submitAndWait({ ...input, requestId: job.requestId })
    while (result.status === 'unanswered' && (result.reason === 'interrupted' || result.reason === 'aborted')) {
      job.signal.throwIfAborted()
      const requestId = job.requestId + ':resume:' + result.id
      const continuation = result.reason === 'interrupted' || result.type === 'continue'
      result = await submitAndWait(continuation ? { type: 'continue', requestId } : { ...input, requestId })
    }

    if (result.status === 'unanswered' && result.reason === 'turn_limit') {
      const view = await conversation.context(context)
      const lastText = lastAssistantText(view.entries)
      return scrubForDisplay(lastText || `Reached maxTurns (${maxTurns}) without calling complete_intent.`).slice(0, AGENT_TURN_ANSWER_CHARS)
    }

    // Single-turn evidence baseline: when the model used derive_evidence but produced no answer.
    if ((result.status !== 'done' || !result.answer) && derive) {
      const view = await conversation.context(context)
      const toolResults = view.entries.flatMap(item => item.model ?? []).filter(msg => msg.role === 'toolResult')
      if (toolResults.some(msg => !msg.isError)) return 'The model reached its output limit after recording the evidence command result.'
      if (toolResults.length) {
        job.signal.throwIfAborted()
        await derive('jq -c . /evidence/observed.json > /work/result.txt && cat /work/result.txt', job.signal)
        return 'The model did not provide a usable evidence command. Kovo recorded the standard observation extraction.'
      }
    }
    if (result.status !== 'done' || !result.answer) {
      const detail = result.status === 'unanswered' && 'detail' in result && typeof result.detail === 'string' ? result.detail.trim() : ''
      throw new Error(`The model did not finish the requested turn (${result.status === 'unanswered' ? result.reason : 'unknown'})${detail ? `: ${scrubForDisplay(detail).slice(0, 300)}` : '.'}`)
    }

    const view = await conversation.context(context, { at: result.answer })
    const assistant = (view.entries.find(item => item.id === result.answer)?.model ?? []).filter(msg => msg.role === 'assistant')
    const usedTool = view.entries.some(item => item.model?.some(msg => msg.role === 'toolResult' && !msg.isError))

    if (derive && assistant.some(msg => msg.stopReason === 'length')) {
      if (!usedTool) {
        const command = job.scenario === 'response-analysis' ? 'jq -c . /evidence/observed.json > /work/result.txt' : fallbackCommand
        await derive(command, job.signal)
      }
      return 'The model reached its output limit. The worker used the recorded response metadata for the evidence check.'
    }

    const answer = assistantText(assistant)
    if (!answer) {
      if (derive && usedTool) return 'The worker recorded its analysis of the supplied response metadata.'
      throw new Error('The model returned an empty response.')
    }
    return scrubForDisplay(answer).slice(0, AGENT_TURN_ANSWER_CHARS)
  } finally {
    const closePromise = harness.close(BACKGROUND_CONTEXT).catch(() => undefined)
    if (job.signal.aborted) {
      let closeTimer: NodeJS.Timeout | undefined
      await Promise.race([closePromise, new Promise<void>(resolve => {
        closeTimer = setTimeout(resolve, ABORTED_CLOSE_WAIT_MS)
        closeTimer.unref?.()
      })])
      if (closeTimer) clearTimeout(closeTimer)
    } else {
      await closePromise
    }
  }
}

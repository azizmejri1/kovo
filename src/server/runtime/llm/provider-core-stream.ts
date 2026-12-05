/**
 * Single-profile stream implementation: pi-ai model + protocol stream wiring over the facade-owned
 * `makeFetch` (via `ProviderCoreHost`), and the `provider()` model registry.
 */
import type { Api, Model, ProviderStreams } from '@earendil-works/pi-ai'
import {
  stream as messages,
  streamSimple as simpleMessages,
} from '@earendil-works/pi-ai/api/anthropic-messages'
import {
  stream as chatCompletions,
  streamSimple as simpleChatCompletions,
} from '@earendil-works/pi-ai/api/openai-completions'
import {
  stream as responses,
  streamSimple as simpleResponses,
} from '@earendil-works/pi-ai/api/openai-responses'
import { createModels, createProvider } from '@earendil-works/pi-ai/models'
import { DEFAULT_PROVIDER, type ProviderSettings, type ThinkingLevel } from '../../../domain.ts'
import {
  isOpenRouterEndpoint,
  resolveCacheStrategy,
  resolveCacheWriteCostPerMtok,
  resolveProviderRuntimePolicy,
  type ProviderRuntimePolicy,
} from '../../provider-runtime-policy.ts'
import {
  compactWireSessionKey,
  defaultMaxCalls,
  defaultTotalTimeoutMs,
  providerId,
  type CallRecorder,
  type MakeFetchInternalOptions,
  type Protocol,
  type ProviderConfig,
  type ProviderCoreHost,
  type ProviderOptions,
} from './provider-core-options.ts'
import {
  SseToolCallArgTracker,
  wrapStreamWithToolCallIntegrity,
} from './provider-core-tool-args.ts'
import { redactProviderText } from './provider-stream.ts'
import { runProviderBeforeRequestHooks } from './provider-transport-hooks.ts'

export interface ModelCompat {
  promptCacheKeyMode: 'enabled' | 'disabled'
  sendSessionAffinityHeaders: boolean
  sessionAffinityFormat: 'openrouter' | 'openai'
  cacheControlFormat?: 'anthropic'
  supportsCacheControlOnTools?: boolean
  maxTokensField?: 'max_tokens'
}

/**
 * Cross-provider wire compat derived from the single `resolveCacheStrategy` (endpoint + protocol + vendor namespace):
 *  - `anthropic_ephemeral` / `openrouter_anthropic`: explicit `cache_control` breakpoints (system, last tool, conversation);
 *  - `disabled` (loopback vLLM / Ollama / llama.cpp): no `prompt_cache_key`, no affinity headers, legacy `max_tokens`
 *    so strict servers never answer HTTP 400;
 *  - `implicit_prefix`: automatic prefix caching keyed by `prompt_cache_key` + session-affinity headers.
 */
export function buildModelCompat(
  settings: Pick<ProviderConfig, 'endpoint'> & Partial<Pick<ProviderConfig, 'protocol' | 'model'>>,
): ModelCompat {
  const strategy = resolveCacheStrategy(settings)
  const sessionAffinityFormat = isOpenRouterEndpoint(settings.endpoint)
    ? ('openrouter' as const)
    : ('openai' as const)
  if (strategy === 'disabled') {
    return {
      promptCacheKeyMode: 'disabled',
      sendSessionAffinityHeaders: false,
      sessionAffinityFormat,
      maxTokensField: 'max_tokens',
    }
  }
  const explicitBreakpoints =
    strategy === 'anthropic_ephemeral' || strategy === 'openrouter_anthropic'
  return {
    promptCacheKeyMode: 'enabled',
    sendSessionAffinityHeaders: true,
    sessionAffinityFormat,
    ...(explicitBreakpoints
      ? { cacheControlFormat: 'anthropic' as const, supportsCacheControlOnTools: true }
      : {}),
  }
}

/** Ephemeral per-turn digest prefix (see `swarm-worker.ts` live blackboard turn message). */
const LIVE_BLACKBOARD_PREFIX = 'Live blackboard'

type WireBlock = Record<string, unknown>
type WireMessage = { role?: unknown; content?: unknown } & Record<string, unknown>

function messageLeadingText(message: WireMessage | undefined): string {
  if (!message) return ''
  if (typeof message.content === 'string') return message.content
  if (Array.isArray(message.content)) {
    for (const block of message.content as WireBlock[]) {
      if (block && typeof block === 'object' && typeof block.text === 'string') return block.text
    }
  }
  return ''
}

function stripCacheControl(message: WireMessage): boolean {
  if (!Array.isArray(message.content)) return false
  let stripped = false
  for (const block of message.content as WireBlock[]) {
    if (block && typeof block === 'object' && 'cache_control' in block) {
      delete block.cache_control
      stripped = true
    }
  }
  return stripped
}

const BREAKPOINT_BLOCK_TYPES = new Set(['text', 'image', 'tool_result', 'tool_use'])

function placeCacheControl(message: WireMessage, cacheControl: unknown): boolean {
  if (typeof message.content === 'string') {
    if (!message.content) return false
    message.content = [{ type: 'text', text: message.content, cache_control: cacheControl }]
    return true
  }
  if (!Array.isArray(message.content)) return false
  const blocks = message.content as WireBlock[]
  for (let i = blocks.length - 1; i >= 0; i--) {
    const block = blocks[i]
    if (block && typeof block === 'object' && BREAKPOINT_BLOCK_TYPES.has(String(block.type))) {
      block.cache_control = cacheControl
      return true
    }
  }
  return false
}

/**
 * Move the conversation cache breakpoint off the ephemeral trailing `Live blackboard` user message onto the last
 * memorized turn (`messages[last - 1]`), so every turn reads the whole stable history from cache instead of writing a
 * fresh entry that ends in a digest which changes next turn. Mutates and returns `messages`; a no-op when the last
 * message is not a live blackboard digest or carries no breakpoint.
 */
export function applyPreLiveCacheBreakpoint<T extends WireMessage>(messages: T[]): T[] {
  if (!Array.isArray(messages) || messages.length < 2) return messages
  const last = messages[messages.length - 1]!
  if (last.role !== 'user' || !messageLeadingText(last).startsWith(LIVE_BLACKBOARD_PREFIX))
    return messages
  if (!Array.isArray(last.content)) return messages
  const blocks = last.content as WireBlock[]
  const marker = blocks.find(
    block => block && typeof block === 'object' && 'cache_control' in block,
  )
  if (!marker) return messages
  const cacheControl = marker.cache_control
  stripCacheControl(last)
  for (let i = messages.length - 2; i >= 0; i--) {
    const candidate = messages[i]!
    if (candidate.role === 'system' || candidate.role === 'developer') break
    if (placeCacheControl(candidate, cacheControl)) break
  }
  return messages
}

type PayloadHook = (payload: unknown, model: Model<Api>) => unknown

/** Compose a caller `onPayload` with the pre-live breakpoint rewrite (explicit-breakpoint strategies only). */
function withPreLiveBreakpoint(callerHook: unknown): PayloadHook {
  return async (payload, model) => {
    const upstream =
      typeof callerHook === 'function'
        ? await (callerHook as PayloadHook)(payload, model)
        : undefined
    const params = (upstream ?? payload) as { messages?: unknown }
    if (params && typeof params === 'object' && Array.isArray(params.messages)) {
      applyPreLiveCacheBreakpoint(params.messages as WireMessage[])
    }
    return params
  }
}

function protocolToApi(protocol: ProviderSettings['protocol']): Protocol {
  if (protocol === 'responses') return 'openai-responses'
  if (protocol === 'chat-completions') return 'openai-completions'
  return 'anthropic-messages'
}

function buildProviderModel(
  settings: ProviderConfig,
  api: Protocol,
  candidatePolicy: ProviderRuntimePolicy,
): Model<Protocol> {
  return {
    id: settings.model,
    name: settings.model,
    provider: providerId,
    api,
    baseUrl:
      settings.protocol === 'messages' ? settings.endpoint.replace(/\/v1$/, '') : settings.endpoint,
    input: ['text'],
    reasoning: candidatePolicy.thinkingLevel !== 'off',
    contextWindow: candidatePolicy.contextWindow,
    maxTokens: candidatePolicy.maxTokens,
    cost: {
      input: candidatePolicy.pricing.inputCostPerMtok,
      output: candidatePolicy.pricing.outputCostPerMtok,
      cacheRead: candidatePolicy.pricing.cachedInputCostPerMtok,
      cacheWrite: resolveCacheWriteCostPerMtok(settings, candidatePolicy.pricing),
    },
    compat: buildModelCompat(settings) as Model<Protocol>['compat'],
  }
}

export function buildSingleStreamImpl(
  host: ProviderCoreHost,
  settings: ProviderConfig,
  scenario: string,
  options: ProviderOptions,
  callCounter: { count: number; maxCalls: number },
  profileId?: string,
  fetchInternal: MakeFetchInternalOptions = {},
) {
  const api = protocolToApi(settings.protocol)
  const effectiveThinking: ThinkingLevel =
    scenario === 'connection'
      ? 'off'
      : (options.thinkingLevel ?? settings.thinkingLevel ?? DEFAULT_PROVIDER.thinkingLevel)
  const candidatePolicy = resolveProviderRuntimePolicy(settings, {
    role: options.roleAffinity,
    purpose: scenario === 'connection' ? 'connection' : options.purpose,
    thinkingLevel: effectiveThinking,
  })
  const activeThinking = candidatePolicy.thinkingLevel
  const thinkingEnabled = activeThinking !== 'off'
  const model = buildProviderModel(settings, api, candidatePolicy)
  const connection = scenario === 'connection'
  const chooseEvidenceTool = (transcript: { messages: { role: string }[] }) =>
    (scenario === 'worker-analysis' || scenario === 'response-analysis') &&
    transcript.messages.at(-1)?.role === 'user'
  const redactError = (text: string) => redactProviderText(text, settings.key, options.secrets)
  const effectiveTotalTimeoutMs = options.runtimePolicyManaged
    ? candidatePolicy.totalTimeoutMs
    : (options.totalTimeoutMs ?? defaultTotalTimeoutMs)
  const makeCallContext = (effectiveSessionId?: string, callerOnPayload?: unknown) => {
    const resolvedSessionId = compactWireSessionKey(
      runProviderBeforeRequestHooks({
        endpoint: settings.endpoint,
        model: settings.model,
        sessionId: effectiveSessionId,
        runId: options.runId,
        scenario,
      }).sessionId,
    )
    options.onCandidatePolicy?.(candidatePolicy, settings)
    const tracker = new SseToolCallArgTracker()
    const send = host.makeFetch(settings, scenario, options, callCounter, profileId, {
      ...fetchInternal,
      argTracker: tracker,
      candidatePolicy,
      ...(resolvedSessionId ? { sessionId: resolvedSessionId } : {}),
    })
    const explicitBreakpoints =
      candidatePolicy.cacheStrategy === 'anthropic_ephemeral' ||
      candidatePolicy.cacheStrategy === 'openrouter_anthropic'
    const streamOpts = {
      fetch: send,
      maxTokens: candidatePolicy.maxTokens,
      maxRetries: 0,
      timeoutMs: effectiveTotalTimeoutMs,
      ...(resolvedSessionId ? { sessionId: resolvedSessionId } : {}),
      ...(explicitBreakpoints ? { onPayload: withPreLiveBreakpoint(callerOnPayload) } : {}),
      // R2-H-2: Applied LAST so primary/caller `sOpts.apiKey` can never overwrite it.
      apiKey: settings.key,
    }
    return { tracker, streamOpts }
  }

  let implementation: ProviderStreams
  if (api === 'openai-responses') {
    implementation = {
      stream: (selected, transcript, sOpts) => {
        const { tracker, streamOpts } = makeCallContext(
          sOpts?.sessionId ?? options.sessionId,
          sOpts?.onPayload,
        )
        return wrapStreamWithToolCallIntegrity(
          responses(selected as Model<'openai-responses'>, transcript, {
            ...sOpts,
            ...streamOpts,
            ...(effectiveThinking !== 'off'
              ? { reasoningEffort: effectiveThinking }
              : { reasoningEffort: undefined }),
            ...(connection ? { toolChoice: 'required' as const } : {}),
          }),
          tracker,
          redactError,
        )
      },
      streamSimple: (selected, transcript, sOpts) => {
        const { tracker, streamOpts } = makeCallContext(
          sOpts?.sessionId ?? options.sessionId,
          sOpts?.onPayload,
        )
        return wrapStreamWithToolCallIntegrity(
          chooseEvidenceTool(transcript)
            ? responses(
                { ...(selected as Model<'openai-responses'>), reasoning: false },
                transcript,
                { ...sOpts, ...streamOpts, reasoningEffort: undefined, toolChoice: 'required' },
              )
            : simpleResponses(selected as Model<'openai-responses'>, transcript, {
                ...sOpts,
                ...streamOpts,
                ...(effectiveThinking !== 'off'
                  ? { reasoning: effectiveThinking }
                  : { reasoning: undefined }),
              }),
          tracker,
          redactError,
        )
      },
    }
  } else if (api === 'openai-completions') {
    implementation = {
      stream: (selected, transcript, sOpts) => {
        const { tracker, streamOpts } = makeCallContext(
          sOpts?.sessionId ?? options.sessionId,
          sOpts?.onPayload,
        )
        return wrapStreamWithToolCallIntegrity(
          chatCompletions(selected as Model<'openai-completions'>, transcript, {
            ...sOpts,
            ...streamOpts,
            ...(effectiveThinking !== 'off'
              ? { reasoningEffort: effectiveThinking }
              : { reasoningEffort: undefined }),
            ...(connection ? { toolChoice: 'required' as const } : {}),
          }),
          tracker,
          redactError,
        )
      },
      streamSimple: (selected, transcript, sOpts) => {
        const { tracker, streamOpts } = makeCallContext(
          sOpts?.sessionId ?? options.sessionId,
          sOpts?.onPayload,
        )
        return wrapStreamWithToolCallIntegrity(
          chooseEvidenceTool(transcript)
            ? chatCompletions(
                { ...(selected as Model<'openai-completions'>), reasoning: false },
                transcript,
                { ...sOpts, ...streamOpts, reasoningEffort: undefined, toolChoice: 'required' },
              )
            : simpleChatCompletions(selected as Model<'openai-completions'>, transcript, {
                ...sOpts,
                ...streamOpts,
                ...(effectiveThinking !== 'off'
                  ? { reasoning: effectiveThinking }
                  : { reasoning: undefined }),
              }),
          tracker,
          redactError,
        )
      },
    }
  } else {
    implementation = {
      stream: (selected, transcript, sOpts) => {
        const { tracker, streamOpts } = makeCallContext(
          sOpts?.sessionId ?? options.sessionId,
          sOpts?.onPayload,
        )
        return wrapStreamWithToolCallIntegrity(
          messages(selected as Model<'anthropic-messages'>, transcript, {
            ...sOpts,
            ...streamOpts,
            thinkingEnabled,
            ...(activeThinking !== 'off' ? { effort: activeThinking } : {}),
            ...(connection
              ? { toolChoice: { type: 'tool' as const, name: 'kovo_connection' } }
              : {}),
          }),
          tracker,
          redactError,
        )
      },
      streamSimple: (selected, transcript, sOpts) => {
        const { tracker, streamOpts } = makeCallContext(
          sOpts?.sessionId ?? options.sessionId,
          sOpts?.onPayload,
        )
        return wrapStreamWithToolCallIntegrity(
          chooseEvidenceTool(transcript)
            ? messages(selected as Model<'anthropic-messages'>, transcript, {
                ...sOpts,
                ...streamOpts,
                thinkingEnabled: false,
                toolChoice: { type: 'tool', name: 'derive_evidence' },
              })
            : simpleMessages(selected as Model<'anthropic-messages'>, transcript, {
                ...sOpts,
                ...streamOpts,
                ...(activeThinking !== 'off' ? { reasoning: activeThinking } : {}),
              }),
          tracker,
          redactError,
        )
      },
    }
  }

  return { model, implementation }
}

export function providerWithHost(
  host: ProviderCoreHost,
  settings: ProviderConfig,
  scenario: string,
  signalOrOptions?: AbortSignal | ProviderOptions,
  record?: CallRecorder,
) {
  const options: ProviderOptions =
    signalOrOptions instanceof AbortSignal
      ? { signal: signalOrOptions, record }
      : (signalOrOptions ?? { record })
  const callCounter = { count: 0, maxCalls: options.maxCalls ?? defaultMaxCalls }
  const { model, implementation } = buildSingleStreamImpl(
    host,
    settings,
    scenario,
    options,
    callCounter,
    settings.id,
    {
      chargeLogicalTurn: true,
      retryTransientInFetch: true,
    },
  )
  const models = createModels({ identity: { attribution: null } })
  models.setProvider(
    createProvider<Api>({
      id: providerId,
      auth: {
        apiKey: {
          name: 'Workspace provider key',
          resolve: async () => ({ auth: { apiKey: settings.key } }),
        },
      },
      api: implementation,
      models: [model],
    }),
  )
  return { models, model }
}

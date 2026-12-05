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
  resolveProviderRuntimePolicy,
  type ProviderRuntimePolicy,
} from '../../provider-runtime-policy.ts'
import {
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

function buildModelCompat(settings: Pick<ProviderConfig, 'endpoint'>) {
  let isOpenRouter = false
  try {
    const host = new URL(settings.endpoint).hostname.toLowerCase()
    isOpenRouter = host === 'openrouter.ai' || host.endsWith('.openrouter.ai')
  } catch {
    isOpenRouter = settings.endpoint.toLowerCase().includes('openrouter.ai')
  }
  return {
    promptCacheKeyMode: 'enabled' as const,
    sendSessionAffinityHeaders: true,
    sessionAffinityFormat: isOpenRouter ? ('openrouter' as const) : ('openai' as const),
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
      cacheWrite: 0,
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
  const makeCallContext = (effectiveSessionId?: string) => {
    const resolvedSessionId = runProviderBeforeRequestHooks({
      endpoint: settings.endpoint,
      model: settings.model,
      sessionId: effectiveSessionId,
      runId: options.runId,
      scenario,
    }).sessionId
    options.onCandidatePolicy?.(candidatePolicy, settings)
    const tracker = new SseToolCallArgTracker()
    const send = host.makeFetch(settings, scenario, options, callCounter, profileId, {
      ...fetchInternal,
      argTracker: tracker,
      candidatePolicy,
      ...(resolvedSessionId ? { sessionId: resolvedSessionId } : {}),
    })
    const streamOpts = {
      fetch: send,
      maxTokens: candidatePolicy.maxTokens,
      maxRetries: 0,
      timeoutMs: effectiveTotalTimeoutMs,
      ...(resolvedSessionId ? { sessionId: resolvedSessionId } : {}),
      // R2-H-2: Applied LAST so primary/caller `sOpts.apiKey` can never overwrite it.
      apiKey: settings.key,
    }
    return { tracker, streamOpts }
  }

  let implementation: ProviderStreams
  if (api === 'openai-responses') {
    implementation = {
      stream: (selected, transcript, sOpts) => {
        const { tracker, streamOpts } = makeCallContext(sOpts?.sessionId ?? options.sessionId)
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
        const { tracker, streamOpts } = makeCallContext(sOpts?.sessionId ?? options.sessionId)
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
        const { tracker, streamOpts } = makeCallContext(sOpts?.sessionId ?? options.sessionId)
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
        const { tracker, streamOpts } = makeCallContext(sOpts?.sessionId ?? options.sessionId)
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
        const { tracker, streamOpts } = makeCallContext(sOpts?.sessionId ?? options.sessionId)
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
        const { tracker, streamOpts } = makeCallContext(sOpts?.sessionId ?? options.sessionId)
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

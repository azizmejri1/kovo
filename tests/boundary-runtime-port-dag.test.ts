/**
 * Boundary -> runtime/orchestration port inversion guard (Council 15 Phase 2).
 *
 * The Tier-3 Safety Judge (`approval-judge.ts`) reaches the provider stack only through
 * `core/ports/llm-judge.ts` (registered by `runtime/llm/provider.ts` at load), and `canary-broker.ts`
 * cancels OOB drains only through `core/ports/oob-drain.ts`. Neither boundary module may import
 * `runtime`/`orchestration` again, and the registered judge adapter must stay the SAME provider
 * classifier (one authoritative path) while an unregistered port fails closed.
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DEFAULT_LAYER_MAP, loadLayerMap } from '../scripts/check-extension-footprint.ts'
import { createLayerResolver } from '../scripts/check-layer-boundaries.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { createSafetyJudgeLlmCall } from '../src/server/boundary/transport/approval-judge.ts'
import { llmJudgePort, registerLlmJudgePort } from '../src/server/core/ports/llm-judge.ts'
import type { LlmJudgePort, LlmJudgeProfile } from '../src/server/core/ports/llm-judge.ts'
import { classifyProviderFailure, QuotaExhaustedError } from '../src/server/runtime/llm/provider.ts'

const root = resolve(fileURLToPath(import.meta.url), '../..')
const map = loadLayerMap(join(root, DEFAULT_LAYER_MAP))
const resolver = createLayerResolver(map)
const config = loadResolverConfig(root)

/** Every cross-layer import target layer (value + typeOnly) of `file`. */
function importedLayers(file: string): Map<string, string> {
  const fromLayer = resolver.layerOf(file)
  assert.ok(fromLayer, `${file} has no layer assignment`)
  const out = new Map<string, string>()
  for (const e of extractResolvedImports(file, config)) {
    if (!e.resolved || !e.isLocal) continue
    const toLayer = resolver.layerOf(e.resolved)
    if (toLayer && toLayer !== fromLayer) out.set(e.resolved, toLayer)
  }
  return out
}

const PROFILE = { id: 'judge-profile' } as LlmJudgeProfile

describe('boundary -> runtime/orchestration port inversion', () => {
  test('approval-judge and canary-broker import no runtime/orchestration/app module', () => {
    for (const file of [
      'src/server/boundary/transport/approval-judge.ts',
      'src/server/boundary/transport/canary-broker.ts',
    ]) {
      const upward = [...importedLayers(file)].filter(([, layer]) =>
        ['runtime', 'orchestration', 'engine', 'app'].includes(layer),
      )
      assert.deepEqual(upward, [], file)
    }
  })

  test('core/ports/llm-judge.ts imports only shared/core', () => {
    const layers = new Set(importedLayers('src/server/core/ports/llm-judge.ts').values())
    assert.deepEqual(
      [...layers].filter(l => l !== 'shared' && l !== 'core'),
      [],
    )
  })

  test('provider.ts registers the authoritative classifier on load', () => {
    assert.equal(llmJudgePort().classifyFailure, classifyProviderFailure)
  })

  test('judge call routes redacted prompts through the port and rethrows typed provider failures', async () => {
    const real = llmJudgePort()
    const seen: Array<{
      purpose: string
      profiles: number
      systemPrompt: string
      user: string
      runId?: string
      hasFetch: boolean
    }> = []
    const fake: LlmJudgePort = {
      classifyFailure: real.classifyFailure,
      openFastStream: async (profiles, purpose, request, options) => {
        seen.push({
          purpose,
          profiles: profiles.length,
          systemPrompt: request.systemPrompt,
          user: request.messages[0]!.content,
          runId: options.runId,
          hasFetch: typeof options.fetch === 'function',
        })
        return {
          async *[Symbol.asyncIterator]() {
            yield { type: 'text_delta', delta: '  {"ok":true}  ' }
          },
          result: async () => ({ stopReason: 'stop' }),
        }
      },
    }
    const unregister = registerLlmJudgePort(fake)
    try {
      const call = createSafetyJudgeLlmCall([PROFILE], {
        runId: 'run-1',
        secrets: [{ value: 'hunter2-secret', placeholder: '[s]' }],
      })
      assert.equal(
        await call({ systemPrompt: 'sys hunter2-secret', userPrompt: 'user hunter2-secret' }),
        '{"ok":true}',
      )
      assert.deepEqual(seen, [
        {
          purpose: 'approval-safety-judge',
          profiles: 1,
          systemPrompt: 'sys [s]',
          user: 'user [s]',
          runId: 'run-1',
          hasFetch: false,
        },
      ])
    } finally {
      unregister()
    }

    const failing = registerLlmJudgePort({
      classifyFailure: real.classifyFailure,
      openFastStream: async () => ({
        async *[Symbol.asyncIterator]() {},
        result: async () => ({
          stopReason: 'error',
          errorMessage: '402 Insufficient credits (quota exhausted)',
        }),
      }),
    })
    try {
      const call = createSafetyJudgeLlmCall([PROFILE])
      await assert.rejects(
        () => call({ systemPrompt: 's', userPrompt: 'u' }),
        (err: unknown) => err instanceof QuotaExhaustedError,
      )
    } finally {
      failing()
      registerLlmJudgePort(real)
    }
  })

  test('an unregistered port fails closed (rejects with a diagnostic, classifies nothing)', async () => {
    const real = llmJudgePort()
    registerLlmJudgePort(real)() // unregister -> inert placeholder
    try {
      assert.equal(llmJudgePort().classifyFailure(new Error('429 rate limited')), null)
      const call = createSafetyJudgeLlmCall([PROFILE])
      await assert.rejects(() => call({ systemPrompt: 's', userPrompt: 'u' }), /not registered/)
    } finally {
      registerLlmJudgePort(real)
    }
  })
})

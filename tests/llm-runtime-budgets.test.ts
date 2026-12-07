import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { describe, it } from 'node:test'

import {
  LLM_CONTEXT_COMPACT_BOUNDS,
  PROMPT_PREFIX_BUDGET_BOUNDS,
  resolveCompactionTokens,
  resolvePromptPrefixChars,
  resolveSandboxReplPoolSize,
  resolveToolOutputMaxBytes,
  SANDBOX_REPL_POOL_BOUNDS,
  HOST_COMPUTE_POOL_CONCURRENCY_CAP,
  resolveHostComputePoolConcurrency,
  TOOL_OUTPUT_BUDGET_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { KOVO_CONFIG_KEYS, LLM_RUNTIME_ENV_KEYS } from '../src/server/core/config/schema.ts'
import { createSeamTrace, isSeamCounter } from '../src/server/core/ports/run-graph.ts'
import { isPipelineFlag } from '../scripts/check-seam-reachability.ts'

const WINDOWS = [32_000, 128_000, 200_000, 1_000_000] as const
const MAX_OUTPUTS = [4_096, 8_192, 16_384] as const
const EXTREME = [undefined, '0', '-1', '999999999', 'abc', '', ' 12000 ', '1e9'] as const
const envOf = (key: string, raw: string | undefined): Record<string, string | undefined> =>
  raw === undefined ? {} : { [key]: raw }

describe('LLM runtime budgets: compaction thresholds', () => {
  it('clamps every window x maxOutput x env override and keeps target < trigger < inputBudget', () => {
    for (const window of WINDOWS) {
      for (const maxOutput of MAX_OUTPUTS) {
        for (const raw of EXTREME) {
          const b = resolveCompactionTokens(
            window,
            maxOutput,
            envOf(LLM_CONTEXT_COMPACT_BOUNDS.envKey, raw),
          )
          const tag = `${window}/${maxOutput}/${String(raw)}`
          assert.equal(b.inputBudget, window - maxOutput, tag)
          assert.ok(b.compactTarget >= 1, tag)
          assert.ok(b.compactTarget < b.compactTrigger, tag)
          assert.ok(b.compactTrigger < b.inputBudget, tag)
          assert.ok(b.compactTrigger >= LLM_CONTEXT_COMPACT_BOUNDS.minTokens, tag)
          assert.ok(b.compactTrigger <= LLM_CONTEXT_COMPACT_BOUNDS.hardMaxTokens, tag)
          assert.ok(
            Number.isSafeInteger(b.compactTrigger) && Number.isSafeInteger(b.compactTarget),
            tag,
          )
        }
      }
    }
  })

  it('ignores 0 / -1 / malformed overrides and clamps huge ones to the physical ceiling', () => {
    const key = LLM_CONTEXT_COMPACT_BOUNDS.envKey
    const def = resolveCompactionTokens(128_000, 8_192, {})
    assert.equal(def.source, 'default')
    assert.equal(def.compactTrigger, Math.floor(119_808 * 0.65))
    for (const raw of ['0', '-1', 'abc'])
      assert.deepEqual(resolveCompactionTokens(128_000, 8_192, { [key]: raw }), def)
    assert.equal(
      resolveCompactionTokens(128_000, 8_192, { [key]: '999999999' }).compactTrigger,
      119_807,
    )
    assert.equal(
      resolveCompactionTokens(1_000_000, 8_192, { [key]: '999999999' }).compactTrigger,
      600_000,
    )
    assert.equal(resolveCompactionTokens(1_000_000, 8_192, {}).compactTrigger, 600_000)
    assert.equal(resolveCompactionTokens(128_000, 8_192, { [key]: '1' }).compactTrigger, 8_000)
  })

  it('fails fast on a window that cannot hold minTokens of input', () => {
    assert.throws(() => resolveCompactionTokens(16_000, 8_192, {}), RangeError)
    assert.throws(() => resolveCompactionTokens(Number.NaN, 0, {}), RangeError)
    assert.throws(() => resolveCompactionTokens(0, 0, {}), RangeError)
  })
})

describe('LLM runtime budgets: prompt prefix, tool output, REPL pool', () => {
  it('prompt prefix and tool output stay within [min, hardMax] for every window and override', () => {
    for (const window of WINDOWS) {
      for (const raw of EXTREME) {
        const p = resolvePromptPrefixChars(window, envOf(PROMPT_PREFIX_BUDGET_BOUNDS.envKey, raw))
        assert.ok(
          p >= PROMPT_PREFIX_BUDGET_BOUNDS.minChars &&
            p <= PROMPT_PREFIX_BUDGET_BOUNDS.hardMaxChars,
          `${window}/${String(raw)}`,
        )
        const t = resolveToolOutputMaxBytes(window, envOf(TOOL_OUTPUT_BUDGET_BOUNDS.envKey, raw))
        assert.ok(
          t >= TOOL_OUTPUT_BUDGET_BOUNDS.minBytes && t <= TOOL_OUTPUT_BUDGET_BOUNDS.hardMaxBytes,
          `${window}/${String(raw)}`,
        )
      }
    }
    assert.equal(resolvePromptPrefixChars(128_000, {}), 51_200)
    assert.equal(resolvePromptPrefixChars(1_000_000, {}), 96_000)
    assert.equal(resolveToolOutputMaxBytes(32_000, {}), 16 * 1024)
    assert.equal(
      resolveToolOutputMaxBytes(1_000_000, { [TOOL_OUTPUT_BUDGET_BOUNDS.envKey]: '999999999' }),
      96 * 1024,
    )
  })

  it('REPL pool follows worker concurrency up to defaultMax; env clamps to [1, hardMax]', () => {
    const key = SANDBOX_REPL_POOL_BOUNDS.envKey
    assert.equal(resolveSandboxReplPoolSize(3, {}), 3)
    assert.equal(resolveSandboxReplPoolSize(64, {}), SANDBOX_REPL_POOL_BOUNDS.defaultMax)
    for (const bad of [0, -1, Number.NaN, Number.POSITIVE_INFINITY])
      assert.equal(resolveSandboxReplPoolSize(bad, {}), 1)
    assert.equal(
      resolveSandboxReplPoolSize(2, { [key]: '999999999' }),
      SANDBOX_REPL_POOL_BOUNDS.hardMax,
    )
    assert.equal(resolveSandboxReplPoolSize(2, { [key]: '0' }), 2)
    assert.equal(resolveSandboxReplPoolSize(2, { [key]: '-1' }), 2)
    assert.equal(resolveSandboxReplPoolSize(2, { [key]: '12' }), 12)
  })
})

describe('LLM runtime budgets: host-compute lane concurrency', () => {
  it('caps cores at the registered default and reports the clamp', () => {
    const { defaultCap, hardMax, envKey } = HOST_COMPUTE_POOL_CONCURRENCY_CAP
    assert.deepEqual(resolveHostComputePoolConcurrency(4, {}), {
      maxConcurrency: 4,
      cores: 4,
      cap: defaultCap,
      source: 'default',
      clamped: false,
    })
    const wide = resolveHostComputePoolConcurrency(64, {})
    assert.equal(wide.maxConcurrency, defaultCap)
    assert.equal(wide.clamped, true)
    assert.equal(resolveHostComputePoolConcurrency(Number.NaN, {}).maxConcurrency, 1)
    const env = resolveHostComputePoolConcurrency(64, { [envKey]: '12' })
    assert.equal(env.maxConcurrency, 12)
    assert.equal(env.source, 'env')
    assert.equal(resolveHostComputePoolConcurrency(64, { [envKey]: '999' }).maxConcurrency, hardMax)
    assert.equal(resolveHostComputePoolConcurrency(64, { [envKey]: '0' }).cap, defaultCap)
  })
})

describe('LLM runtime budgets: config registration and seam counters', () => {
  it('registers every LLM budget env key as operational and never as a pipeline flag', () => {
    const registered = Object.values(KOVO_CONFIG_KEYS) as Array<{ env: string; kind: string }>
    for (const env of Object.values(LLM_RUNTIME_ENV_KEYS)) {
      const entry = registered.find(d => d.env === env)
      assert.ok(entry, `${env} registered`)
      assert.equal(entry.kind, 'operational')
      assert.equal(isPipelineFlag(env), false, env)
    }
    assert.deepEqual(
      [
        LLM_CONTEXT_COMPACT_BOUNDS.envKey,
        PROMPT_PREFIX_BUDGET_BOUNDS.envKey,
        TOOL_OUTPUT_BUDGET_BOUNDS.envKey,
        SANDBOX_REPL_POOL_BOUNDS.envKey,
        HOST_COMPUTE_POOL_CONCURRENCY_CAP.envKey,
      ].sort(),
      Object.values(LLM_RUNTIME_ENV_KEYS).sort(),
    )
  })

  it('exposes the C22 seam counters on a fresh zeroed trace', () => {
    const counters = [
      'llm.runtime_profile.resolved',
      'llm.wire_compat.cache_policy_applied',
      'llm.turn.context_rows',
      'swarm.prompt_budget.allocated',
      'swarm.compactor.turns_metered',
      'swarm.compactor.folded',
      'swarm.compactor.overflow_recovered',
      'swarm.compactor.amnesia_rereads',
      'llm.tool_result.bytes_recorded',
    ]
    const trace = createSeamTrace()
    for (const c of counters) {
      assert.ok(isSeamCounter(c), c)
      if (!isSeamCounter(c)) continue
      assert.equal(trace.snapshot()[c], 0)
      trace.count(c, 2)
      assert.equal(trace.get(c), 2)
    }
  })

  it('check-seam-reachability exits 0 with an empty pipelineFlags inventory', () => {
    const res = spawnSync(process.execPath, ['scripts/check-seam-reachability.ts', '--json'], {
      encoding: 'utf8',
      timeout: 60_000,
    })
    assert.equal(res.status, 0, res.stderr.slice(-2000))
    const report = JSON.parse(res.stdout) as { current: { pipelineFlags: string[] } }
    assert.deepEqual(report.current.pipelineFlags, [])
  })
})

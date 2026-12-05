/**
 * LLM runtime compaction cutover: every swarm worker conversation is metered by ONE closed-loop `ContextCompactor`
 * sized from the pool's `ProviderRuntimePolicy.contextBudget` (no fixed turn-window memo).
 *
 * Hermetic: a synthetic provider driver measures each request (system + messages) at a fixed bytes-per-token ratio,
 * reports that usage back like a real provider, and answers an over-window prompt with a typed `context_overflow`
 * (the HTTP 400 a real provider returns). < 2s, $0 LLM.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { resolveProviderRuntimePolicy } from '../src/server/provider-runtime-policy.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import type { ContextMessage } from '../src/server/engine/context-fork.ts'
import { resolveV9TurnTimeouts, v9SessionKey } from '../src/server/engine/live-turn-driver.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { SwarmBlackboard } from '../src/server/engine/swarm-blackboard.ts'
import {
  attachTurnUsage,
  resolveSwarmContextBudget,
  runSwarmWorkerLoop,
  turnUsageOf,
  type SwarmContextBudget,
  type SwarmWorkerHost,
  type SwarmWorkerSummary,
  type SwarmWorkerTurnRequest,
} from '../src/server/engine/swarm-worker.ts'

/** Synthetic tokenizer: denser than the compactor's 2.6 B/token prior, so the closed loop must calibrate. */
const SYNTH_BYTES_PER_TOKEN = 3
const TOOL_RESULT_BYTES = 4_000

function budgetFor(contextWindow: number): SwarmContextBudget {
  const policy = resolveProviderRuntimePolicy({ model: `synth-${contextWindow}`, contextWindow })
  return resolveSwarmContextBudget(policy.contextBudget)
}

function host(
  events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }>,
): SwarmWorkerHost {
  return {
    blackboard: new SwarmBlackboard(),
    knowledge: buildAppKnowledgeIndex({ routes: [] }),
    routeCatalog: '(none)',
    onSeamEvent: (kind, detail) => void events.push({ kind, detail }),
    spawnWorker: () => ({ accepted: false, reason: 'disabled' }),
    isOriginQuarantined: () => false,
    turnBudgetExhausted: () => false,
  }
}

const requestTokens = (req: SwarmWorkerTurnRequest): number =>
  Math.ceil(
    (Buffer.byteLength(req.system, 'utf8') +
      req.messages.reduce((n, m) => n + Buffer.byteLength(m.content, 'utf8'), 0)) /
      SYNTH_BYTES_PER_TOKEN,
  )

/** Request i's history (all but the volatile live tail) must extend request i-1's history byte-for-byte. */
function kvPrefixInvalidations(sent: readonly (readonly ContextMessage[])[]): number {
  let invalidations = 0
  for (let i = 1; i < sent.length; i += 1) {
    const prev = sent[i - 1]!.slice(0, -1)
    const cur = sent[i]!.slice(0, -1)
    const extends_ =
      cur.length >= prev.length &&
      prev.every((m, k) => m.content === cur[k]!.content && m.role === cur[k]!.role)
    if (!extends_) invalidations += 1
  }
  return invalidations
}

interface SynthRun {
  readonly summary: SwarmWorkerSummary
  readonly events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }>
  readonly sent: ContextMessage[][]
  readonly overflow400s: number
  readonly maxPromptTokens: number
}

async function runSynthProfile(
  contextWindow: number,
  turns: number,
  opts: { readonly overflowAtTurn?: number } = {},
): Promise<SynthRun> {
  const budget = budgetFor(contextWindow)
  const inputCeiling = budget.effectiveContextWindow - budget.maxOutputTokens
  const events: SynthRun['events'] = []
  const sent: ContextMessage[][] = []
  let overflow400s = 0
  let maxPromptTokens = 0
  let injected = false
  const summary = await runSwarmWorkerLoop({
    spec: { workerId: 'hunter-1', role: 'hunter', brief: 'audit the module', maxTurns: turns },
    host: host(events),
    contextBudget: budget,
    onTurn: () => undefined,
    driver: async req => {
      const tokens = requestTokens(req)
      if (tokens > inputCeiling || (req.turn === opts.overflowAtTurn && !injected)) {
        injected = true
        overflow400s += 1
        throw Object.assign(new Error('HTTP 400 context length exceeded'), {
          kind: 'context_overflow',
        })
      }
      sent.push([...req.messages])
      maxPromptTokens = Math.max(maxPromptTokens, tokens)
      return {
        actions: [{ tool: 'read_source', callId: `c${req.turn}`, path: `src/f${req.turn}.ts` }],
        usage: { actualInputTokens: tokens, actualOutputTokens: 64, cachedInputTokens: 0 },
      }
    },
    executeTool: async (_w, action) =>
      JSON.stringify({
        ok: true,
        tool: action.tool,
        path: action.path,
        content: 'x'.repeat(TOOL_RESULT_BYTES),
      }),
  })
  return { summary, events, sent, overflow400s, maxPromptTokens }
}

const count = (run: SynthRun, kind: string): number =>
  run.events.filter(e => e.kind === kind).length

test('32K synth profile: ContextCompactor folds on the closed-loop gauge with zero overflow deaths', async () => {
  const run = await runSynthProfile(32_768, 48)
  const budget = budgetFor(32_768)
  const diag = JSON.stringify({
    summary: run.summary,
    overflow400s: run.overflow400s,
    max: run.maxPromptTokens,
    budget,
  })
  assert.equal(run.summary.stopReason, 'max_turns', diag)
  assert.equal(run.summary.turnsUsed, 48, diag)
  assert.ok(count(run, 'swarm.compactor.folded') > 0, `folded > 0: ${diag}`)
  assert.equal(count(run, 'swarm.compactor.turns_metered'), 48, diag)
  assert.ok(run.maxPromptTokens < budget.effectiveContextWindow - budget.maxOutputTokens, diag)
  // Provider usage re-based the gauge every turn (closed loop), and calibrated bytes/token toward the real tokenizer.
  const last = run.events.filter(e => e.kind === 'swarm.compactor.turns_metered').at(-1)!.detail
  assert.equal(last.closedLoopCalibrated, 48, diag)
  assert.ok(
    Number(last.bytesPerToken) > 2.6,
    `calibrated toward ${SYNTH_BYTES_PER_TOKEN} B/token: ${diag}`,
  )
  assert.equal(run.overflow400s, 0, `no prompt ever reached the window: ${diag}`)
})

test('context_overflow (HTTP 400) is recovered by an emergency fold and the SAME turn is re-sent', async () => {
  const run = await runSynthProfile(32_768, 12, { overflowAtTurn: 7 })
  const diag = JSON.stringify({ summary: run.summary, kinds: run.events.map(e => e.kind) })
  assert.equal(run.overflow400s, 1, diag)
  assert.equal(count(run, 'swarm.compactor.overflow_recovered'), 1, diag)
  assert.equal(run.summary.stopReason, 'max_turns', diag)
  assert.equal(run.summary.turnsUsed, 12, `the overflowed turn is retried, never burned: ${diag}`)
  const folds = run.events
    .filter(e => e.kind === 'swarm.compactor.folded')
    .map(e => e.detail.reason)
  assert.deepEqual(folds.slice(0, 1), ['emergency'], diag)
})

test('200K 60-turn profile: zero compactions and zero KV-prefix invalidations (append-only history)', async () => {
  const run = await runSynthProfile(200_000, 60)
  const diag = JSON.stringify({
    summary: run.summary,
    max: run.maxPromptTokens,
    budget: budgetFor(200_000),
  })
  assert.equal(run.summary.turnsUsed, 60, diag)
  assert.equal(count(run, 'swarm.compactor.folded'), 0, diag)
  const last = run.events.filter(e => e.kind === 'swarm.compactor.turns_metered').at(-1)!.detail
  assert.equal(last.compactions, 0, diag)
  assert.equal(kvPrefixInvalidations(run.sent), 0, diag)
  // The frozen kickoff (Turn-1 briefing) is messages[0] on every turn; the volatile live digest is always last.
  const kickoffs = new Set(run.sent.map(m => m[0]!.content))
  assert.equal(kickoffs.size, 1, diag)
  assert.ok(
    run.sent.every(m => m.at(-1)!.content.startsWith('Live blackboard')),
    diag,
  )
})

test('context budget scales with the pool window and threads one tool-result byte budget', () => {
  const small = budgetFor(32_768)
  const large = budgetFor(1_000_000)
  assert.ok(small.compactTriggerTokens < small.effectiveContextWindow - small.maxOutputTokens)
  assert.ok(small.compactTargetTokens < small.compactTriggerTokens)
  assert.ok(large.compactTriggerTokens > small.compactTriggerTokens)
  assert.ok(large.toolResultBytes >= small.toolResultBytes)
  assert.ok(large.promptPrefixChars >= small.promptPrefixChars)
  const actions = attachTurnUsage([{ tool: 'complete' }], { actualInputTokens: 10 })
  assert.equal(turnUsageOf(actions)?.actualInputTokens, 10)
  assert.equal(
    turnUsageOf(attachTurnUsage([{ tool: 'complete' }], { actualInputTokens: 0 })),
    undefined,
  )
})

test('session keys stay <= 48 chars, collision-free, and short sim keys pass verbatim', () => {
  const runId = randomUUID()
  const keys = [
    'hunter-1',
    'hunter-10',
    'hunter-11',
    'sibling_sweep-123',
    'x'.repeat(80),
    'x'.repeat(81),
  ].map(w => v9SessionKey(runId, 'asset_swarm', w))
  for (const k of keys) assert.ok(k.length <= 48, `${k.length}: ${k}`)
  assert.equal(new Set(keys).size, keys.length)
  assert.ok(keys[0]!.endsWith(':asset_swarm:hunter-1'), 'short ids stay readable')
  assert.equal(v9SessionKey(runId, 'a'.repeat(60), 'hunter-1').length <= 48, true)
  assert.equal(
    v9SessionKey('run_x', 'asset_synth_0', 'hunter-1'),
    'kovo:run_x:v9:asset_synth_0:hunter-1',
  )
})

test('turn timeouts come from the candidate ProviderRuntimePolicy and extend with the uncached prefill', () => {
  const candidate = {
    id: 'p1',
    name: 'p1',
    endpoint: 'http://127.0.0.1:9/v1',
    model: 'synth-128k',
    protocol: 'responses',
    key: 'sk-test',
    enabled: true,
    priority: 1,
    contextWindow: 128_000,
    maxTokens: 2048,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  } as unknown as ResolvedModelProfile
  const policy = resolveProviderRuntimePolicy(candidate, { role: 'tactical', purpose: 'worker' })
  const warm = resolveV9TurnTimeouts(candidate, 900_000)
  const cold = resolveV9TurnTimeouts(candidate, 900_000, undefined, {
    uncachedPromptTokens: 150_000,
  })
  assert.equal(warm.firstEventTimeoutMs, policy.noTokenWatchdogMs)
  assert.equal(
    cold.firstEventTimeoutMs,
    policy.noTokenWatchdogMs + 60_000,
    '150K uncached tokens at 2.5K tok/s',
  )
  assert.ok(cold.totalTimeoutMs >= cold.firstEventTimeoutMs + cold.idleTimeoutMs)
  assert.ok(warm.idleTimeoutMs <= policy.noTokenWatchdogMs)
})

test('no pipeline feature flags were added (seam-reachability baseline stays empty)', () => {
  const baseline = JSON.parse(readFileSync('scripts/pipeline-flags-baseline.json', 'utf8')) as {
    pipelineFlags: unknown[]
  }
  assert.deepEqual(baseline.pipelineFlags, [])
})

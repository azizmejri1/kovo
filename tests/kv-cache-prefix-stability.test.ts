/**
 * Immutable messages[0..1] KV-cache prefix (C12 Wave 1A).
 *
 * Failure class: host-side dynamic state (confirmed/remaining digest upserts, live world-state renders) was folded into
 * the branch's messages[0..1] on later turns, so the provider prompt prefix changed on every turn and DeepSeek / OpenRouter
 * KV prefix caching never hit. Guards:
 *   - pure guard: over 15 simulated coordinator turns (real fork manager + digest injector + delta compaction, changing
 *     world handles and budget ticks) the SENT messages[0..1] stay byte-identical (`kvPrefixHash` constant,
 *     `kvPrefixMutations === 0`) and every dynamic update lands in an append-only tail delta;
 *   - live driver seam: 15 turns through `createV9TurnDriver` against a mock Responses provider send a byte-identical
 *     instructions + first input item every turn and expose `metrics.kvPrefix`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { buildTurnDeltaMessage, compactBranchDeltaMessages, createKvPrefixGuard } from '../src/server/engine/branch-compaction.ts'
import { applyLiveWorldStateAndDigest } from '../src/server/engine/confirmed-endpoint-ledger.ts'
import { ContextForkManager, hashContextPrefix, type ContextMessage } from '../src/server/engine/context-fork.ts'
import { createV9TurnDriver, type V9TurnDriverMetrics } from '../src/server/engine/live-turn-driver.ts'
import type { Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { withEnv } from './helpers/with-env.ts'
import { createMockResponsesServer } from './sim/mock-provider.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const TURNS = 15
const COMPACT_THRESHOLD = 12
const WORLD_HEADER = '## Persona World State'
const SYSTEM = 'You are the asset owner for asset_ledger. Verify invariants with differential probes, then settle.'
const KICKOFF = 'Begin the defensive verification sweep for asset \'asset_ledger\'.\n## Confirmed & Remaining Status\nAlready confirmed (DO NOT re-probe or re-verify): []\nRemaining unconfirmed leads/anomalies (PRIORITIZE THESE): [GET /api/ledger/{id}]'

const TURN_BUDGET = 40
/** World handles + budget tick: unchanged for turns 1-6 (digest then upserts into the last persistent user message, i.e. messages[1]), churning after. */
const worldState = (turn: number): string => {
  const epoch = turn <= 6 ? 1 : turn
  return `${WORLD_HEADER}\nmember_a handles: ${Array.from({ length: Math.ceil(epoch / 3) }, (_, i) => `ledger_${i + 1}`).join(', ')}\nbudget tick: ${TURN_BUDGET - epoch} turns left`
}
const digest = (confirmed: number): string => [
  '## Confirmed & Remaining Status',
  `Already confirmed (DO NOT re-probe or re-verify): [${Array.from({ length: confirmed }, (_, i) => `GET /api/ledger/${i + 1}`).join(', ')}]`,
  `Remaining unconfirmed leads/anomalies (PRIORITIZE THESE): [${confirmed >= 2 ? '' : 'GET /api/ledger/{id}'}]`,
].join('\n')

/** One coordinator turn: materialize -> inject live world state + digest (the historical prefix-mutation seam). */
function coordinatorMessages(forks: ContextForkManager, branchId: string, turn: number): readonly ContextMessage[] {
  return applyLiveWorldStateAndDigest({
    messages: forks.materializeMessages(branchId), into: 'system', initialWorldState: worldState(1), liveWorldState: worldState(turn),
    worldStateHeader: WORLD_HEADER, confirmedDigest: turn >= 4 ? digest(turn >= 9 ? 2 : 1) : '',
  })
}

function appendToolTurn(forks: ContextForkManager, branchId: string, turn: number): void {
  const callId = `call_${turn}`
  forks.appendDelta(branchId, { role: 'assistant', name: callId, content: JSON.stringify({ tool: 'http_send', arguments: { method: 'GET', path: `/api/ledger/${turn}`, principalId: 'member_a' } }) })
  forks.appendDelta(branchId, { role: 'tool', name: callId, content: JSON.stringify({ exchangeId: `ex_${turn}`, status: 200, wireSent: true }) })
}

test('pure guard: 15 turns of world/digest/budget churn + compaction keep the sent messages[0..1] byte-identical', () => {
  const forks = new ContextForkManager()
  const root = forks.createRootBranch('asset_ledger', [{ role: 'system', content: SYSTEM }, { role: 'user', content: KICKOFF }])
  const guard = createKvPrefixGuard()
  let frozenHash: string | undefined, sawUpstreamMutation = false, sawCompaction = false, sawDelta = false
  let firstSent: readonly ContextMessage[] | undefined
  for (let turn = 1; turn <= TURNS; turn += 1) {
    const upstream = coordinatorMessages(forks, root.branchId, turn)
    if (firstSent && (upstream[0]!.content !== firstSent[0]!.content || upstream[1]!.content !== firstSent[1]!.content)) sawUpstreamMutation = true
    const out = guard.apply(`asset_ledger\u0000${root.branchId}`, turn, upstream)
    firstSent ??= out.messages.slice(0, 2)
    frozenHash ??= out.kvPrefixHash
    assert.equal(out.kvPrefixHash, frozenHash, `turn ${turn}: kvPrefixHash drifted`)
    assert.equal(out.messages[0]!.content, firstSent[0]!.content, `turn ${turn}: messages[0] not byte-identical`)
    assert.equal(out.messages[1]!.content, firstSent[1]!.content, `turn ${turn}: messages[1] not byte-identical`)
    // Everything after the frozen pair is the upstream history verbatim, plus (at most) one trailing delta.
    assert.deepEqual(out.messages.slice(2, upstream.length), upstream.slice(2))
    if (out.driftedIndexes.length > 0) {
      sawDelta = true
      const tail = out.messages.at(-1)!
      assert.equal(out.messages.length, upstream.length + 1)
      assert.equal(tail.role, 'user')
      assert.match(tail.content, /^\[host\] Turn delta \(append-only/)
      assert.ok(tail.content.includes(`GET /api/ledger/${turn >= 9 ? 2 : 1}`), `turn ${turn}: digest update must arrive in the tail delta`)
    }
    appendToolTurn(forks, root.branchId, turn)
    const branch = forks.getBranch(root.branchId)!
    if (branch.deltaMessages.length > COMPACT_THRESHOLD) { branch.deltaMessages = compactBranchDeltaMessages(root.branchId, branch.deltaMessages, 8); sawCompaction = true }
  }
  assert.ok(sawUpstreamMutation, 'fixture must exercise the upstream messages[1] digest upsert (the historical cache breaker)')
  assert.ok(sawCompaction && sawDelta, 'fixture must exercise compaction and tail deltas')
  const t = guard.telemetry()
  assert.equal(t.kvPrefixMutations, 0)
  assert.equal(t.kvPrefixStable, true)
  assert.equal(t.kvPrefixHash, frozenHash)
  assert.equal(t.guardedTurns, TURNS)
  assert.ok(t.kvPrefixDriftAbsorbed > 0)
  assert.equal(frozenHash, hashContextPrefix([{ role: 'system', content: SYSTEM + '\n' + worldState(1) }, { role: 'user', content: KICKOFF }]))
})

test('pure guard: turn 1 re-freezes a reused branch key; role changes count as honest mutations; empty deltas render nothing', () => {
  const guard = createKvPrefixGuard()
  const a = [{ role: 'system', content: 'S' }, { role: 'user', content: 'lane prompt A' }] as const
  const b = [{ role: 'system', content: 'S' }, { role: 'user', content: 'lane prompt B' }] as const
  assert.equal(guard.apply('judge', 1, a).messages, a)
  const reused = guard.apply('judge', 1, b)
  assert.equal(reused.messages, b, 'a fresh turn-1 session under a reused key must send its own prompt')
  assert.equal(reused.driftedIndexes.length, 0)
  const roleSwap = guard.apply('judge', 2, [{ role: 'user', content: 'x' }, { role: 'user', content: 'y' }])
  assert.equal(roleSwap.driftedIndexes.length, 0)
  assert.equal(guard.telemetry().kvPrefixMutations, 1)
  assert.equal(guard.telemetry().kvPrefixStable, false)
  assert.equal(buildTurnDeltaMessage([{ label: 'x', lines: [] }]), undefined)
  const short = guard.apply('solo', 2, [{ role: 'system', content: 'S' }])
  assert.equal(short.messages.length, 1)
})

test('live driver seam: 15 turns send byte-identical instructions + first input item and expose kvPrefix metrics', async t => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-kv-prefix-'))
  t.after(() => rmSync(dataDir, { recursive: true, force: true }))
  using _env = withEnv({ KOVO_DATA_DIR: dataDir, KOVO_OFFLINE: undefined })
  const server = await createMockResponsesServer({ strategy: () => ({ kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'ok' } }] }) })
  const events: string[] = []
  const metrics: V9TurnDriverMetrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' }
  const profile: ResolvedModelProfile = {
    id: 'kv-fixture', name: 'kv-fixture', endpoint: server.baseUrl, model: 'kv-fixture-model', protocol: 'responses', key: `sk-kv-${randomUUID().replace(/-/g, '')}`,
    enabled: true, priority: 100, contextWindow: 128_000, maxTokens: 2048, thinkingLevel: 'off', roleAffinity: 'any',
    inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0, healthState: 'closed', cooldownUntil: null, lastError: null,
  }
  try {
    const driver = createV9TurnDriver({
      storage: { event: (_r: string, kind: string) => { events.push(kind) }, recordLlmSpend: () => undefined } as never,
      signal: new AbortController().signal,
      run: { id: `run-kv-${randomUUID()}`, projectId: 'p', budgetUsd: 5, candidates: [], approved: [] } as never,
      pool: [profile], secrets: [], metrics, deadlineMs: Date.now() + 30_000,
      turnTimeouts: { firstEventTimeoutMs: 1_000, idleTimeoutMs: 1_000, totalTimeoutMs: 3_000 },
      checkRunLimit: () => null, assertRunLimit: () => undefined,
    })
    const forks = new ContextForkManager()
    const root = forks.createRootBranch('asset_ledger', [{ role: 'system', content: SYSTEM }, { role: 'user', content: KICKOFF }])
    const asset = { assetId: 'asset_ledger', title: 'Ledger', score: 90, routes: [], invariants: [], signals: [] } as never
    for (let turn = 1; turn <= TURNS; turn += 1) {
      const req: Option7TurnRequest = { asset, branchId: root.branchId, turn, toolNames: ['http_send', 'complete'], messages: coordinatorMessages(forks, root.branchId, turn) }
      const actions = await driver(req)
      assert.equal(actions[0]?.tool, 'complete')
      appendToolTurn(forks, root.branchId, turn)
      const branch = forks.getBranch(root.branchId)!
      if (branch.deltaMessages.length > COMPACT_THRESHOLD) branch.deltaMessages = compactBranchDeltaMessages(root.branchId, branch.deltaMessages, 8)
    }
    const sent = server.telemetry.requests
    assert.equal(sent.length, TURNS)
    const prefixOf = (body: Readonly<Record<string, unknown>>): string => JSON.stringify([body.instructions ?? null, (body.input as unknown[] | undefined)?.slice(0, 2)])
    const first = prefixOf(sent[0]!.body)
    for (const [i, r] of sent.entries()) assert.equal(prefixOf(r.body), first, `turn ${i + 1}: provider prompt prefix changed`)
    assert.ok(sent.at(-1)!.userPrompt.includes('GET /api/ledger/2'), 'the latest digest must still reach the model (tail delta)')
    assert.equal(metrics.kvPrefix?.kvPrefixMutations, 0)
    assert.equal(metrics.kvPrefix?.kvPrefixStable, true)
    assert.equal(metrics.kvPrefix?.guardedTurns, TURNS)
    assert.equal(events.filter(k => k === 'v9.kv_prefix.drift_absorbed').length, 1, 'one structured drift event per branch')
  } finally {
    await server.close()
  }
})

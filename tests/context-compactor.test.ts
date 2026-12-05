/**
 * Closed-loop hysteresis ContextCompactor + whole-conversation KvPrefixGuard reuse telemetry.
 *
 * Fixtures are benign QA traffic (item reads, sandbox runs, source reads); no probe strings.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { createKvPrefixGuard } from '../src/server/engine/branch-compaction.ts'
import type { ContextMessage } from '../src/server/engine/context-fork.ts'
import {
  createContextCompactor,
  type ContextFoldEvent,
} from '../src/server/engine/context-compactor.ts'
import type { Option7TurnEntry } from '../src/server/engine/live-transcript-writer.ts'
import type { SourceCallBudgetState } from '../src/server/engine/source-call-budgets.ts'

const BYTES_PER_TOKEN = 2.6
const bytesOf = (msgs: readonly ContextMessage[]): number =>
  msgs.reduce(
    (n, m) =>
      n +
      Buffer.byteLength(m.content, 'utf8') +
      Buffer.byteLength(m.name ?? '', 'utf8') +
      m.role.length,
    0,
  )

/** One benign item read whose result is padded so the whole turn is ~`tokens` tokens. */
function readEntry(turn: number, k: number, padBytes: number): Option7TurnEntry {
  const exchangeId = `ex-${turn}-${k}`
  const body = JSON.stringify({
    id: `item-${turn}-${k}`,
    tenantId: 'tenant-a',
    note: 'x'.repeat(Math.max(0, padBytes)),
  })
  return {
    callId: `c${turn}_${k}`,
    tool: 'http_send',
    arguments: {
      method: 'GET',
      origin: 'https://app.test',
      path: `/api/items/${turn}-${k}`,
      principalId: 'alice',
    },
    result: JSON.stringify({
      ok: true,
      exchangeId,
      status: 200,
      wireSent: true,
      bodyPreview: body,
    }),
  }
}

const PAD_FOR_TURN = Math.round(1500 * BYTES_PER_TOKEN) - 420

function turnEntries(turn: number): Option7TurnEntry[] {
  if (turn !== 3) return [readEntry(turn, 0, PAD_FOR_TURN)]
  // Turn 3: four parallel entries — a sandbox run (entries[0]) and three item reads (entries[1..3]).
  const run: Option7TurnEntry = {
    callId: 'c3_run',
    tool: 'run_sandbox_script',
    arguments: { code: 'await host.readItems()', purpose: 'baseline readback' },
    result: JSON.stringify({
      tool: 'run_sandbox_script',
      ok: true,
      scriptRunId: 'sr-turn3',
      exitCode: 0,
      exchanges: [
        { hostExchangeId: 'hx-3a', method: 'GET', path: '/api/items', status: 200 },
        { hostExchangeId: 'hx-3b', method: 'GET', path: '/api/items/1', status: 200 },
      ],
      hostExchangeIds: ['hx-3a', 'hx-3b'],
      wireSent: true,
    }),
  }
  return [run, readEntry(3, 1, 200), readEntry(3, 2, 200), readEntry(3, 3, 200)]
}

const TURN3_RECEIPTS = ['sr-turn3', 'hx-3a', 'hx-3b', 'ex-3-1', 'ex-3-2', 'ex-3-3']

test('150-turn 200K profile folds at most twice, reuses >= 95% prefix on non-fold turns', () => {
  const folds: ContextFoldEvent[] = []
  const compactor = createContextCompactor({
    triggerTokens: 130_000,
    targetTokens: 65_000,
    onFold: e => folds.push(e),
  })
  const guard = createKvPrefixGuard()
  const head: ContextMessage[] = [
    { role: 'system', content: `system rules ${'r'.repeat(8000)}` },
    { role: 'user', content: `branch dossier ${'d'.repeat(4000)}` },
  ]
  let foldedSinceRequest = false
  let reuse = 0
  let sent = 0
  for (let turn = 1; turn <= 150; turn += 1) {
    const before = guard.telemetry()
    const request = [...head, ...compactor.messages()]
    guard.apply('asset\u0000branch', turn, request)
    const after = guard.telemetry()
    if (turn > 1 && !foldedSinceRequest) {
      reuse += after.conversationPrefixReuseBytes - before.conversationPrefixReuseBytes
      sent += after.conversationPrefixSentBytes - before.conversationPrefixSentBytes
      assert.equal(
        after.conversationPrefixInvalidations,
        before.conversationPrefixInvalidations,
        `turn ${turn} must be append-only`,
      )
    }
    foldedSinceRequest = false
    const foldsBefore = folds.length
    compactor.observeTurnUsage({
      actualInputTokens: Math.ceil(bytesOf(request) / BYTES_PER_TOKEN),
      actualOutputTokens: 200,
    })
    compactor.push(
      turn,
      turn % 10 === 0 ? `deduction at turn ${turn}: tenant-a items are scoped` : undefined,
      turnEntries(turn),
    )
    if (folds.length > foldsBefore) foldedSinceRequest = true
  }
  assert.ok(folds.length >= 1 && folds.length <= 2, `expected 1..2 folds, got ${folds.length}`)
  assert.ok(reuse / sent >= 0.95, `prefix reuse ${(reuse / sent).toFixed(3)} < 0.95`)
  assert.equal(guard.telemetry().kvPrefixMutations, 0)
  for (const f of folds)
    assert.ok(f.afterTokens <= 65_000, `fold must reach low water (${f.afterTokens})`)

  assert.ok(compactor.messages()[0]!.content.includes('sr-turn3 -> [hx-3a,hx-3b]'))
})

test('turn-3 exchangeId + scriptRunId + parallel entries[1..3] survive three forced folds', () => {
  const folds: ContextFoldEvent[] = []
  const compactor = createContextCompactor({
    triggerTokens: 130_000,
    targetTokens: 65_000,
    onFold: e => folds.push(e),
  })
  for (let turn = 1; turn <= 150; turn += 1) {
    compactor.push(
      turn,
      turn % 10 === 0 ? `deduction at turn ${turn}: tenant-a items are scoped` : undefined,
      turnEntries(turn),
    )
    if (turn % 50 === 0)
      assert.equal(compactor.compactEmergency(), true, `forced fold at turn ${turn}`)
  }
  assert.equal(folds.filter(f => f.reason === 'emergency').length, 3)
  const summary = compactor.messages()[0]!
  assert.equal(summary.role, 'user')
  for (const id of TURN3_RECEIPTS)
    assert.ok(summary.content.includes(id), `turn-3 receipt ${id} lost across folds`)
  assert.ok(
    summary.content.includes('sr-turn3 -> [hx-3a,hx-3b]'),
    'scriptRunId -> hostExchangeIds pinned',
  )
  assert.ok(summary.content.includes('deduction at turn'), 'deductions preserved')
  const stats = compactor.stats()
  assert.equal(stats.compactions, folds.length)
  assert.ok(stats.pinnedExchangeIds >= 2)
  assert.equal(stats.evictedTurns + stats.verbatimTurns, 150)
})

test('folds never split an assistant toolCalls message from its tool results', () => {
  const compactor = createContextCompactor({
    triggerTokens: 6000,
    targetTokens: 3000,
    keepRecentFloorTurns: 2,
  })
  for (let turn = 1; turn <= 40; turn += 1)
    compactor.push(turn, undefined, turnEntries(turn === 3 ? 3 : turn))
  const msgs = compactor.messages()
  assert.ok(compactor.stats().compactions > 0)
  assert.equal(msgs[0]!.role, 'user')
  assert.equal(msgs[1]!.role, 'assistant', 'kept tail starts with a whole assistant turn')
  for (let i = 1; i < msgs.length; i += 1)
    if (msgs[i]!.role === 'tool') assert.notEqual(msgs[i - 1]!.role, 'user')
})

test('32K profile emergency fold halves the context without losing pinned receipts', () => {
  const folds: ContextFoldEvent[] = []
  const compactor = createContextCompactor({
    triggerTokens: 24_000,
    targetTokens: 12_000,
    onFold: e => folds.push(e),
  })
  for (let turn = 1; turn <= 10; turn += 1) {
    const entries = turnEntries(turn)
    if (turn === 4) {
      entries.push({
        callId: 'c4_verify',
        tool: 'verify_finding',
        arguments: { exchangeIds: ['ex-2-0', 'ex-4-0'], claim: 'cross-tenant read' },
        result: JSON.stringify({ ok: false, verified: false, nextHint: 'add a control' }),
      })
    }
    compactor.push(turn, undefined, entries)
  }
  const before = compactor.stats().estimatedInputTokens
  assert.ok(before < 24_000, 'still under the high-water mark (append-only so far)')
  assert.equal(compactor.stats().compactions, 0)
  assert.equal(compactor.compactEmergency(), true)
  const after = compactor.stats().estimatedInputTokens
  assert.ok(after <= Math.ceil(before / 2), `emergency fold ${before} -> ${after} must halve`)
  assert.equal(folds[0]!.reason, 'emergency')
  const summary = compactor.messages()[0]!.content
  assert.ok(summary.includes('Pinned evidence receipts'))
  for (const id of ['ex-2-0', 'ex-4-0', ...TURN3_RECEIPTS])
    assert.ok(summary.includes(id), `pinned receipt ${id} lost`)
})

test('re-reading a folded source signature counts an amnesia reread and re-allows it in the stall guard', () => {
  const rereads: string[] = []
  const sourceBudget: SourceCallBudgetState = {
    totalCalls: 0,
    repeats: new Map(),
    wireProgressResets: 0,
    stallRefusals: 0,
    compactionForgets: 0,
  }
  const compactor = createContextCompactor({
    triggerTokens: 1_000_000,
    keepRecentFloorTurns: 1,
    sourceBudget,
    onAmnesiaReread: s => rereads.push(s),
  })
  const read = (turn: number): Option7TurnEntry => ({
    callId: `r${turn}`,
    tool: 'read_source',
    arguments: { path: 'src/routes/items.ts', startLine: 1, endLine: 80 },
    result: JSON.stringify({
      ok: true,
      path: 'src/routes/items.ts',
      startLine: 1,
      endLine: 80,
      totalLines: 300,
      content: 'export const x = 1',
    }),
  })
  compactor.push(1, 'reading the items route', [read(1)])
  sourceBudget.repeats.set('read_source|endLine=80&path=src/routes/items.ts&startLine=1', 1)
  compactor.push(2, undefined, [readEntry(2, 0, 100)])
  compactor.push(3, undefined, [readEntry(3, 0, 100)])
  assert.equal(compactor.stats().amnesiaRereads, 0)
  assert.equal(compactor.compactEmergency(), true)
  assert.equal(
    sourceBudget.compactionForgets,
    1,
    'folded source call re-allowed in the stall guard',
  )
  assert.ok(
    compactor.messages()[0]!.content.includes('read src/routes/items.ts:1-80/300'),
    'source note kept',
  )
  compactor.push(4, undefined, [read(4)])
  assert.equal(compactor.stats().amnesiaRereads, 1)
  assert.equal(rereads.length, 1)
  compactor.push(5, undefined, [read(5)])
  assert.equal(compactor.stats().amnesiaRereads, 1, 'a visible re-read is not amnesia')
})

test('observed provider usage calibrates bytesPerToken and re-bases the gauge', () => {
  const compactor = createContextCompactor({ triggerTokens: 1_000_000 })
  compactor.observeTurnUsage({ actualInputTokens: 5000 })
  compactor.push(1, undefined, [readEntry(1, 0, 4000)])
  const pushed = bytesOf(compactor.messages())
  // The provider reports the denser real ratio (4 bytes/token) for the new turn.
  compactor.observeTurnUsage({
    actualInputTokens: 5000 + Math.round(pushed / 4),
    cachedInputTokens: 4800,
  })
  const stats = compactor.stats()
  assert.ok(
    stats.bytesPerToken > 2.6 && stats.bytesPerToken < 4,
    `calibrated ${stats.bytesPerToken}`,
  )
  assert.equal(stats.estimatedInputTokens, 5000 + Math.round(pushed / 4))
  assert.equal(stats.cachedInputTokens, 4800)
})

test('KvPrefixGuard catches a messages[2] mutation as a whole-conversation prefix invalidation', () => {
  const guard = createKvPrefixGuard()
  const sys: ContextMessage = { role: 'system', content: 'system rules' }
  const dossier: ContextMessage = { role: 'user', content: 'dossier' }
  const a: ContextMessage = { role: 'assistant', content: 'turn one' }
  const b: ContextMessage = { role: 'user', content: 'turn one result' }
  guard.apply('k', 1, [sys, dossier, a, b])
  guard.apply('k', 2, [sys, dossier, a, b, { role: 'assistant', content: 'turn two' }])
  let t = guard.telemetry()
  assert.equal(t.conversationPrefixInvalidations, 0)
  assert.ok(t.conversationPrefixReuseBytes > 0)
  const out = guard.apply('k', 3, [
    sys,
    dossier,
    { role: 'assistant', content: 'rewritten digest' },
    b,
  ])
  t = guard.telemetry()
  assert.equal(t.conversationPrefixInvalidations, 1, 'messages[2] thrash is visible')
  assert.equal(out.conversationPrefixMessages, 2)
  assert.equal(t.kvPrefixMutations, 0, 'the frozen head itself stayed byte-identical')
})

test('KvPrefixGuard prefixMessages parameter freezes a wider head', () => {
  const guard = createKvPrefixGuard({ prefixMessages: 3 })
  const head: ContextMessage[] = [
    { role: 'system', content: 's' },
    { role: 'user', content: 'd' },
    { role: 'user', content: 'rules v1' },
  ]
  guard.apply('k', 1, [...head, { role: 'assistant', content: 'x' }])
  const out = guard.apply('k', 2, [
    head[0]!,
    head[1]!,
    { role: 'user', content: 'rules v2' },
    { role: 'assistant', content: 'x' },
  ])
  assert.deepEqual(out.driftedIndexes, [2])
  assert.equal(out.messages[2]!.content, 'rules v1', 'frozen head re-sent byte-for-byte')
  assert.ok(out.messages.at(-1)!.content.includes('rules v2'), 'drift moved to the tail delta')
  assert.equal(guard.telemetry().kvPrefixMutations, 0)
})

/**
 * Council 17 Phase 1A — working-memory, compaction amnesia, and peephole source reads (C17-E2 / C17-E3).
 *
 * 1. History replays whole assistant turns: Flash's prose + every parallel tool call in ONE assistant message.
 * 2. Malformed streamed tool-call JSON surfaces as `argumentsError` (never a silent `{}`).
 * 3. `read_source` returns an 800-line file in one call (paged beyond) and always fits the CodeMemo summary cap.
 * 4. `grep_source({ regex: true })` is linear-time (no ReDoS) and rejects backtracking-only syntax.
 * 5. Compaction keeps a 24-message sliding tail, pins a WorkingSetMemo across folds, and re-allows evicted source calls.
 * 6. VerdictGate is a soft per-(opKey, claim) cooldown that never halts a branch.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import {
  assistantTurnOf,
  compactBranchDeltaMessages,
  encodeAssistantTurn,
  foldBranchDelta,
} from '../src/server/engine/branch-compaction.ts'
import { CODE_MEMO_MAX_SUMMARY_BYTES } from '../src/server/engine/code-memo.ts'
import type { ContextMessage } from '../src/server/engine/context-fork.ts'
import {
  assistantOutputOf,
  attachAssistantOutput,
} from '../src/server/engine/live-transcript-writer.ts'
import { extractActionsFromContent, toV9PiMessages } from '../src/server/engine/live-turn-driver.ts'
import {
  consumeSourceCallSlot,
  createSourceCallBudgetState,
  IDENTICAL_SOURCE_CALL_REPEAT_LIMIT,
  sourceCallSignature,
} from '../src/server/engine/source-call-budgets.ts'
import { executeGrepSource, executeReadSource } from '../src/server/engine/source-tools.ts'
import { malformedToolArgsSummary } from '../src/server/engine/tools/index.ts'
import { VerdictGate } from '../src/server/engine/verdict-gate.ts'
import { parseWorkingSetMemo } from '../src/server/engine/working-set-memo.ts'
import {
  ASSISTANT_TURN_TEXT_MAX_CHARS,
  BRANCH_COMPACTION_BUDGET,
  WORKING_SET_MEMO_BUDGET,
  ASSISTANT_TURN_THINKING_MAX_CHARS,
  TOOL_ARGUMENTS_ERROR_MAX_CHARS,
} from '../src/server/run-safety-budgets.ts'

const MODEL = { api: 'openai-responses', provider: 'openrouter', id: 'flash' }
const repo = mkdtempSync(join(tmpdir(), 'c17-src-'))
after(() => rmSync(repo, { recursive: true, force: true }))

describe('C17-E2 assistant turn memory', () => {
  test('prose + parallel tool calls survive toV9PiMessages as ONE assistant turn', () => {
    const turn = encodeAssistantTurn({
      text: 'handler at src/a.ts:12 skips the tenant check; caller src/b.ts:40 trusts it',
      calls: [
        { id: 'c1', tool: 'read_source', arguments: { path: 'src/a.ts' } },
        { id: 'c2', tool: 'grep_source', arguments: { query: 'tenantId' } },
      ],
    })
    const messages: ContextMessage[] = [
      { role: 'system', content: 'sys' },
      { role: 'user', content: 'brief' },
      turn,
      { role: 'tool', name: 'c1', content: '{"ok":true}' },
      { role: 'tool', name: 'c2', content: '{"ok":true}' },
      {
        role: 'assistant',
        name: 'c3',
        content: JSON.stringify({ tool: 'http_send', arguments: { method: 'GET', path: '/x' } }),
      },
      { role: 'tool', name: 'c3', content: '{"ok":true}' },
    ]
    const { piMessages, assistantTextPreserved } = toV9PiMessages(messages, MODEL)
    assert.deepEqual(
      piMessages.map(m => m.role),
      ['user', 'assistant', 'toolResult', 'toolResult', 'assistant', 'toolResult'],
    )
    const grouped = piMessages[1] as Extract<(typeof piMessages)[number], { role: 'assistant' }>
    assert.deepEqual(
      grouped.content.map(p => p.type),
      ['text', 'toolCall', 'toolCall'],
    )
    assert.equal(grouped.stopReason, 'toolUse')
    assert.match((grouped.content[0] as { text: string }).text, /src\/a\.ts:12/)
    assert.deepEqual(
      piMessages.slice(2, 4).map(m => (m as { toolName: string }).toolName),
      ['read_source', 'grep_source'],
    )
    assert.equal(assistantTextPreserved, 1)
    assert.equal(
      (piMessages[5] as { toolName: string }).toolName,
      'http_send',
      'legacy one-call messages still decode',
    )
    const unnamed = toV9PiMessages(
      [
        { role: 'assistant', content: JSON.stringify({ tool: 'read_source', arguments: {} }) },
        { role: 'tool', content: '{}' },
      ],
      MODEL,
    )
    const unnamedCallId = (unnamed.piMessages[0] as { content: Array<{ id?: string }> }).content[0]
      ?.id
    const unnamedResultId = (unnamed.piMessages[1] as { toolCallId: string }).toolCallId
    assert.equal(
      unnamedCallId,
      unnamedResultId,
      'an unnamed legacy call still pairs with its result',
    )
  })

  test('assistantTurnOf groups a turn (prose, never thinking) up to the settling complete', () => {
    const actions = attachAssistantOutput(
      [
        { tool: 'read_source', path: 'a.ts', callId: 'k1' },
        { tool: 'complete', summary: 's' },
        { tool: 'http_send' },
      ] as const,
      { text: 'deduction', thinking: 'private' },
    )
    let n = 0
    const turn = assistantTurnOf(actions, () => `gen_${++n}`)
    assert.equal(turn.text, 'deduction')
    assert.deepEqual(
      turn.calls.map(c => [c.id, c.tool]),
      [
        ['k1', 'read_source'],
        ['gen_1', 'complete'],
      ],
    )
    assert.ok(!encodeAssistantTurn(turn).content.includes('private'))
  })

  test('malformed streamed tool-call JSON carries argumentsError instead of a silent {}', () => {
    const [action] = extractActionsFromContent([
      {
        type: 'toolCall',
        id: 't1',
        name: 'http_send',
        arguments: {},
        argumentsError: 'Tool call arguments were truncated/malformed JSON',
      },
    ])
    assert.equal(action?.tool, 'http_send')
    assert.equal(
      (action as { argumentsError?: string }).argumentsError,
      'Tool call arguments were truncated/malformed JSON',
    )
  })

  test('over-ceiling prose / thinking / argumentsError are clipped with an explicit marker and reported', () => {
    const truncated: Array<[string, number]> = []
    const actions = extractActionsFromContent(
      [
        { type: 'thinking', thinking: 't'.repeat(ASSISTANT_TURN_THINKING_MAX_CHARS + 5) },
        { type: 'text', text: 'p'.repeat(ASSISTANT_TURN_TEXT_MAX_CHARS + 7) },
        {
          type: 'toolCall',
          id: 't1',
          name: 'http_send',
          arguments: {},
          argumentsError: 'e'.repeat(TOOL_ARGUMENTS_ERROR_MAX_CHARS + 3),
        },
      ],
      (field, dropped) => truncated.push([field, dropped]),
    )
    assert.deepEqual(truncated.sort(), [
      ['argumentsError', 3],
      ['text', 7],
      ['thinking', 5],
    ])
    const out = assistantOutputOf(actions)!
    assert.ok(out.text!.endsWith('[host] truncated 7 chars (text ceiling 32000)'))
    assert.ok(out.thinking!.endsWith('[host] truncated 5 chars (thinking ceiling 32000)'))
    assert.ok(
      (actions[0] as { argumentsError?: string }).argumentsError!.includes(
        '[host] truncated 3 chars',
      ),
    )
  })

  test('within-ceiling output is untouched and never reported', () => {
    let reports = 0
    const actions = extractActionsFromContent(
      [{ type: 'text', text: 'short prose' }],
      () => (reports += 1),
    )
    assert.equal(assistantOutputOf(actions)?.text, 'short prose')
    assert.equal(reports, 0)
  })
})

describe('whole-file source reads + linear-time regex grep', () => {
  test('an 800-line file reads in ONE call; longer files page via nextStartLine', () => {
    writeFileSync(
      join(repo, 'big.ts'),
      Array.from({ length: 800 }, (_, i) => `export const v${i} = ${i}`).join('\n'),
    )
    const one = JSON.parse(executeReadSource(repo, { path: 'big.ts' }))
    assert.equal(one.startLine, 1)
    assert.equal(one.endLine, 800)
    assert.equal(one.truncated, false)
    writeFileSync(
      join(repo, 'huge.ts'),
      Array.from({ length: 1000 }, (_, i) => `const w${i} = ${i}`).join('\n'),
    )
    const first = JSON.parse(executeReadSource(repo, { path: 'huge.ts' }))
    assert.equal(first.endLine, 800)
    assert.equal(first.nextStartLine, 801)
    assert.equal(
      JSON.parse(executeReadSource(repo, { path: 'huge.ts', startLine: first.nextStartLine }))
        .endLine,
      1000,
    )
  })

  test('a maximal read always fits the CodeMemo summary cap (never rejectedOversize)', () => {
    writeFileSync(
      join(repo, 'wide.ts'),
      Array.from({ length: 800 }, () => `const s = "${'"q\\'.repeat(90)}"`).join('\n'),
    )
    const out = executeReadSource(repo, { path: 'wide.ts' })
    assert.ok(JSON.parse(out).truncated, 'byte cap engaged')
    assert.ok(
      Buffer.byteLength(out, 'utf8') + 64 <= CODE_MEMO_MAX_SUMMARY_BYTES,
      `${Buffer.byteLength(out, 'utf8')} bytes`,
    )
  })

  test('regex mode matches structurally, stays linear on a catastrophic pattern, and rejects backtracking syntax', () => {
    writeFileSync(
      join(repo, 'routes.ts'),
      `app.get("/api/users/:id", auth, h)\nrouter.POST("/api/orders", h)\n${'a'.repeat(20_000)}!\n`,
    )
    const hit = JSON.parse(
      executeGrepSource(repo, {
        query: '(get|post)\\("/api/\\w+',
        regex: true,
        pathPrefix: 'routes.ts',
      }),
    )
    assert.equal(hit.totalMatches, 2)
    assert.equal(hit.regex, true)
    const t0 = Date.now()
    const evil = JSON.parse(
      executeGrepSource(repo, { query: '(a+)+$', regex: true, pathPrefix: 'routes.ts' }),
    )
    assert.equal(evil.ok, true)
    assert.equal(evil.totalMatches, 0)
    assert.ok(Date.now() - t0 < 1500, 'Pike VM is linear: no catastrophic backtracking')
    assert.equal(
      JSON.parse(executeGrepSource(repo, { query: '(a)\\1', regex: true })).errorCode,
      'INVALID_REGEX',
    )
    const t1 = Date.now()
    assert.equal(
      JSON.parse(executeGrepSource(repo, { query: '(){9007199254740991}', regex: true })).errorCode,
      'INVALID_REGEX',
      'a huge repetition bound on a zero-width group is refused at parse time',
    )
    assert.ok(Date.now() - t1 < 500)
    assert.equal(
      JSON.parse(executeGrepSource(repo, { query: '(get|post)', pathPrefix: 'routes.ts' }))
        .totalMatches,
      0,
      'literal mode is unchanged',
    )
  })
})

const readTurn = (id: string, path: string, start = 1, end = 40): ContextMessage[] => [
  {
    role: 'assistant',
    name: id,
    content: JSON.stringify({ tool: 'read_source', arguments: { path } }),
  },
  {
    role: 'tool',
    name: id,
    content: JSON.stringify({
      ok: true,
      tool: 'read_source',
      path,
      startLine: start,
      endLine: end,
      totalLines: 90,
      content: 'x'.repeat(200),
    }),
  },
]
const httpTurn = (id: string): ContextMessage[] => [
  encodeAssistantTurn({
    text: `deduction ${id}: tenant boundary at src/t.ts:9`,
    calls: [{ id, tool: 'http_send', arguments: { method: 'GET', path: `/api/org/${id}` } }],
  }),
  {
    role: 'tool',
    name: id,
    content: JSON.stringify({
      status: 200,
      exchangeId: `ex_${id}`,
      wireSent: true,
      bodyPreview: JSON.stringify({ id: `doc_${id}`, tenantId: 'org_b', title: 't' }),
    }),
  },
]

describe('C17-E3 compaction: sliding tail, WorkingSetMemo, evicted source signatures', () => {
  test('the keepRecent floor slides up to a 24-message tail', () => {
    const delta = Array.from({ length: 30 }, (_, i) => readTurn(`r${i}`, `src/f${i}.ts`)).flat()
    const out = compactBranchDeltaMessages('br', delta, 8)
    assert.equal(out.length - 1, BRANCH_COMPACTION_BUDGET.windowMessages)
  })

  test('WorkingSetMemo pins audited files, deductions, shapes and entity IDs across two folds', () => {
    const first = compactBranchDeltaMessages(
      'br',
      [...readTurn('a', 'src/auth.ts'), ...httpTurn('h1'), ...readTurn('b', 'src/b.ts')],
      2,
      { windowMessages: 0 },
    )
    assert.ok(
      parseWorkingSetMemo(first[0]!.content)?.sourceNotes.includes('read src/auth.ts:1-40/90'),
    )
    const second = compactBranchDeltaMessages(
      'br',
      [...first, ...readTurn('c', 'src/c.ts'), ...readTurn('d', 'src/d.ts')],
      2,
      { windowMessages: 0 },
    )
    const memo = parseWorkingSetMemo(second[0]!.content)!
    assert.ok(
      memo.sourceNotes.includes('read src/auth.ts:1-40/90'),
      'first-fold note survives the second fold',
    )
    assert.ok(memo.sourceNotes.includes('read src/c.ts:1-40/90'))
    assert.ok(memo.deductions.some(d => d.includes('src/t.ts:9')))
    assert.ok(
      memo.schemaShapes.some(s => s.startsWith('GET /api/org/h1 200 -> {id,tenantId,title}')),
    )
    assert.ok(memo.entityIds.includes('tenantId=org_b') && memo.entityIds.includes('id=doc_h1'))
    assert.ok(second[0]!.content.includes('Working-set memo'))
  })

  test('the memo never pins query strings, userinfo, token-like path segments, or bearer-like ID values', () => {
    const token = 'a'.repeat(30) + 'B'.repeat(30)
    const leaky: ContextMessage[] = [
      {
        role: 'assistant',
        name: 'w1',
        content: JSON.stringify({
          tool: 'http_send',
          arguments: {
            method: 'GET',
            origin: 'https://u:pw@x.test',
            path: `/files/${token}?sig=QCANARY`,
          },
        }),
      },
      {
        role: 'tool',
        name: 'w1',
        content: JSON.stringify({
          status: 200,
          wireSent: true,
          bodyPreview: JSON.stringify({
            id: 'f1',
            sessionId: 'eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl',
            apiKeyId: token,
          }),
        }),
      },
      ...readTurn('k', 'src/k.ts'),
      ...readTurn('l', 'src/l.ts'),
    ]
    const out = compactBranchDeltaMessages('br', leaky, 2, { windowMessages: 0 })
    const summary = out[0]!.content
    const memo = parseWorkingSetMemo(summary)!
    for (const canary of [token, 'QCANARY', 'pw@', 'eyJhbGciOi'])
      assert.ok(!summary.includes(canary), `summary must not include ${canary}`)
    assert.ok(
      memo.schemaShapes.includes('GET https://x.test/files/{token} 200 -> {id,sessionId,apiKeyId}'),
    )
    assert.deepEqual(memo.entityIds, ['id=f1'])
  })

  test('memo bounds never drop silently: aged-out notes are tallied in omitted and re-parsed', () => {
    const reads = Array.from({ length: WORKING_SET_MEMO_BUDGET.sourceNotes + 3 }, (_, i) =>
      readTurn(`o${i}`, `src/o${i}.ts`),
    ).flat()
    const out = compactBranchDeltaMessages(
      'br',
      [...reads, ...readTurn('t1', 'src/t1.ts'), ...readTurn('t2', 'src/t2.ts')],
      2,
      {
        windowMessages: 0,
      },
    )
    const memo = parseWorkingSetMemo(out[0]!.content)!
    assert.equal(memo.sourceNotes.length, WORKING_SET_MEMO_BUDGET.sourceNotes)
    assert.equal(
      memo.omitted.sourceNotes,
      4,
      'the 4 oldest audited reads (51 + t1 folded) are counted, not silently lost',
    )
    assert.ok(out[0]!.content.includes('"omitted":{"sourceNotes":4}'))
  })

  test('evicted source calls are re-allowed by the stall guard; still-visible ones stay counted', () => {
    const budget = createSourceCallBudgetState()
    const sigA = sourceCallSignature('read_source', { path: 'src/a.ts' }),
      sigZ = sourceCallSignature('read_source', { path: 'src/z.ts' })
    for (let i = 0; i < IDENTICAL_SOURCE_CALL_REPEAT_LIMIT; i += 1) {
      consumeSourceCallSlot(budget, 'read_source', sigA)
      consumeSourceCallSlot(budget, 'read_source', sigZ)
    }
    assert.equal(consumeSourceCallSlot(budget, 'read_source', sigA).allowed, false)
    const delta = [
      ...readTurn('a', 'src/a.ts'),
      ...readTurn('a2', 'src/a.ts'),
      ...readTurn('m', 'src/m.ts'),
      ...readTurn('z', 'src/z.ts'),
    ]
    const notes: string[] = []
    compactBranchDeltaMessages('br', delta, 2, {
      windowMessages: 0,
      sourceBudget: budget,
      onNote: n => notes.push(n),
    })
    assert.equal(
      consumeSourceCallSlot(budget, 'read_source', sigA).allowed,
      true,
      'no "already in context" after eviction',
    )
    assert.equal(
      consumeSourceCallSlot(budget, 'read_source', sigZ).allowed,
      false,
      'kept-tail result is genuinely still in context',
    )
    assert.equal(budget.compactionForgets, 1)
    assert.equal(notes.length, 1, 'the re-allow is reported, never a silent reset')
    assert.match(
      notes[0]!,
      /re-allowed 1 evicted source call\(s\).*evicted=2 compactionForgets=1 stallRefusals=1/,
    )
  })

  test('foldBranchDelta folds only past the run-safety threshold and syncs the stall guard in place', () => {
    const budget = createSourceCallBudgetState()
    const sig0 = sourceCallSignature('read_source', { path: 'src/f0.ts' })
    for (let i = 0; i < IDENTICAL_SOURCE_CALL_REPEAT_LIMIT; i += 1)
      consumeSourceCallSlot(budget, 'read_source', sig0)
    const turns = Math.floor(BRANCH_COMPACTION_BUDGET.foldThreshold / 2)
    const branch = {
      branchId: 'br',
      deltaMessages: Array.from({ length: turns }, (_, i) =>
        readTurn(`r${i}`, `src/f${i}.ts`),
      ).flat(),
    }
    const notes: string[] = []
    foldBranchDelta(branch, budget, notes)
    assert.equal(branch.deltaMessages.length, turns * 2, 'at the threshold nothing folds')
    branch.deltaMessages.push(...readTurn('x', 'src/x.ts'))
    foldBranchDelta(branch, budget, notes)
    assert.equal(branch.deltaMessages.length - 1, BRANCH_COMPACTION_BUDGET.windowMessages)
    assert.equal(
      consumeSourceCallSlot(budget, 'read_source', sig0).allowed,
      true,
      'evicted read is re-allowed',
    )
    assert.equal(notes.length, 1)
  })

  test('malformed tool-call arguments get a structured TOOL_ARGS_MALFORMED answer, well-formed calls none', () => {
    const out = JSON.parse(
      malformedToolArgsSummary({ tool: 'http_send', argumentsError: 'truncated JSON' })!,
    ) as Record<string, unknown>
    assert.deepEqual(
      [out.ok, out.tool, out.errorCode, out.wireSent, out.message],
      [false, 'http_send', 'TOOL_ARGS_MALFORMED', false, 'truncated JSON'],
    )
    assert.equal(malformedToolArgsSummary({ tool: 'http_send' }), undefined)
  })
})

describe('VerdictGate soft cooldown', () => {
  test('identical rejects cool the (opKey, claim) key with a pivot hint but never halt the branch', () => {
    const records: string[] = []
    const gate = new VerdictGate({ env: {}, onTrip: r => records.push(r.haltCode) })
    const reject = (reasonCode = 'victim_anchor_public_or_shared', evidenceEpoch = 0) =>
      gate.recordReject({
        branchId: 'b',
        opKey: 'GET /api/docs/7',
        oracleClass: 'tenancy_canary',
        reasonCode,
        evidenceEpoch,
      })
    assert.equal(reject().diagnostic.nextValidAction, 'repair_then_retry')
    for (let i = 0; i < 30; i += 1) {
      const d = reject(`reason_${i % 9}`)
      assert.ok(
        ['repair_then_retry', 'pivot_to_new_evidence'].includes(d.diagnostic.nextValidAction),
        'never a halt',
      )
    }
    const cooled = reject()
    assert.ok(cooled.cooldown && cooled.diagnostic.nextValidAction === 'pivot_to_new_evidence')
    assert.ok(records.includes('key_cooldown') || records.includes('branch_reject_budget_cooldown'))
    const lifted = reject('victim_anchor_public_or_shared', 1)
    assert.ok(
      !lifted.cooldown && lifted.diagnostic.nextValidAction === 'repair_then_retry',
      'new evidence lifts the cooldown',
    )
  })
})

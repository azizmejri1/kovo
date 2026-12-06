import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import { SwarmBlackboard } from '../src/server/engine/swarm-blackboard.ts'
import {
  isSyntheticSettle,
  SWARM_IDLE_TURN_NUDGE,
} from '../src/server/engine/swarm-text-only-turn.ts'
import {
  runSwarmWorkerLoop,
  type SwarmWorkerAction,
  type SwarmWorkerTurnRequest,
} from '../src/server/engine/swarm-worker.ts'
import {
  markTextOnlySettle,
  type Option7TurnRecord,
} from '../src/server/engine/live-transcript-writer.ts'
import { extractActionsFromContent } from '../src/server/engine/live-turn-driver.ts'
import { OPTION7_BRANCH_STALL_TURNS } from '../src/server/run-safety-budgets.ts'

/** The live driver's mapping of a zero-tool-call assistant turn (branded synthetic `complete`). */
const narration = (text: string): SwarmWorkerAction =>
  markTextOnlySettle({ tool: 'complete', summary: text })

async function runWorker(script: (turn: number) => SwarmWorkerAction[]) {
  const requests: SwarmWorkerTurnRequest[] = []
  const records: Option7TurnRecord[] = []
  const executed: string[] = []
  const seams: string[] = []
  const summary = await runSwarmWorkerLoop({
    spec: {
      workerId: 'hunter-1',
      role: 'hunter',
      brief: 'Probe the invoices module.',
      maxTurns: 50,
    },
    driver: async req => {
      requests.push(req)
      return { actions: script(req.turn) }
    },
    executeTool: async (_id, action) => {
      executed.push(action.tool)
      return JSON.stringify({ ok: true, status: 200 })
    },
    host: {
      blackboard: new SwarmBlackboard(),
      knowledge: buildAppKnowledgeIndex({ routes: [] }),
      routeCatalog: '',
      spawnWorker: () => ({ accepted: false, reason: 'test' }),
      isOriginQuarantined: () => false,
      turnBudgetExhausted: () => false,
      onSeamEvent: kind => seams.push(kind),
    },
    onTurn: r => records.push(r),
  })
  return { summary, requests, records, executed, seams }
}

const lastUserMessage = (req: SwarmWorkerTurnRequest): string =>
  String(req.messages[req.messages.length - 1]?.content ?? '')

test('swarm hunter: a mid-hunt narration turn is nudged, not treated as complete()', async () => {
  const run = await runWorker(turn => {
    if (turn === 1)
      return [{ tool: 'http_send', callId: 'c1', method: 'GET', path: '/api/invoices/1' }]
    if (turn === 2) return [narration('Let me verify the cross-tenant readback next...')]
    if (turn === 3)
      return [{ tool: 'http_send', callId: 'c3', method: 'GET', path: '/api/invoices/2' }]
    return [{ tool: 'complete', callId: 'c4', reason: 'unit exhausted' }]
  })
  assert.equal(run.summary.stopReason, 'complete')
  assert.equal(run.summary.turnsUsed, 4)
  assert.deepEqual(run.executed, ['http_send', 'http_send'])
  // The narration turn keeps its durable row and answers with the nudge.
  const textOnlyRow = run.records.find(r => r.turn === 2)
  assert.ok(textOnlyRow, 'text-only turn keeps a durable transcript row')
  assert.equal(textOnlyRow.entries.length, 1)
  assert.match(JSON.stringify(textOnlyRow.entries[0]), /TEXT_ONLY_TURN/)
  // The next turn's live message carries the nudge; the one after a tool turn does not.
  assert.ok(lastUserMessage(run.requests[2]!).includes(SWARM_IDLE_TURN_NUDGE))
  assert.ok(!lastUserMessage(run.requests[1]!).includes(SWARM_IDLE_TURN_NUDGE))
  assert.ok(!lastUserMessage(run.requests[3]!).includes(SWARM_IDLE_TURN_NUDGE))
  assert.ok(run.seams.includes('swarm.worker.idle_nudge'))
})

test('swarm hunter: consecutive text-only turns stall cleanly at the idle limit (no hang)', async () => {
  const run = await runWorker(() => [narration('Thinking about the next probe...')])
  assert.equal(run.summary.stopReason, 'stalled')
  assert.equal(run.summary.turnsUsed, OPTION7_BRANCH_STALL_TURNS)
  assert.equal(run.records.length, OPTION7_BRANCH_STALL_TURNS)
  assert.deepEqual(run.executed, [])
})

test('swarm hunter: a model-issued complete() (provider call id) still completes immediately', async () => {
  const run = await runWorker(() => [{ tool: 'complete', callId: 'c1', summary: 'done' }])
  assert.equal(run.summary.stopReason, 'complete')
  assert.equal(run.summary.turnsUsed, 1)
})

test('swarm hunter: an unbranded call-id-less complete() (scripted driver) still completes', async () => {
  const run = await runWorker(() => [{ tool: 'complete', summary: 'Scripted recipe executed.' }])
  assert.equal(run.summary.stopReason, 'complete')
  assert.equal(run.summary.turnsUsed, 1)
  assert.deepEqual(run.seams.includes('swarm.worker.idle_nudge'), false)
})

test('live driver brands its text-only settle; tool-call turns stay unbranded', () => {
  const textOnly = extractActionsFromContent([
    { type: 'text', text: 'Let me check the readback next.' },
  ])
  assert.equal(isSyntheticSettle(textOnly), true)
  const empty = extractActionsFromContent([])
  assert.equal(isSyntheticSettle(empty), true)
  const toolTurn = extractActionsFromContent([
    { type: 'toolCall', name: 'complete', id: 'call_1', arguments: { summary: 'done' } },
  ])
  assert.equal(isSyntheticSettle(toolTurn), false)
})

test('isSyntheticSettle matches only the branded lone settle, never by shape', () => {
  assert.equal(isSyntheticSettle([narration('x')]), true)
  assert.equal(isSyntheticSettle([{ tool: 'complete', summary: 'x' }]), false)
  assert.equal(isSyntheticSettle([{ tool: 'complete', callId: 'c', summary: 'x' }]), false)
  assert.equal(isSyntheticSettle([narration('x'), narration('y')]), false)
  assert.equal(isSyntheticSettle([markTextOnlySettle({ tool: 'http_send', summary: 'x' })]), false)
})

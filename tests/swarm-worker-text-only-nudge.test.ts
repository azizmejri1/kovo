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
import {
  runOption7V9Engine,
  type InvestigatorAction,
  type Option7EngineDeps,
} from '../src/server/engine/option7-coordinator.ts'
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

test('production engine seam: a branded settle survives the coordinator turn adapter and fires the nudge', async () => {
  const origin = 'https://a.test'
  const requests: Parameters<Option7EngineDeps['turnDriver']>[0][] = []
  const records: Option7TurnRecord[] = []
  const deps: Option7EngineDeps = {
    runId: 'run_text_only_settle_engine_seam',
    hostRolePremises: [],
    routes: [
      {
        routeKey: `GET ${origin}/api/invoices/:id`,
        origin,
        method: 'GET',
        pathTemplate: '/api/invoices/:id',
        authSchemes: [],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
    ],
    principals: [
      {
        id: 'org-a:owner',
        tenantId: 'org-a',
        role: 'owner',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
    ],
    allowedOrigins: [origin],
    assetConcurrency: 1,
    transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{}' }),
    verifier: async () => ({ verified: false, reason: 'control and variant identical' }),
    // The live driver's text-only mapping on each hunter's first turn, then an explicit model complete().
    turnDriver: async req => {
      requests.push(req)
      const action: InvestigatorAction =
        req.turn === 1
          ? markTextOnlySettle({ tool: 'complete', summary: 'Let me verify the readback next...' })
          : { tool: 'complete', callId: `c${req.turn}`, summary: 'unit exhausted' }
      return [action]
    },
    onTurn: r => records.push(r),
  }
  let timer: NodeJS.Timeout | undefined
  await Promise.race([
    runOption7V9Engine(deps),
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error('timeout: engine seam')), 5_000)
    }),
  ]).finally(() => clearTimeout(timer))
  const narrated = records.filter(r => r.turn === 1)
  assert.ok(narrated.length >= 1, 'the narration turn keeps a durable row')
  for (const r of narrated) assert.match(JSON.stringify(r.entries), /TEXT_ONLY_TURN/)
  // The hunter was not ended by the narration: it took a second turn carrying the host nudge.
  const second = requests.find(r => r.turn === 2)
  assert.ok(second, 'a narration turn does not end the work unit as an implicit complete()')
  assert.ok(second.messages.some(m => String(m.content).includes(SWARM_IDLE_TURN_NUDGE)))
})

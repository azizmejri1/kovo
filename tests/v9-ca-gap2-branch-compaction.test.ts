/**
 * CA-Gap2: branch delta-tail compaction must preserve recorded exchangeId citations (bounded,
 * deduplicated, no response bodies / headers / query tokens) so later verify_* calls can cite
 * baselines and controls recorded before the compaction threshold was crossed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ContextMessage } from '../src/server/v9/context-fork.ts'
import { compactBranchDeltaMessages, extractBranchExchangeIndex } from '../src/server/v9/branch-compaction.ts'
import { runOption7V9Engine } from '../src/server/v9/index.ts'
import type { GridRoute } from '../src/server/v9/proxy-grid.ts'

const ORIGIN = 'http://app.local.test:8080'
const BODY_CANARY = 'BODY_CANARY_7f3a9c'
const HEADER_CANARY = 'HEADER_CANARY_b81d2e'
const QUERY_CANARY = 'QUERY_CANARY_44e0aa'

let seq = 0
function httpTurn(exchangeId: string, method: string, path: string, status: number, principalId: string, extraHeaders: Record<string, string> = {}): ContextMessage[] {
  const callId = `call_${++seq}`
  return [
    { role: 'assistant', name: callId, content: JSON.stringify({ tool: 'http_send', arguments: { origin: ORIGIN, method, path, principalId, headers: { Authorization: `Bearer ${HEADER_CANARY}`, ...extraHeaders }, body: { note: BODY_CANARY } } }) },
    { role: 'tool', name: callId, content: JSON.stringify({ status, exchangeId, wireSent: true, bodyPreview: `{"secret":"${BODY_CANARY}","session":"${HEADER_CANARY}"}` }) },
  ]
}

function indexOf(summary: ContextMessage): Array<Record<string, unknown>> {
  const line = summary.content.split('\n').find(l => l.startsWith('Recorded exchange index'))
  assert.ok(line, 'summary carries the recorded exchange index line')
  return JSON.parse(line.slice(line.indexOf('['))) as Array<Record<string, unknown>>
}

function assertAdjacency(messages: readonly ContextMessage[]): void {
  if (messages[0]?.content.startsWith('Context tail compaction')) assert.notEqual(messages[1]?.role, 'tool', 'kept tail never starts with an orphaned tool result')
  for (let i = 0; i < messages.length; i++) {
    if (messages[i]!.role === 'tool') assert.equal(messages[i - 1]?.role === 'assistant' || messages[i - 1]?.role === 'tool', true)
  }
}

test('compacting >16 delta messages preserves XFF baseline/spoofed/control exchangeIds while bounding count and bytes', () => {
  const delta: ContextMessage[] = [
    ...httpTurn('ex_1', 'POST', '/api/login', 401, 'anon'),
    ...httpTurn('ex_2', 'POST', '/api/login', 401, 'anon'),
    ...httpTurn('ex_3', 'POST', '/api/login', 429, 'anon'),
    ...httpTurn('ex_4', 'POST', '/api/login', 401, 'anon', { 'X-Forwarded-For': '203.0.113.7' }),
    ...httpTurn('ex_5', 'POST', '/api/login', 401, 'anon', { 'X-Forwarded-For': '203.0.113.8' }),
    ...httpTurn('ex_6', 'POST', '/api/login', 429, 'anon'),
    { role: 'user', content: 'Action nudge: keep going.' },
    ...httpTurn('ex_7', 'GET', '/api/me', 200, 'alice'),
    ...httpTurn('ex_8', 'GET', '/api/me', 200, 'alice'),
    ...httpTurn('ex_9', 'GET', '/api/orders', 200, 'alice'),
    ...httpTurn('ex_10', 'GET', '/api/orders', 200, 'alice'),
  ]
  assert.ok(delta.length > 16)
  const out = compactBranchDeltaMessages('br_root', delta, 8)
  assert.equal(out.length, 9, 'summary + 8 most recent messages')
  assertAdjacency(out)
  const summary = out[0]!
  assert.equal(summary.role, 'user')
  assert.match(summary.content, /Context tail compaction: 13 earlier delta message\(s\) on branch 'br_root'/)
  const idx = indexOf(summary)
  assert.deepEqual(idx.map(e => e.exchangeId), ['ex_1', 'ex_2', 'ex_3', 'ex_4', 'ex_5', 'ex_6'])
  assert.deepEqual(idx[2], { exchangeId: 'ex_3', method: 'POST', url: `${ORIGIN}/api/login`, status: 429, principalId: 'anon' })
  // Kept tail retains the live recent exchanges verbatim.
  assert.ok(out.slice(1).some(m => m.content.includes('"ex_10"')))
  const before = Buffer.byteLength(JSON.stringify(delta)), after = Buffer.byteLength(JSON.stringify(out))
  assert.ok(after < before, `compaction shrinks the tail (${after} < ${before})`)
  assert.ok(Buffer.byteLength(summary.content) < 2048, 'summary stays small')
})

test('preserved exchange index never carries response bodies, headers, request bodies, or query tokens', () => {
  const longToken = 'a'.repeat(30) + 'B'.repeat(30)
  const delta: ContextMessage[] = [
    ...httpTurn('ex_1', 'GET', `/files/${longToken}/download?sig=${QUERY_CANARY}#frag`, 200, 'alice'),
    ...httpTurn('ex_2', 'GET', `https://user:pw@cdn.local.test/x?token=${QUERY_CANARY}`, 200, 'bob'),
    ...Array.from({ length: 6 }, (_, i) => httpTurn(`ex_${i + 3}`, 'GET', '/api/ping', 200, 'alice')).flat(),
  ]
  const summary = compactBranchDeltaMessages('br_x', delta, 4)[0]!
  for (const canary of [BODY_CANARY, HEADER_CANARY, QUERY_CANARY, longToken, 'pw@', 'bodyPreview', 'Authorization']) {
    assert.ok(!summary.content.includes(canary), `summary must not include ${canary}`)
  }
  const idx = indexOf(summary)
  assert.equal(idx[0]!.url, `${ORIGIN}/files/{token}/download`)
  assert.equal(idx[1]!.url, 'https://cdn.local.test/x')
  for (const e of idx) assert.deepEqual(Object.keys(e).filter(k => !['exchangeId', 'method', 'url', 'status', 'principalId'].includes(k)), [])
})

test('dedupes repeated exchangeIds, caps to the most recent 24, and carries the index across repeated compactions', () => {
  let delta: ContextMessage[] = []
  for (let i = 1; i <= 60; i++) {
    delta.push(...httpTurn(`ex_${i}`, 'GET', `/api/items/${i}`, 200, 'alice'))
    // cached duplicate GET re-surfaces an earlier exchangeId
    if (i % 5 === 0) delta.push(...httpTurn('ex_1', 'GET', '/api/items/1', 200, 'alice'))
    if (delta.length > 16) delta = compactBranchDeltaMessages('br_big', delta, 8)
    assert.ok(delta.length <= 17)
    assertAdjacency(delta)
  }
  const idx = indexOf(delta[0]!)
  const ids = idx.map(e => String(e.exchangeId))
  assert.equal(new Set(ids).size, ids.length, 'no duplicate exchangeIds')
  assert.ok(ids.length <= 24)
  assert.ok(ids.includes('ex_1'), 'a re-cited exchangeId is refreshed to most-recent and survives the cap')
  assert.ok(!ids.includes('ex_2'), 'oldest unique IDs fall off the cap')
  assert.ok(Buffer.byteLength(delta[0]!.content) < 8192)
  const capped = compactBranchDeltaMessages('br_cap', Array.from({ length: 10 }, (_, i) => httpTurn(`ex_${i}`, 'GET', '/a', 200, 'alice')).flat(), 2, { maxIndexEntries: 3 })
  assert.deepEqual(indexOf(capped[0]!).map(e => e.exchangeId), ['ex_6', 'ex_7', 'ex_8'])
})

test('race_burst exchangeIds arrays and truncated non-JSON tool results are still indexed', () => {
  const delta: ContextMessage[] = [
    { role: 'assistant', name: 'c1', content: JSON.stringify({ tool: 'race_burst', arguments: { origin: ORIGIN, path: '/api/redeem', principalId: 'alice', count: 5 } }) },
    { role: 'tool', name: 'c1', content: JSON.stringify({ raceBurst: true, exchangeIds: ['ex_11', 'ex_12'], wireSent: true }) },
    { role: 'assistant', name: 'c2', content: JSON.stringify({ tool: 'http_send', arguments: { origin: ORIGIN, method: 'GET', path: '/api/balance', principalId: 'alice' } }) },
    { role: 'tool', name: 'c2', content: `{"status":200,"exchangeId":"ex_13","bodyPreview":"${BODY_CANARY}…[truncated` },
  ]
  const idx = extractBranchExchangeIndex(delta)
  assert.deepEqual(idx, [
    { exchangeId: 'ex_11', method: 'POST', url: `${ORIGIN}/api/redeem`, principalId: 'alice' },
    { exchangeId: 'ex_12', method: 'POST', url: `${ORIGIN}/api/redeem`, principalId: 'alice' },
    { exchangeId: 'ex_13', method: 'GET', url: `${ORIGIN}/api/balance`, principalId: 'alice' },
  ])
})

test('no-op cases: short tails and orphan-only tails', () => {
  const small = httpTurn('ex_1', 'GET', '/a', 200, 'alice')
  assert.deepEqual(compactBranchDeltaMessages('b', small, 8), small)
  // Same cut rule as ContextForkManager.compactBranchTail: a leading run of orphan tool results is folded whole.
  const allTools: ContextMessage[] = [{ role: 'tool', name: 'x', content: '{}' }, { role: 'tool', name: 'y', content: '{}' }]
  const folded = compactBranchDeltaMessages('b', allTools, 1)
  assert.equal(folded.length, 1)
  assert.ok(!folded[0]!.content.includes('Recorded exchange index'), 'no index line when nothing was recorded')
})

test('engine: a long branch past the compaction threshold still shows early exchangeIds to the worker', async () => {
  const origin = 'http://127.0.0.1:9'
  const routes: GridRoute[] = [{ routeKey: `${origin} GET /api/items/{id}`, origin, method: 'GET', pathTemplate: '/api/items/{id}', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true }]
  const TURNS = 13
  let lastSeen: readonly ContextMessage[] = []
  await runOption7V9Engine({
    runId: 'run_gap2_compaction', allowedOrigins: [origin], routes,
    principals: [{ id: 'p1', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }],
    principalScopePolicy: ['p1'],
    transport: async req => ({ status: 200, exchangeId: `host_${req.path}`, bodyText: JSON.stringify({ secret: BODY_CANARY }) }),
    verifier: async () => ({ verified: false, reason: 'capture only' }),
    maxAssets: 1, assetConcurrency: 1, maxTurnsPerBranch: TURNS + 1,
    turnDriver: async req => {
      if (req.messages.some(m => m.role === 'user' && m.content.startsWith('Wave-2 deep-dive continuation'))) return [{ tool: 'complete', summary: 'w2' }]
      if (req.turn > TURNS) return [{ tool: 'complete', summary: 'done' }]
      lastSeen = req.messages
      return [{ tool: 'http_send', origin, method: 'GET', path: `/api/items/${req.turn}`, principalId: 'p1' }]
    },
  })
  const summary = lastSeen.find(m => m.role === 'user' && m.content.startsWith('Context tail compaction'))
  assert.ok(summary, 'branch tail was compacted before the final turn')
  const ids = indexOf(summary).map(e => e.exchangeId)
  assert.ok(ids.includes('ex_1') && ids.includes('ex_2') && ids.includes('ex_3'), `early exchangeIds survive compaction: ${ids.join(',')}`)
  assert.ok(!summary.content.includes(BODY_CANARY))
  assert.ok(lastSeen.filter(m => m.role !== 'system').length < 2 * TURNS, 'delta tail stays bounded')
})

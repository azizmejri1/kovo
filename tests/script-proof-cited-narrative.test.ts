/**
 * Script-proof persistence describes ONLY receipt-cited exchanges, and a settled universal `ctx.prove.*` confirmation
 * never swallows a co-confirmed single/composite script receipt.
 *
 * - An uncited third persona's exploration requests (even >8 of them, before the proof) must not become the narrative's
 *   victim, nor crowd the cited control/variant pair out of the declarative replay spec.
 * - `settleUniversalWithScriptReceipt` persists the script receipt alongside the already-persisted universal finding.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import {
  citedTranscriptOf,
  persistConfirmedScriptProofFinding,
  settleUniversalWithScriptReceipt,
  type UniversalProveOutcome,
} from '../src/server/engine/script-proof-finding.ts'
import type { Assignment, Run } from '../src/server/store.ts'
import type { FindingSink } from '../src/server/verify/finding-sink.ts'
import type { AgentScriptProofResult } from '../src/server/verify/script/agent-script-proof.ts'

const ORIGIN = 'http://127.0.0.1:4100'

type Rec = {
  exchangeId: string
  persona: string
  path: string
  method?: string
  role?: string
  status?: number
}
const record = (r: Rec) => ({
  exchangeId: r.exchangeId,
  durationMs: 3,
  request: {
    origin: ORIGIN,
    method: r.method ?? 'GET',
    pathAndQuery: r.path,
    headers: {},
    personaHandle: r.persona,
    sessionRole: r.role ?? null,
  },
  response: { status: r.status ?? 200, headers: {}, mediaType: 'application/json' },
})

function scriptProof(records: Rec[], citedIds: string[]): AgentScriptProofResult {
  return {
    verdict: { confirmed: true, reason: 'confirmed' },
    vulnClass: 'idor',
    severity: 'high',
    transcriptDigests: [],
    transcriptRecords: records.map(record),
    receipt: {
      receipt: {
        vulnClass: 'idor',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/orders/alice-1' },
        exchangeIds: citedIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'cross-principal read of a victim-owned order',
      },
      verification: {
        confirmed: true,
        vulnClass: 'idor',
        rule: 'cross_principal_read',
        reason: 'attacker read victim-owned object',
        observed: {},
        expected: {},
      },
    },
  } as unknown as AgentScriptProofResult
}

function harness() {
  const confirmed: Parameters<FindingSink['confirm']>[0][] = []
  let n = 0
  const sink: FindingSink = {
    confirm: outcome => {
      confirmed.push(outcome)
      return { findingId: outcome.findingId } as ReturnType<FindingSink['confirm']>
    },
    adoptPersisted: () => undefined as never,
    get confirmedPersisted() {
      return confirmed.length
    },
  }
  const host = {
    storage: { recordExchange: () => ({ id: `bx-${++n}` }) },
  } as unknown as LiveRunGraph
  const run = { id: 'run-bh8', scopeRevision: 1, candidates: [] } as unknown as Run
  const assignment = { id: 'asg-bh8' } as unknown as Assignment
  return { sink, host, run, assignment, confirmed }
}

test('uncited third-persona exploration never hijacks victim attribution or crowds cited proof exchanges out of the replay spec', async () => {
  const exploration: Rec[] = Array.from({ length: 10 }, (_, i) => ({
    exchangeId: `gx-explore-${i}`,
    persona: 'mallory',
    path: `/api/explore/${i}`,
  }))
  const cited: Rec[] = [
    { exchangeId: 'gx-control', persona: 'alice', path: '/api/orders/alice-1', role: 'control' },
    { exchangeId: 'gx-variant', persona: 'bob', path: '/api/orders/alice-1', role: 'variant' },
  ]
  const proof = scriptProof([...exploration, ...cited], ['gx-control', 'gx-variant'])
  const h = harness()
  await persistConfirmedScriptProofFinding({
    host: h.host,
    run: h.run,
    assignment: h.assignment,
    proof,
    script: 'export default async function (ctx) {}',
    reason: 'attacker read victim-owned object',
    approvedOrigins: [ORIGIN],
    secrets: [],
    sink: h.sink,
  })
  assert.equal(h.confirmed.length, 1)
  const outcome = h.confirmed[0]!
  const build = outcome.replaySpec as (b: { artifactId: string }) => DeclarativeReplaySpec
  const spec = build({ artifactId: 'art-1' }) as Extract<
    DeclarativeReplaySpec,
    { kind: 'http_chain' }
  >
  const stepPaths = spec.steps.map(s => s.request.pathAndQuery)
  assert.deepEqual(
    stepPaths,
    ['/api/orders/alice-1', '/api/orders/alice-1'],
    'replay spec replays the cited pair',
  )
  assert.deepEqual(
    spec.steps.map(s => s.request.persona),
    ['alice', 'bob'],
  )
  const prose = JSON.stringify(outcome.finding)
  assert.ok(!prose.includes('mallory'), 'uncited persona never appears in the finding narrative')
  assert.ok(
    !JSON.stringify(spec).includes('/api/explore/'),
    'uncited exploration never enters the replay spec',
  )
  // the full transcript still links every cited ID to a persisted broker exchange
  assert.equal(outcome.finding.exchangeIds?.length, 2)
})

test('citedTranscriptOf falls back to the full transcript only when no cited ID matches', () => {
  const t = [
    { exchangeId: 'a', origin: ORIGIN, method: 'GET', pathAndQuery: '/a', status: 200 },
    { exchangeId: 'b', origin: ORIGIN, method: 'GET', pathAndQuery: '/b', status: 200 },
  ]
  const row = (ids: string[]) =>
    ({ receipt: { exchangeIds: ids } }) as unknown as Parameters<typeof citedTranscriptOf>[1]
  assert.deepEqual(
    citedTranscriptOf(t, row(['b']), null).map(e => e.exchangeId),
    ['b'],
  )
  assert.deepEqual(
    citedTranscriptOf(t, row(['zz']), null).map(e => e.exchangeId),
    ['a', 'b'],
  )
})

const universal: UniversalProveOutcome = {
  confirmed: true,
  reason: 'universal header contract confirmed',
  composite: false,
  findingId: 'f-universal',
  origin: ORIGIN,
  method: 'GET',
  path: '/api/cors/me',
  vulnClass: 'cors_misconfiguration',
}

test('a settled universal confirmation keeps a co-confirmed single-hop script receipt (neither finding dropped)', async () => {
  const proof = scriptProof(
    [
      { exchangeId: 'gx-control', persona: 'alice', path: '/api/orders/alice-1', role: 'control' },
      { exchangeId: 'gx-variant', persona: 'bob', path: '/api/orders/alice-1' },
    ],
    ['gx-control', 'gx-variant'],
  )
  const h = harness()
  const out = await settleUniversalWithScriptReceipt(universal, proof, [], () =>
    persistConfirmedScriptProofFinding({
      host: h.host,
      run: h.run,
      assignment: h.assignment,
      proof,
      script: 'x',
      reason: 'r',
      approvedOrigins: [ORIGIN],
      secrets: [],
      sink: h.sink,
    }),
  )
  assert.equal(h.confirmed.length, 1, 'script receipt persisted')
  assert.equal(out.findingId, 'f-universal')
  assert.deepEqual(out.findingIds, ['f-universal', h.confirmed[0]!.findingId])
  assert.equal(out.composite, false)
})

test('a settled universal confirmation keeps a co-confirmed composite receipt and reports it as composite', async () => {
  let persists = 0
  const proof = {
    verdict: { confirmed: true },
    receipt: null,
    compositeReceipt: { verification: { confirmed: true } },
  } as unknown as AgentScriptProofResult
  const out = await settleUniversalWithScriptReceipt(universal, proof, [], async () => ({
    findingId: `f-comp-${++persists}`,
  }))
  assert.equal(persists, 1)
  assert.deepEqual(out.findingIds, ['f-universal', 'f-comp-1'])
  assert.equal(out.composite, true)
})

test('no co-confirmed script receipt: the universal outcome stands alone and nothing extra persists', async () => {
  let persists = 0
  for (const proof of [
    {
      verdict: { confirmed: false },
      receipt: { verification: { confirmed: true } },
      compositeReceipt: null,
    },
    {
      verdict: { confirmed: true },
      receipt: { verification: { confirmed: false } },
      compositeReceipt: null,
    },
  ] as unknown as AgentScriptProofResult[]) {
    const out = await settleUniversalWithScriptReceipt(universal, proof, [], async () => ({
      findingId: `f-${++persists}`,
    }))
    assert.deepEqual(out.findingIds, ['f-universal'])
    assert.equal(out.composite, false)
  }
  assert.equal(persists, 0)
})

/**
 * Streaming parallel pre-swarm + sharded Code Auditors + heartbeat leases + fair-share queue + Pass-2 frontier.
 *
 * Class-level scheduling guards (hermetic fake drivers, fake board clock, < 5s):
 *   - bounded-parallel Autorize lanes keep deterministic INPUT-order output under jittered completion and never exceed
 *     their lane count (polite width on any external origin);
 *   - a large repo shards the Code Auditor into 2..4 domain workers that share ONE deduplicated audited-file ledger;
 *   - turn heartbeats keep a deep unit's claim past the 5m lease (no theft) while a silent holder lapses and is recovered;
 *   - 86 `autorize/*` units cannot starve `blueprint` / `proto` units (impact-first: `hyp/*` units lead, CRUD tracks fair-share the rest);
 *   - Pass-2 frontier refresh mints units for newly observed live modules and retries unconfirmed leads once;
 *   - pre-swarm streamed units buffer without a swarm and are admitted (claim-key deduped) once one subscribes.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  AUTORIZE_POOL_CONCURRENCY,
  mapAutorizePool,
  resolveAutorizePoolConcurrency,
} from '../src/server/engine/autorize-replay.ts'
import { SWARM_HIGH_IMPACT_MIN_SHARE } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import type { CodeAuditorTurnDriver } from '../src/server/engine/code-auditor-worker.ts'
import { attachCodeAuditorRuntime } from '../src/server/engine/code-auditor-cam.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  DEFAULT_SWARM_CLAIM_LEASE_MS,
  planSwarmWorkUnits,
  swarmClaimKey,
  SwarmBlackboard,
  type SwarmSinkHypothesisRef,
  type SwarmWorkUnit,
} from '../src/server/engine/swarm-blackboard.ts'
import { runSwarm, type SwarmTranscriptSink } from '../src/server/engine/swarm-coordinator.ts'
import {
  dedupedAuditorExecutor,
  planAuditorShards,
} from '../src/server/engine/swarm-coordinator-helpers.ts'
import {
  interleaveFairShare,
  publishPreSwarmUnits,
  SwarmFrontierLedger,
} from '../src/server/engine/swarm-unit-planning.ts'
import { resolveWorkClassLease } from '../src/server/engine/swarm-turn-leases.ts'
import type { SwarmWorkerTurnDriver } from '../src/server/engine/swarm-worker.ts'

const A = 'https://a.test'

function route(method: string, pathTemplate: string): GridRoute {
  return {
    routeKey: `${method} ${A}${pathTemplate}`,
    origin: A,
    method,
    pathTemplate,
    authSchemes: [],
    isMutation: method !== 'GET',
    isAuthInfra: false,
    authoritative: true,
  }
}

function memorySink(): SwarmTranscriptSink {
  let n = 0
  return {
    recordTurn: () => void (n += 1),
    flush: async () => undefined,
    turnsWritten: () => n,
  }
}

const unit = (module: string, track?: SwarmWorkUnit['track']): SwarmWorkUnit => ({
  origin: A,
  module,
  claimKey: swarmClaimKey(A, module),
  ...(track ? { track } : {}),
})

const withinMs = <T>(p: Promise<T>, ms: number): Promise<T> =>
  Promise.race([
    p,
    new Promise<T>((_, reject) =>
      setTimeout(() => reject(new Error(`timed out after ${ms}ms`)), ms).unref(),
    ),
  ])

describe('bounded-parallel Autorize lanes', () => {
  it('returns results in input order under jittered completion and never exceeds the lane count', async () => {
    let inFlight = 0
    let peak = 0
    const items = Array.from({ length: 24 }, (_, i) => `capture-${String(i).padStart(2, '0')}`)
    const out = await mapAutorizePool(items, 8, async (captureId, i) => {
      inFlight += 1
      peak = Math.max(peak, inFlight)
      await new Promise(resolve => setTimeout(resolve, (i * 7) % 5))
      inFlight -= 1
      return `${captureId}:settled`
    })
    assert.deepEqual(
      out,
      items.map(c => `${c}:settled`),
    )
    assert.ok(peak > 1 && peak <= 8, `peak in-flight ${peak}`)
  })

  it('stops claiming new items once the stop predicate trips (unclaimed slots stay undefined)', async () => {
    let started = 0
    const out = await mapAutorizePool(
      [1, 2, 3, 4, 5, 6],
      2,
      async n => {
        started += 1
        return n
      },
      () => started >= 2,
    )
    assert.equal(out.filter(v => v !== undefined).length, 2)
  })

  it('narrows to the polite width on any external origin and widens on loopback', () => {
    assert.equal(
      resolveAutorizePoolConcurrency(['http://127.0.0.1:3000']),
      AUTORIZE_POOL_CONCURRENCY.local,
    )
    assert.equal(
      resolveAutorizePoolConcurrency(['https://example.com']),
      AUTORIZE_POOL_CONCURRENCY.external,
    )
    assert.equal(
      resolveAutorizePoolConcurrency(['http://127.0.0.1:3000', 'https://example.com']),
      AUTORIZE_POOL_CONCURRENCY.external,
    )
    assert.deepEqual(AUTORIZE_POOL_CONCURRENCY, { external: 2, local: 8 })
  })
})

describe('domain-sharded Code Auditors', () => {
  it('partitions a large repo into 2..4 disjoint domain shards and keeps small repos on one auditor', () => {
    const dirs = ['billing', 'accounts', 'reports', 'files']
    const large = Array.from({ length: 640 }, (_, i) => ({
      file: `srv/api/${dirs[i % 4]}/h${i}.ts`,
    }))
    const shards = planAuditorShards(large)
    assert.equal(shards.length, 4)
    const domains = shards.flatMap(s => s.domains)
    assert.deepEqual([...domains].sort(), [...dirs].sort())
    assert.equal(new Set(domains).size, domains.length, 'every domain lands in exactly one shard')
    assert.equal(planAuditorShards(large.slice(0, 40)).length, 1)
  })

  it('a single-directory repo stays on one auditor even with >= 80 operations (live route groups are no source)', () => {
    const files = ['svc-a.ts', 'svc-b.ts', 'svc-c.ts']
    const entries = Array.from({ length: 120 }, (_, i) => ({
      method: 'GET',
      pathTemplate: `/g${i % 6}/op${i}`,
      ...(i % 2 ? { file: files[i % 3] } : {}),
    }))
    assert.equal(planAuditorShards(entries).length, 1)
  })

  it('dedupes a peer-audited out-of-domain read but serves own-domain reads', async () => {
    const board = new SwarmBlackboard()
    const files = Array.from({ length: 600 }, (_, i) => ({
      file: `srv/${i % 2 ? 'alpha' : 'beta'}/f${i}.ts`,
    }))
    const [s0, s1] = planAuditorShards(files)
    assert.ok(s0 && s1)
    let baseCalls = 0
    const deduped: string[] = []
    const exec = (shard: typeof s0) =>
      dedupedAuditorExecutor({
        base: async () => {
          baseCalls += 1
          return '{"ok":true}'
        },
        ledger: board,
        readTool: 'read_source',
        ownsFile: f => shard.domains.some(d => f.startsWith(`srv/${d}/`)),
        onDeduped: f => void deduped.push(f),
      })
    const ownOf = (shard: typeof s0) => `srv/${shard.domains[0]}/f-own.ts`
    await exec(s0)('code_auditor-1', { tool: 'read_source', path: ownOf(s0) })
    const peerRead = await exec(s1)('code_auditor-2', { tool: 'read_source', path: ownOf(s0) })
    assert.match(String(peerRead), /"deduped":true/)
    await exec(s0)('code_auditor-1', { tool: 'read_source', path: ownOf(s0) })
    await exec(s1)('code_auditor-2', { tool: 'read_source', path: ownOf(s1) })
    assert.equal(baseCalls, 3)
    assert.deepEqual(deduped, [ownOf(s0)])
  })

  it("a large surface's shard launches join ONE CAM mission run (no duplicate audit, no shard directive)", async () => {
    const groups = ['alpha', 'beta', 'gamma', 'delta']
    const routes = Array.from({ length: 320 }, (_, i) => route('GET', `/${groups[i % 4]}/op${i}`))
    const events: { kind: string; detail: Record<string, unknown> }[] = []
    const systems: string[] = []
    let sourceReads = 0
    const auditor: CodeAuditorTurnDriver = async req => {
      if (req.turn === 1) systems.push(req.system)
      return req.turn === 1
        ? { actions: [{ tool: 'read_source', path: 'lib/shared-util.ts' }] }
        : { actions: [{ tool: 'complete', reason: 'done' }] }
    }
    const knowledge = buildAppKnowledgeIndex({ routes })
    // The engine attaches the raw reasoning driver: mission workers never inherit a shard prompt wrapper.
    attachCodeAuditorRuntime(knowledge, { repoDir: '.', driver: auditor })
    const result = await withinMs(
      runSwarm({
        runId: 'run-sharded-auditors',
        origins: [A],
        routes,
        knowledge,
        driver: async () => ({ actions: [{ tool: 'complete', reason: 'done' }] }),
        executeTool: async (_w, action) => {
          if (action.tool === 'read_source') sourceReads += 1
          return '{"ok":true}'
        },
        transcript: memorySink(),
        codeAuditor: { driver: auditor },
        hunterPoolMin: 2,
        hunterPoolMax: 2,
        maxTotalTurns: 400,
        onEvent: (kind, detail) => void events.push({ kind, detail: { ...detail } }),
      }),
      4_000,
    )
    assert.equal(events.filter(e => e.kind === 'swarm.code_auditor.started').length, 4)
    assert.equal(events.filter(e => e.kind === 'swarm.code_auditor.cam_joined').length, 3)
    assert.equal(events.filter(e => e.kind === 'swarm.code_auditor.missions_planned').length, 1)
    assert.equal(systems.length, 1, 'one sweep mission audits the surface once')
    assert.ok(!systems.some(s => s.includes('Domain shard')))
    assert.equal(sourceReads, 1)
    assert.equal(
      result.codeAuditor?.turnsUsed,
      events
        .filter(e => e.kind === 'swarm.code_auditor.finished')
        .reduce((n, e) => n + Number(e.detail.turnsUsed), 0),
    )
  })
})

describe('heartbeat-renewed claim leases', () => {
  it('turn heartbeats prevent lease theft past 5m; a silent holder lapses and is recovered once', () => {
    let nowMs = 0
    const board = new SwarmBlackboard({ now: () => nowMs })
    assert.equal(DEFAULT_SWARM_CLAIM_LEASE_MS, 5 * 60_000)
    const deep = unit('deep', 'autorize')
    const stalled = unit('stalled', 'rest')
    const ledger = new SwarmFrontierLedger(board)
    assert.ok(board.tryClaim({ origin: A, module: 'deep', workerId: 'hunter-1' }))
    assert.ok(board.tryClaim({ origin: A, module: 'stalled', workerId: 'hunter-2' }))
    ledger.noteClaimed('hunter-1', deep, resolveWorkClassLease(deep))
    ledger.noteClaimed('hunter-2', stalled, resolveWorkClassLease(stalled))
    for (nowMs = 60_000; nowMs <= 9 * 60_000; nowMs += 60_000)
      assert.ok(ledger.heartbeat('hunter-1'))
    assert.equal(
      board.tryClaim({ origin: A, module: 'deep', workerId: 'thief' }),
      null,
      'no theft past 5m',
    )
    assert.equal(ledger.heartbeat('thief'), false)
    const recovered = ledger.recoverExpired()
    assert.deepEqual(
      recovered.map(r => r.unit.module),
      ['stalled'],
    )
    assert.equal(ledger.recoverExpired().length, 0, 'recovered once')
    assert.ok(
      board.tryClaim({ origin: A, module: 'stalled', workerId: 'hunter-3' }),
      'lapsed claim reclaimable',
    )
    assert.equal(
      board.touchLease(stalled.claimKey, nowMs + 1, 'hunter-2'),
      false,
      'old holder cannot renew',
    )
  })
})

describe('weighted fair-share track scheduling', () => {
  const hypothesis = (family: string, i: number): SwarmSinkHypothesisRef => ({
    id: `h-${family}-${i}`,
    family,
    kind: `${family}_sink`,
    operationKey: `GET /${family}/${i}`,
    entrypointKind: 'http',
    hops: 1,
    unboundParams: ['q'],
  })

  it('86 autorize units cannot starve hyp/* / proto units; hyp/* units lead impact-first', () => {
    const lead = Array.from({ length: 86 }, (_, i) => unit(`autorize/rest/op${i}`))
    const units = planSwarmWorkUnits([A], [route('GET', '/home')], [], {
      leadUnits: lead,
      hypotheses: ['query_injection', 'expression_eval', 'outbound_fetch', 'file_access'].map(
        hypothesis,
      ),
      protocols: (['graphql', 'trpc', 'next-action'] as const).map(transport => ({
        origin: A,
        transport,
        operations: 4,
        mutations: 2,
      })),
    })
    const highImpact = (u: { track?: string }) =>
      u.track === 'high_impact_sink' || u.track === 'blueprint'
    assert.ok(highImpact(units[0]!), 'a Tier-0 hyp/* unit leads the planned queue')
    assert.equal(units[1]?.module, 'home', 'the origin-coverage wave heads the CRUD share')
    assert.equal(
      units.slice(0, 7).filter(highImpact).length,
      4,
      'every hyp/* unit runs in the first wave (alternating with the 55% CRUD share)',
    )
    assert.ok(
      units.slice(0, 15).some(u => u.track === 'proto'),
      'proto units are not starved',
    )
    const lastNonAutorize = units.findLastIndex(u => u.track !== 'autorize')
    assert.ok(lastNonAutorize < 25, `non-autorize work drains early (last at ${lastNonAutorize})`)
    assert.equal(units.filter(u => u.track === 'autorize').length, 86, 'no unit dropped')
  })

  it('interleaves deterministically and yields empty-track shares to the rest', () => {
    const order = interleaveFairShare({
      autorize: ['a1', 'a2', 'a3', 'a4'],
      'policy-lead': ['p1'],
      proto: ['x1', 'x2'],
      blueprint: ['b1', 'b2'],
      rest: ['r1'],
    })
    assert.deepEqual(order, ['b1', 'a1', 'p1', 'x1', 'r1', 'b2', 'a2', 'a3', 'a4', 'x2'])
  })

  it('high-impact tracks hold >= SWARM_HIGH_IMPACT_MIN_SHARE of the steady-state weighted share', () => {
    const order = interleaveFairShare({
      high_impact_sink: ['h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'h7', 'h8'],
      blueprint: ['b1', 'b2', 'b3', 'b4', 'b5'],
      autorize: ['a1', 'a2'],
      'policy-lead': ['p1'],
      proto: ['x1'],
      rest: ['r1'],
    })
    const high = order.slice(0, 16).filter(m => m.startsWith('h') || m.startsWith('b')).length
    assert.ok(high / 16 >= SWARM_HIGH_IMPACT_MIN_SHARE, `high-impact share ${high}/16`)
    assert.ok(16 - high >= 4, `CRUD sweep tracks keep their share (${16 - high}/16)`)
  })
})

describe('Pass-2 frontier + pre-swarm streaming', () => {
  it('mints units for newly observed live modules and retries an unconfirmed lead once new seeds land', () => {
    const board = new SwarmBlackboard()
    const ledger = new SwarmFrontierLedger(board)
    const lead = unit('autorize/rest/orders', 'autorize')
    ledger.admit([lead, unit('home')])
    ledger.noteClaimed('hunter-1', lead, resolveWorkClassLease(lead))
    ledger.noteFinished('hunter-1', false)
    board.ingestObservation({
      source: 'request_broker',
      origin: A,
      method: 'POST',
      pathTemplate: '/billing/run',
      status: 200,
    })
    board.ingestObservation({
      source: 'request_broker',
      origin: A,
      method: 'GET',
      pathTemplate: '/gone/x',
      status: 404,
    })
    board.ingestObservation({
      source: 'request_broker',
      origin: A,
      method: 'GET',
      pathTemplate: '/home',
      status: 200,
    })
    const first = ledger.refresh([A], () => false)
    assert.deepEqual(
      first.units.map(u => [u.module, u.track]),
      [['billing/run', 'proto']],
    )
    assert.equal(first.retried.length, 0, 'no new seed knowledge yet')
    assert.equal(ledger.refresh([A], () => false).units.length, 0, 'never re-minted')
    board.recordRecipe({
      entity: 'order',
      origin: A,
      method: 'POST',
      pathTemplate: '/orders',
      discoveredBy: 'scout-1',
    })
    const second = ledger.refresh([A], () => false)
    assert.deepEqual(
      second.units.map(u => u.module),
      ['autorize/rest/orders'],
    )
    assert.match(second.units[0]?.brief ?? '', /^Pass-2 retry/)
    assert.equal(ledger.refresh([A], () => false).units.length, 0, 'retried once')
  })

  it('a live swarm mints a Pass-2 unit for a module observed mid-run and admits streamed pre-swarm units', async () => {
    const breaker = { check: () => ({ quarantined: false }) }
    const streamed = unit('autorize/rest/invoices', 'autorize')
    assert.equal(publishPreSwarmUnits(breaker, [streamed, unit('home', 'autorize')]), 'buffered')
    const board = new SwarmBlackboard()
    const focused: string[] = []
    const events: { kind: string; detail: Record<string, unknown> }[] = []
    board.onEvent(e => {
      if (e.kind !== 'work_claimed') return
      focused.push(e.claim.module)
      if (e.claim.module === 'home')
        board.ingestObservation({
          source: 'worker',
          origin: A,
          method: 'GET',
          pathTemplate: '/late',
          status: 200,
        })
    })
    const driver: SwarmWorkerTurnDriver = async () => ({
      actions: [{ tool: 'complete', reason: 'done' }],
    })
    await withinMs(
      runSwarm({
        runId: 'run-pass2-frontier',
        origins: [A],
        routes: [route('GET', '/home')],
        knowledge: buildAppKnowledgeIndex({ routes: [route('GET', '/home')] }),
        driver,
        executeTool: async () => '{"ok":true}',
        transcript: memorySink(),
        blackboard: board,
        breaker,
        hunterPoolMin: 1,
        hunterPoolMax: 1,
        maxTotalTurns: 50,
        onEvent: (kind, detail) => void events.push({ kind, detail: { ...detail } }),
      }),
      4_000,
    )
    const admitted = events.find(e => e.kind === 'swarm.pre_swarm_units_admitted')
    assert.deepEqual(admitted?.detail, { streamed: 2, admitted: 1, deduped: 1 })
    assert.ok(focused.includes('autorize/rest/invoices'), 'streamed unit hunted')
    assert.ok(focused.includes('late'), 'Pass-2 frontier unit hunted')
    assert.ok(events.some(e => e.kind === 'swarm.pass2_dynamic_units_minted'))
    assert.ok(events.some(e => e.kind === 'blackboard.lease_heartbeats_renewed'))
  })
})

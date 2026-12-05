/**
 * C17 Phase 3A swarm primitives: SwarmBlackboard, read-only AppKnowledgeIndex, WorkingSetMemo /
 * `runSwarmWorkerLoop`, and the zero-waterfall SwarmCoordinator. Hermetic (fake drivers / executors,
 * real HostTimeoutBreaker + real durable transcript writer), < 2s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { HostTimeoutBreaker } from '../src/server/engine/host-timeout-breaker.ts'
import {
  createV9DurableTranscriptWriter,
  type Option7TurnRecord,
} from '../src/server/engine/live-transcript-writer.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  buildAppKnowledgeIndex,
  queryAppKnowledgeIndex,
} from '../src/server/engine/app-knowledge-index.ts'
import {
  planSwarmWorkUnits,
  routeModuleOf,
  SWARM_WHITEBOX_AUDIT_UNITS,
  SwarmBlackboard,
  type SwarmBlackboardEvent,
} from '../src/server/engine/swarm-blackboard.ts'
import { runSwarm, type SwarmTranscriptSink } from '../src/server/engine/swarm-coordinator.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { terminatedTurn, turnTerminationOf } from '../src/server/engine/option7-coordinator.ts'
import {
  renderModuleFocusLeads,
  swarmModuleSignals,
  WorkingSetMemo,
  type SwarmWorkerTurnDriver,
  type SwarmWorkerTurnRequest,
  type SwarmToolExecutor,
} from '../src/server/engine/swarm-worker.ts'

const A = 'https://a.test',
  B = 'https://b.test',
  T = 'https://tarpit.test'

function route(origin: string, method: string, pathTemplate: string): GridRoute {
  return {
    routeKey: `${method} ${origin}${pathTemplate}`,
    origin,
    method,
    pathTemplate,
    authSchemes: [],
    isMutation: method !== 'GET',
    isAuthInfra: false,
    authoritative: true,
  }
}

function memorySink(): SwarmTranscriptSink & { records: Option7TurnRecord[] } {
  const records: Option7TurnRecord[] = []
  return {
    records,
    recordTurn: r => void records.push(r),
    flush: async () => undefined,
    turnsWritten: () => records.length,
  }
}

const knowledge = (routes: readonly GridRoute[]) => buildAppKnowledgeIndex({ routes })
const completeAll: SwarmWorkerTurnDriver = async () => ({
  actions: [{ tool: 'complete', reason: 'done' }],
})
const noTools: SwarmToolExecutor = async () => '{"ok":true}'

/** Hunter kickoff message (the per-worker header) and the focus module it names. */
const kickoffOf = (req: SwarmWorkerTurnRequest): string =>
  String(req.messages.find(m => String(m.content).includes('--- Worker '))?.content ?? '')
const focusOf = (kickoff: string): string => /Focus: (\S+) on/.exec(kickoff)?.[1] ?? ''

function withTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined
  const fail = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timeout: ${label}`)), ms)
  })
  return Promise.race([p, fail]).finally(() => clearTimeout(timer))
}

describe('SwarmBlackboard', () => {
  it('claims are atomic, lease-bounded, holder-refreshable, and mark origins visited', () => {
    let now = 1_000
    const bb = new SwarmBlackboard({ now: () => now })
    const first = bb.tryClaim({ origin: A, module: 'orders', workerId: 'w1', leaseMs: 100 })
    assert.ok(first)
    assert.equal(bb.tryClaim({ origin: A, module: 'orders', workerId: 'w2' }), null)
    assert.ok(bb.tryClaim({ origin: A, module: 'orders', workerId: 'w1', leaseMs: 100 }))
    now += 101
    assert.equal(bb.tryClaim({ origin: A, module: 'orders', workerId: 'w2' })?.workerId, 'w2')
    assert.equal(bb.releaseClaim(first.key, 'w1', 'stale'), false)
    assert.deepEqual(bb.originsVisited(), [A])
  })

  it('bounds every collection with one truncation event per kind and isolates listener failures', () => {
    const events: SwarmBlackboardEvent[] = []
    const notes: string[] = []
    const bb = new SwarmBlackboard({
      limits: { maxTenants: 2, maxObservations: 2 },
      onListenerError: n => notes.push(n),
    })
    bb.onEvent(e => events.push(e))
    bb.onEvent(() => {
      throw new Error('observer boom')
    })
    for (const id of ['t1', 't2', 't3', 't4']) bb.attestTenant(id)
    for (let i = 0; i < 5; i += 1)
      bb.ingestObservation({
        source: 'request_broker',
        origin: A,
        method: 'GET',
        pathTemplate: `/p${i}`,
      })
    assert.deepEqual(bb.tenantIds(), ['t1', 't2'])
    assert.deepEqual(
      bb.observationsFor().map(o => o.pathTemplate),
      ['/p3', '/p4'],
    )
    assert.deepEqual(bb.snapshot().truncated, { tenants: 2, observations: 3 })
    assert.equal(events.filter(e => e.kind === 'truncated').length, 2)
    assert.equal(notes.length, 1)
  })

  it('confirmed findings dedupe by id and fire onConfirmedFinding once', () => {
    const bb = new SwarmBlackboard()
    const seen: string[] = []
    bb.onConfirmedFinding(f => seen.push(f.findingId))
    const f = {
      findingId: 'f1',
      origin: A,
      method: 'GET',
      pathTemplate: '/orders/{id}',
      oracle: 'tenancy_canary',
      summary: 's',
      workerId: 'w',
    }
    assert.equal(bb.recordConfirmedFinding(f), true)
    assert.equal(bb.recordConfirmedFinding(f), false)
    assert.deepEqual(seen, ['f1'])
  })

  it('derives modules structurally and interleaves work units across origins', () => {
    assert.equal(routeModuleOf('/api/v1/orders/{id}/items'), 'api/v1/orders')
    assert.equal(routeModuleOf('/orders/:id'), 'orders')
    assert.equal(routeModuleOf('/'), '/')
    const units = planSwarmWorkUnits(
      [A, B, T],
      [route(A, 'GET', '/x'), route(A, 'GET', '/y'), route(B, 'GET', '/z')],
    )
    assert.deepEqual(
      units.map(u => `${u.origin}|${u.module}`),
      [`${A}|x`, `${B}|z`, `${T}|/`, `${A}|y`],
    )
  })

  it('collapses multiplexed GraphQL / Server Action / tRPC ops into compact family modules', () => {
    assert.equal(routeModuleOf('/graphql#gql:mutation:createOnePerson'), 'graphql/mutations')
    assert.equal(routeModuleOf('/metadata#gql:query:objects'), 'metadata/queries')
    assert.equal(routeModuleOf('/api/graphql?x=1#gql:subscription:s'), 'api/graphql/subscriptions')
    assert.equal(routeModuleOf('/dashboard/settings#next-action:abc'), 'dashboard/actions')
    assert.equal(routeModuleOf('/api/trpc/document.delete'), 'api/trpc/document')
    assert.equal(routeModuleOf('/api/trpc#trpc:document.get'), 'api/trpc/document')
    assert.equal(routeModuleOf('trpc:team.invite'), 'trpc/team')
    assert.equal(routeModuleOf('graphql:Mutation.updateUser'), 'mutations')
    assert.equal(routeModuleOf('POST /api/members/{id}/promote'), 'api/members')
    assert.equal(routeModuleOf('https://a.test/orders/{id}'), 'orders')
    const routes: GridRoute[] = []
    for (let i = 0; i < 300; i += 1) {
      routes.push(route(A, 'POST', `/graphql#gql:mutation:op${i}`))
      routes.push(route(A, 'POST', `/graphql#gql:query:q${i}`))
    }
    for (let i = 0; i < 150; i += 1) {
      routes.push(route(A, 'POST', `/metadata#gql:mutation:m${i}`))
      routes.push(route(A, 'POST', `/metadata#gql:query:mq${i}`))
    }
    const units = planSwarmWorkUnits([A], routes)
    assert.ok(units.length <= 8, `expected <= 8 units, got ${units.length}`)
    assert.deepEqual(units.map(u => u.module).sort(), [
      'graphql/mutations',
      'graphql/queries',
      'metadata/mutations',
      'metadata/queries',
    ])
  })

  it('ranks policy-lead and mutation modules ahead of plain GET surface, keeping first-wave origin coverage', () => {
    const routes = [
      route(A, 'GET', '/static/a'),
      route(A, 'GET', '/reports/{id}'),
      route(A, 'POST', '/orders'),
      route(A, 'GET', '/members'),
      route(A, 'POST', '/graphql#gql:mutation:deleteOrg'),
      route(A, 'GET', '/graphql#gql:query:org'),
      route(B, 'GET', '/b-static'),
    ]
    const units = planSwarmWorkUnits([A, B], routes, [
      { pathTemplate: 'POST /members/{id}/promote', tier: 0, label: 'role-guard lead' },
    ])
    assert.deepEqual(
      units.map(u => `${u.origin}|${u.module}`),
      [
        `${A}|members`,
        `${B}|b-static`,
        `${A}|graphql/mutations`,
        `${A}|orders`,
        `${A}|static`,
        `${A}|reports`,
        `${A}|graphql/queries`,
      ],
    )
  })

  it('derives swarm priority signals and hunter focus leads from the knowledge index', () => {
    const index = buildAppKnowledgeIndex({
      routes: [
        route(A, 'GET', '/static/a'),
        route(A, 'POST', '/graphql#gql:mutation:deleteOrg'),
        route(A, 'POST', '/api/trpc/team.delete'),
      ],
      serverActions: [
        { origin: A, actionId: 'abc123', exportName: 'saveOrder', pageRoute: '/orders' },
      ],
    })
    const units = planSwarmWorkUnits(
      [A],
      index.entries
        .filter(e => e.kind === 'live_route')
        .map(e => route(A, e.method!, e.pathTemplate!)),
      swarmModuleSignals(index),
    )
    assert.equal(units.at(-1)?.module, 'static')
    const focus = renderModuleFocusLeads(index, { origin: A, module: 'graphql/mutations' })
    assert.match(focus, /GraphQL mutation deleteOrg/)
    assert.doesNotMatch(focus, /tRPC/)
    assert.match(
      renderModuleFocusLeads(index, { origin: A, module: 'api/trpc/team' }),
      /tRPC mutation team\.delete/,
    )
    assert.equal(renderModuleFocusLeads(index, { origin: A, module: 'static' }), '')
  })

  it('prepends the Wave-0 wb-audit source-first units only when a repo is mounted', () => {
    const routes = [route(A, 'POST', '/orders'), route(B, 'GET', '/b-static')]
    const auditModules = SWARM_WHITEBOX_AUDIT_UNITS.map(u => u.module)
    assert.deepEqual(auditModules, [
      'wb-audit/tenant-scoping',
      'wb-audit/rbac-and-escalation',
      'wb-audit/mutations-actions-and-uploads',
    ])
    const whiteBox = planSwarmWorkUnits([A, B], routes, [], { whiteBox: true })
    assert.deepEqual(
      whiteBox.map(u => `${u.origin}|${u.module}`),
      [...auditModules.map(m => `${A}|${m}`), `${A}|orders`, `${B}|b-static`],
    )
    const blackBox = planSwarmWorkUnits([A, B], routes)
    assert.ok(blackBox.every(u => !u.module.startsWith('wb-audit/')))
    assert.deepEqual(planSwarmWorkUnits([], routes, [], { whiteBox: true }), [])
  })

  it('ranks live mutating / policy-lead modules ahead of read-only and observed all-404 modules', () => {
    const routes = [
      route(A, 'POST', '/growth'),
      route(A, 'GET', '/reports/{id}'),
      route(A, 'POST', '/orders'),
      route(A, 'GET', '/members'),
      route(B, 'GET', '/landing'),
      route(B, 'GET', '/docs'),
    ]
    const observations = [
      { origin: A, pathTemplate: '/growth', status: 404 },
      { origin: A, pathTemplate: '/growth/plans', status: 404 },
      { origin: A, pathTemplate: '/reports/7', status: 200 },
      { origin: A, pathTemplate: '/members' },
      { origin: B, pathTemplate: '/landing', status: 404 },
    ]
    const units = planSwarmWorkUnits(
      [A, B],
      routes,
      [{ pathTemplate: 'POST /members/{id}/promote', tier: 0, label: 'role-guard lead' }],
      { observations },
    )
    assert.deepEqual(
      units.map(u => `${u.origin}|${u.module}`),
      [`${A}|members`, `${B}|docs`, `${A}|orders`, `${A}|reports`, `${B}|landing`, `${A}|growth`],
    )
  })
})

describe('AppKnowledgeIndex', () => {
  it('is frozen, exposes no work queue, bounds the map, and answers structured queries', () => {
    const routes = [
      route(A, 'GET', '/orders/{id}'),
      route(A, 'POST', '/orders'),
      route(B, 'GET', '/invoices/{id}'),
    ]
    const index = buildAppKnowledgeIndex({
      routes,
      sdlOperations: [{ type: 'Mutation', field: 'updateOrder', file: 'schema.graphql', line: 3 }],
      serverActions: [
        { origin: A, actionId: 'abc123', exportName: 'saveOrder', pageRoute: '/orders' },
      ],
      maxMapChars: 400,
    })
    assert.ok(Object.isFrozen(index) && Object.isFrozen(index.entries))
    // Read-only views only (no work queue): the Turn-1 briefing and its surface are frozen render inputs.
    assert.deepEqual(Object.keys(index).sort(), [
      'architectureMap',
      'briefingStats',
      'entries',
      'stats',
      'surface',
      'turnOneBriefing',
    ])
    assert.ok(Object.isFrozen(index.surface) && Object.isFrozen(index.surface.serverActions))
    assert.ok(index.architectureMap.length <= 420)
    assert.match(index.architectureMap, /T=0 Architecture Map/)
    const hits = queryAppKnowledgeIndex(index, { text: 'order', origin: A })
    assert.ok(
      hits.length >= 2 && hits.every(h => h.entry.origin === undefined || h.entry.origin === A),
    )
    assert.equal(
      queryAppKnowledgeIndex(index, { kinds: ['sdl_operation'] })[0]?.entry.symbol,
      'updateOrder',
    )
    assert.equal(queryAppKnowledgeIndex(index, { method: 'post', kinds: ['live_route'] }).length, 1)
  })
})

describe('WorkingSetMemo', () => {
  it('keeps {text, toolCalls} memory and compacts in chunks so the prefix is stable between compactions', () => {
    const memo = new WorkingSetMemo({ windowTurns: 2, compactChunk: 2 })
    const entry = (n: number) => [
      { callId: `c${n}`, tool: 'read_source', arguments: { path: `f${n}.ts` }, result: `r${n}` },
    ]
    memo.push(1, 'reading', entry(1))
    const encoded = JSON.parse(memo.messages()[0].content) as {
      text?: string
      toolCalls?: Array<{ id: string; tool: string }>
    }
    assert.equal(encoded.text, 'reading')
    assert.equal(encoded.toolCalls?.[0]?.tool, 'read_source')
    assert.equal(memo.messages()[1]?.name, 'c1')
    memo.push(2, undefined, entry(2))
    memo.push(3, undefined, entry(3))
    assert.equal(memo.stats().compactions, 0)
    memo.push(4, undefined, entry(4))
    assert.equal(memo.stats().compactions, 1)
    const prefix = memo.messages()[0].content
    assert.match(prefix, /t1 \[read_source:ok\] r1\nt2/)
    memo.push(5, undefined, entry(5))
    assert.equal(memo.messages()[0].content, prefix)
  })
})

describe('SwarmCoordinator', () => {
  it('launches matrix sweep, World Scout, and the hunter floor concurrently at T=0, then ramps to the ceiling', async () => {
    const routes = Array.from({ length: 10 }, (_, i) => route(A, 'GET', `/m${i}/{id}`))
    const expected = 1 + 1 + 4 // matrix sweep + scout + hunterPoolMin
    let entered = 0
    let release!: () => void
    const barrier = new Promise<void>(r => {
      release = r
    })
    const arrive = async () => {
      if (++entered === expected) release()
      await barrier
    }
    const driver: SwarmWorkerTurnDriver = async req => {
      if (req.turn === 1 && entered < expected) await arrive()
      return completeAll(req)
    }
    const result = await withTimeout(
      runSwarm({
        runId: 'r-t0',
        origins: [A],
        routes,
        knowledge: knowledge(routes),
        driver,
        executeTool: noTools,
        transcript: memorySink(),
        hunterPoolMin: 4,
        hunterPoolMax: 6,
        matrixSweep: async () => {
          await arrive()
          return { anomalies: 0, confirmed: 0 }
        },
      }),
      1_500,
      'T=0 parking deadlock',
    )
    assert.equal(entered, expected)
    assert.deepEqual(result.matrixSweep, { anomalies: 0, confirmed: 0 })
    assert.equal(result.workers.filter(w => w.role === 'scout').length, 1)
    assert.equal(result.workers.filter(w => w.role === 'hunter').length, 10)
    assert.equal(result.peakConcurrency, 6)
  })

  it('spawn_worker is non-blocking: the parent keeps working while its queued child waits for a slot', async () => {
    const routes = [route(A, 'GET', '/orders/{id}')]
    const order: string[] = []
    let childId = ''
    const driver: SwarmWorkerTurnDriver = async (req: SwarmWorkerTurnRequest) => {
      order.push(`${req.workerId}:${req.turn}`)
      if (req.role !== 'hunter') return completeAll(req)
      if (req.workerId === 'hunter-2' && req.turn === 1) {
        return {
          actions: [{ tool: 'spawn_worker', brief: 'side lead', origin: A, module: 'orders' }],
        }
      }
      if (req.turn === 2 && req.workerId === 'hunter-2') {
        const last = req.messages.at(-2)?.content ?? ''
        childId = (JSON.parse(last) as { workerId: string }).workerId
      }
      return completeAll(req)
    }
    const result = await runSwarm({
      runId: 'r-spawn',
      origins: [A],
      routes,
      knowledge: knowledge(routes),
      driver,
      executeTool: noTools,
      transcript: memorySink(),
      hunterPoolMin: 1,
      hunterPoolMax: 1,
    })
    assert.equal(childId, 'hunter-3')
    assert.ok(order.indexOf('hunter-2:2') < order.indexOf('hunter-3:1'), order.join(' '))
    assert.equal(result.workers.find(w => w.workerId === 'hunter-2')?.spawned, 1)
    assert.equal(result.workers.find(w => w.workerId === 'hunter-3')?.stopReason, 'complete')
  })

  it('every kernel-confirmed finding (worker or matrix sweep) auto-spawns one Sibling-Sweep per module/oracle', async () => {
    const routes = [
      route(A, 'GET', '/orders/{id}'),
      route(A, 'PATCH', '/orders/{id}'),
      route(A, 'GET', '/orders/{id}/items'),
      route(A, 'GET', '/files/{id}'),
      route(A, 'DELETE', '/files/{id}'),
    ]
    const siblingPrompts: string[] = []
    const driver: SwarmWorkerTurnDriver = async req => {
      if (req.role === 'sibling_sweep') siblingPrompts.push(req.messages[0]?.content ?? req.system)
      if (req.role === 'hunter' && req.turn === 1)
        return {
          actions: [
            { tool: 'verify_finding', n: 1 },
            { tool: 'verify_finding', n: 2 },
          ],
        }
      return completeAll(req)
    }
    const executeTool: SwarmToolExecutor = async (workerId, action) => {
      if (action.tool !== 'verify_finding' || !workerId.endsWith('-2')) return '{"ok":false}'
      const confirmedFinding = {
        findingId: `f-${action.n}`,
        origin: A,
        method: 'GET',
        pathTemplate: '/orders/{id}',
        oracle: 'tenancy_canary',
        summary: 'kernel confirmed',
      }
      return { result: '{"ok":true,"confirmed":true}', confirmedFinding }
    }
    const result = await runSwarm({
      runId: 'r-sib',
      origins: [A],
      routes,
      knowledge: knowledge(routes),
      driver,
      executeTool,
      transcript: memorySink(),
      hunterPoolMin: 2,
      hunterPoolMax: 2,
      matrixSweep: async ({ blackboard }) => {
        blackboard.recordConfirmedFinding({
          findingId: 'mx-1',
          origin: A,
          method: 'GET',
          pathTemplate: '/files/{id}',
          oracle: 'tenancy_canary',
          summary: 'matrix',
          workerId: 'matrix_sweep',
        })
        return { anomalies: 1, confirmed: 1 }
      },
    })
    assert.equal(result.confirmedFindings.length, 3)
    assert.equal(result.siblingSweepsSpawned, 2)
    assert.equal(result.workers.filter(w => w.role === 'sibling_sweep').length, 2)
    const orders = siblingPrompts.find(p => p.includes('confirmed on GET /orders/{id}')) ?? ''
    assert.match(orders, /PATCH \/orders\/\{id\}; GET \/orders\/\{id\}\/items/)
    assert.ok(siblingPrompts.some(p => p.includes('DELETE /files/{id}')))
  })

  it('covers every non-quarantined origin and isolates a tarpit origin mid-run without stalling the pool', async () => {
    const routes = [
      route(A, 'GET', '/a1'),
      route(A, 'GET', '/a2'),
      route(B, 'GET', '/b1'),
      route(T, 'GET', '/t1'),
      route(T, 'GET', '/t2'),
      route(T, 'GET', '/t3'),
    ]
    const breaker = new HostTimeoutBreaker({
      maxConsecutiveTimeouts: 2,
      quarantineCooldownMs: 600_000,
    })
    const driver: SwarmWorkerTurnDriver = async req => {
      if (req.role === 'hunter' && (req.messages[0]?.content ?? req.system).includes(`on ${T}.`))
        return { actions: [{ tool: 'http_send', origin: T }] }
      return completeAll(req)
    }
    const executeTool: SwarmToolExecutor = async (_id, action) => {
      if (action.origin === T) {
        breaker.recordTimeout(T)
        return '{"ok":false,"error":"TIMEOUT"}'
      }
      return '{"ok":true}'
    }
    const events: string[] = []
    const started = Date.now()
    const result = await runSwarm({
      runId: 'r-origins',
      origins: [A, B, T],
      routes,
      knowledge: knowledge(routes),
      driver,
      executeTool,
      breaker,
      transcript: memorySink(),
      hunterPoolMin: 1,
      hunterPoolMax: 1,
      maxTurnsPerWorker: 50,
      onEvent: kind => events.push(kind),
    })
    assert.ok(Date.now() - started < 1_000)
    assert.deepEqual([...result.originsVisited].sort(), [A, B, T].sort())
    assert.deepEqual(result.originsQuarantined, [T])
    assert.deepEqual(result.originsUncovered, [])
    const tarpitWorkers = result.workers.filter(
      w => w.role === 'hunter' && w.stopReason === 'quarantined',
    )
    assert.equal(tarpitWorkers.length, 1)
    assert.ok(tarpitWorkers[0].turnsUsed <= 2)
    assert.ok(events.includes('unit_skipped_quarantined'))
    assert.equal(result.workers.filter(w => w.role === 'hunter').length, 4)
  })

  it('one shared physical turn budget bounds every worker and rejects spawns once spent', async () => {
    const routes = [route(A, 'GET', '/a1'), route(A, 'GET', '/a2')]
    const driver: SwarmWorkerTurnDriver = async req => ({
      actions: [
        { tool: 'spawn_worker', brief: `fan-out from ${req.workerId}`, origin: A, module: 'a1' },
      ],
    })
    const result = await runSwarm({
      runId: 'r-budget',
      origins: [A],
      routes,
      knowledge: knowledge(routes),
      driver,
      executeTool: noTools,
      transcript: memorySink(),
      hunterPoolMin: 2,
      hunterPoolMax: 2,
      maxTotalTurns: 6,
      maxTurnsPerWorker: 50,
    })
    assert.ok(result.turnsUsed <= 6 + 3, `turnsUsed=${result.turnsUsed}`)
    assert.ok(result.spawnRejected > 0)
    assert.ok(result.workers.some(w => w.stopReason === 'turn_budget'))
  })

  it('turnsUsed > 0 => durableTranscriptTurns > 0 through the real durable writer, including failed turns', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-swarm-transcript-'))
    try {
      const writer = createV9DurableTranscriptWriter({
        directory: dir,
        sessionId: 'swarm-session',
        onError: msg => assert.fail(msg),
      })
      const routes = [route(A, 'GET', '/orders/{id}')]
      const driver: SwarmWorkerTurnDriver = async req => {
        if (req.role === 'hunter') throw new Error('provider unavailable')
        return { actions: [{ tool: 'http_send', origin: A }], text: 'mapping' }
      }
      const result = await runSwarm({
        runId: 'r-durable',
        origins: [A],
        routes,
        knowledge: knowledge(routes),
        driver,
        executeTool: noTools,
        transcript: writer,
        maxTurnsPerWorker: 2,
      })
      await writer.close()
      assert.ok(result.turnsUsed > 0)
      assert.equal(result.durableTranscriptTurns, result.turnsUsed)
      assert.equal(result.transcriptInvariantOk, true)
      assert.equal(result.workers.find(w => w.role === 'hunter')?.stopReason, 'driver_error')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('a driver-terminated turn (deadline) stops the swarm: no post-deadline spawns, no synthetic stalls', async () => {
    const routes = Array.from({ length: 50 }, (_, i) => route(i % 2 ? A : B, 'GET', `/m${i}/items`))
    let deadlinePassed = false
    let callsAfterDeadline = 0
    const startedAfterDeadline: string[] = []
    const driver: SwarmWorkerTurnDriver = async () => {
      if (deadlinePassed) callsAfterDeadline += 1
      await Promise.resolve() // the T=0 wave (scout + hunter floor) is already launched when the deadline hits
      deadlinePassed = true
      return { actions: [], terminated: 'timed_out' }
    }
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const sink = memorySink()
    const result = await withTimeout(
      runSwarm({
        runId: 'r-deadline',
        origins: [A, B],
        routes,
        knowledge: knowledge(routes),
        driver,
        executeTool: noTools,
        transcript: sink,
        hunterPoolMin: 1,
        hunterPoolMax: 4,
        maxTotalTurns: 10_000,
        maxTurnsPerWorker: 10,
        onEvent: (kind, detail) => {
          events.push([kind, detail])
          if (kind === 'worker_started' && deadlinePassed)
            startedAfterDeadline.push(String(detail.workerId))
        },
      }),
      2_000,
      'deadline stop',
    )
    // T=0 launched the scout + the 1-slot hunter floor; the deadline stop leaves the 49 queued units unlaunched.
    assert.ok(result.workers.length <= 2, `workers=${result.workers.length}`)
    assert.deepEqual(startedAfterDeadline, [])
    assert.equal(callsAfterDeadline, 0)
    assert.equal(result.turnsUsed, 0)
    assert.equal(sink.records.length, 0)
    assert.ok(
      result.workers.every(w => w.stopReason === 'terminated' || w.stopReason === 'aborted'),
    )
    assert.ok(!result.workers.some(w => w.stopReason === 'stalled'))
    const stop = events.find(([kind]) => kind === 'swarm.run_terminated')
    assert.ok(stop, 'expected swarm.run_terminated')
    assert.equal(stop[1].terminationReason, 'timed_out')
    assert.equal(events.filter(([kind]) => kind === 'swarm.run_terminated').length, 1)
    const terminated = result.workers.filter(w => w.stopReason === 'terminated')
    assert.ok(terminated.length > 0)
    assert.ok(terminated.every(w => w.terminationReason === 'timed_out'))
    const finished = events.filter(
      ([kind, d]) => kind === 'worker_finished' && d.stopReason === 'terminated',
    )
    assert.ok(finished.every(([, d]) => d.terminationReason === 'timed_out'))
  })

  it('a request-scoped (request_aborted) termination ends only that worker: the swarm keeps pumping', async () => {
    const routes = Array.from({ length: 6 }, (_, i) => route(A, 'GET', `/r${i}/items`))
    let calls = 0
    const driver: SwarmWorkerTurnDriver = async () => {
      calls += 1
      return calls === 1
        ? { actions: [], terminated: 'request_aborted' }
        : { actions: [{ tool: 'complete' }] }
    }
    const events: string[] = []
    const result = await withTimeout(
      runSwarm({
        runId: 'r-request-abort',
        origins: [A],
        routes,
        knowledge: knowledge(routes),
        driver,
        executeTool: noTools,
        transcript: memorySink(),
        hunterPoolMin: 1,
        hunterPoolMax: 2,
        maxTotalTurns: 10_000,
        maxTurnsPerWorker: 3,
        onEvent: kind => events.push(kind),
      }),
      2_000,
      'request abort',
    )
    const aborted = result.workers.filter(w => w.terminationReason === 'request_aborted')
    assert.equal(aborted.length, 1)
    assert.equal(aborted[0]?.stopReason, 'terminated')
    assert.ok(!events.includes('swarm.run_terminated'))
    assert.ok(result.workers.length > 1, `workers=${result.workers.length}`)
  })

  it('the live v9 turn driver tags deadline / budget stops so they never read as an idle model turn', async () => {
    const make = (reason: 'timed_out' | 'budget_exhausted' | 'aborted' | null) =>
      createV9TurnDriver({
        storage: {} as never,
        signal: new AbortController().signal,
        run: { id: `r-tag-${reason}`, budgetUsd: 1 } as never,
        pool: [],
        secrets: [],
        metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
        deadlineMs: Date.now() + 60_000,
        checkRunLimit: () => reason,
        assertRunLimit: () => undefined,
      })
    const req = {
      asset: { assetId: 'asset_swarm' } as never,
      branchId: 'hunter-1',
      turn: 1,
      toolNames: ['complete'],
      messages: [],
    }
    for (const reason of ['timed_out', 'budget_exhausted', 'aborted'] as const) {
      const actions = await make(reason)(req)
      assert.equal(actions.length, 0)
      assert.equal(turnTerminationOf(actions), reason)
    }
    const aborted = new AbortController()
    aborted.abort()
    const stageCut = await make(null)({ ...req, signal: aborted.signal })
    assert.equal(turnTerminationOf(stageCut), 'request_aborted')
    // An untagged empty list (a real model turn with no tool calls) is never a termination.
    assert.equal(turnTerminationOf([]), null)
    assert.notEqual(terminatedTurn('timed_out'), terminatedTurn('timed_out'))
  })

  it('an external run abort mid-run drains queued units so run() resolves instead of hanging', async () => {
    const routes = Array.from({ length: 8 }, (_, i) => route(i % 2 ? A : B, 'GET', `/x${i}/items`))
    const ctl = new AbortController()
    let calls = 0
    const driver: SwarmWorkerTurnDriver = async () => {
      calls += 1
      if (calls === 2) ctl.abort()
      return { actions: [{ tool: 'http_send', origin: A }] }
    }
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const result = await withTimeout(
      runSwarm({
        runId: 'r-external-abort',
        origins: [A, B],
        routes,
        knowledge: knowledge(routes),
        driver,
        executeTool: noTools,
        transcript: memorySink(),
        hunterPoolMin: 1,
        hunterPoolMax: 1,
        maxTotalTurns: 10_000,
        maxTurnsPerWorker: 50,
        signal: ctl.signal,
        onEvent: (kind, detail) => events.push([kind, detail]),
      }),
      2_000,
      'external abort',
    )
    const aborted = events.filter(([kind]) => kind === 'swarm.run_aborted')
    assert.equal(aborted.length, 1)
    assert.ok(
      Number(aborted[0]![1].unitsDropped) >= 3,
      `unitsDropped=${aborted[0]![1].unitsDropped}`,
    )
    assert.ok(result.workers.length <= 2, `workers=${result.workers.length}`)
    assert.ok(result.workers.every(w => w.stopReason === 'aborted'))
  })

  it('a pre-aborted external signal resolves run() at once with no workers launched', async () => {
    const routes = Array.from({ length: 4 }, (_, i) => route(A, 'GET', `/p${i}/items`))
    const ctl = new AbortController()
    ctl.abort()
    let calls = 0
    const result = await withTimeout(
      runSwarm({
        runId: 'r-pre-aborted',
        origins: [A],
        routes,
        knowledge: knowledge(routes),
        driver: async () => {
          calls += 1
          return { actions: [{ tool: 'complete' }] }
        },
        executeTool: noTools,
        transcript: memorySink(),
        hunterPoolMin: 1,
        hunterPoolMax: 2,
        maxTotalTurns: 10_000,
        signal: ctl.signal,
      }),
      2_000,
      'pre-aborted',
    )
    assert.equal(calls, 0)
    assert.equal(result.workers.length, 0)
  })

  it('opens the stall circuit after 3 consecutive zero-action stalls and drops the remaining queue', async () => {
    const routes = Array.from({ length: 50 }, (_, i) => route(A, 'GET', `/m${i}/items`))
    let driverCalls = 0
    const driver: SwarmWorkerTurnDriver = async req => {
      driverCalls += 1
      // The scout acts once (proving a non-stall worker does not mask a hunter stall streak), then idles.
      if (req.role === 'scout' && req.turn === 1)
        return { actions: [{ tool: 'http_send', origin: A }] }
      return { actions: [] }
    }
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const result = await withTimeout(
      runSwarm({
        runId: 'r-stall-circuit',
        origins: [A],
        routes,
        knowledge: knowledge(routes),
        driver,
        executeTool: noTools,
        transcript: memorySink(),
        hunterPoolMin: 1,
        hunterPoolMax: 1,
        maxTotalTurns: 10_000,
        maxTurnsPerWorker: 10,
        onEvent: (kind, detail) => events.push([kind, detail]),
      }),
      2_000,
      'stall circuit',
    )
    const circuit = events.filter(([kind]) => kind === 'swarm.stall_circuit_open')
    assert.equal(circuit.length, 1)
    assert.equal(circuit[0]![1].consecutiveZeroActionStalls, 3)
    assert.ok(
      Number(circuit[0]![1].unitsDropped) > 40,
      `unitsDropped=${circuit[0]![1].unitsDropped}`,
    )
    const hunters = result.workers.filter(w => w.role === 'hunter')
    assert.ok(hunters.length <= 4, `hunters=${hunters.length}`)
    assert.ok(driverCalls < 20, `driverCalls=${driverCalls}`)
  })

  it('a worker that executes actions resets the zero-action stall streak', async () => {
    const routes = Array.from({ length: 6 }, (_, i) => route(A, 'GET', `/m${i}/items`))
    let hunterSeq = 0
    const actingHunter = new Set<string>()
    const driver: SwarmWorkerTurnDriver = async req => {
      if (req.role === 'scout') return { actions: [{ tool: 'complete', reason: 'mapped' }] }
      if (req.turn === 1 && ++hunterSeq % 2 === 0) actingHunter.add(req.workerId)
      if (actingHunter.has(req.workerId) && req.turn === 1)
        return { actions: [{ tool: 'http_send', origin: A }] }
      return { actions: [] }
    }
    const events: string[] = []
    const result = await withTimeout(
      runSwarm({
        runId: 'r-stall-reset',
        origins: [A],
        routes,
        knowledge: knowledge(routes),
        driver,
        executeTool: noTools,
        transcript: memorySink(),
        hunterPoolMin: 1,
        hunterPoolMax: 1,
        maxTotalTurns: 10_000,
        maxTurnsPerWorker: 10,
        onEvent: kind => events.push(kind),
      }),
      2_000,
      'stall reset',
    )
    assert.ok(!events.includes('swarm.stall_circuit_open'))
    assert.equal(result.workers.filter(w => w.role === 'hunter').length, 6)
  })

  it('schedules wb-audit units first with a source-first kickoff when the knowledge index carries a mounted repo', async () => {
    const routes = [route(A, 'POST', '/orders'), route(A, 'GET', '/reports/{id}')]
    const index = buildAppKnowledgeIndex({
      routes,
      codeGraph: {
        stats: { filesIndexed: 1, symbolsIndexed: 1, languages: ['typescript'], truncated: false },
        routeHandlers: [
          {
            framework: 'express',
            method: 'POST',
            path: '/orders',
            handler: 'createOrder',
            file: 'src/orders.ts',
            line: 3,
            language: 'typescript',
            middleware: [],
          },
        ],
      },
    })
    const kickoffs: string[] = []
    const driver: SwarmWorkerTurnDriver = async req => {
      if (req.role === 'hunter' && req.turn === 1) kickoffs.push(kickoffOf(req))
      return completeAll(req)
    }
    const common = {
      origins: [A],
      routes,
      executeTool: noTools,
      hunterPoolMin: 1,
      hunterPoolMax: 1,
    } as const
    await runSwarm({
      ...common,
      runId: 'r-wb-audit',
      knowledge: index,
      driver,
      transcript: memorySink(),
    })
    assert.deepEqual(kickoffs.map(focusOf), [
      'wb-audit/tenant-scoping',
      'wb-audit/rbac-and-escalation',
      'wb-audit/mutations-actions-and-uploads',
      'orders',
      'reports',
    ])
    const [audit, , , orders] = kickoffs
    assert.match(audit!, /Source-first audit unit/)
    assert.match(audit!, /repo_bash/)
    assert.match(audit!, /run_sandbox_script/)
    assert.match(audit!, /verify_finding IMMEDIATELY/)
    assert.match(audit!, /nextHint/)
    assert.match(audit!, /missing tenant\/org\/workspace\/environment/)
    assert.doesNotMatch(audit!, /Work this module before complete/)
    assert.match(orders!, /Work this module before complete/)
    assert.doesNotMatch(orders!, /Source-first audit unit/)

    kickoffs.length = 0
    await runSwarm({
      ...common,
      runId: 'r-black-box',
      knowledge: knowledge(routes),
      driver,
      transcript: memorySink(),
    })
    assert.deepEqual(kickoffs.map(focusOf), ['orders', 'reports'])
  })

  it('demotes a queued module once broker traffic observes it all-404', async () => {
    const routes = [
      route(A, 'POST', '/orders'),
      route(A, 'GET', '/growth'),
      route(A, 'GET', '/reports/{id}'),
    ]
    const seen: string[] = []
    const driver: SwarmWorkerTurnDriver = async req => {
      if (req.role !== 'hunter') return completeAll(req)
      const focus = focusOf(kickoffOf(req))
      if (req.turn === 1) seen.push(focus)
      if (focus === 'orders' && req.turn === 1)
        return { actions: [{ tool: 'http_send', origin: A }] }
      return completeAll(req)
    }
    const executeTool: SwarmToolExecutor = async () => ({
      result: '{"ok":true}',
      observations: [
        {
          source: 'request_broker',
          origin: A,
          method: 'GET',
          pathTemplate: '/growth',
          status: 404,
        },
      ],
    })
    const events: string[] = []
    await runSwarm({
      runId: 'r-dead-module',
      origins: [A],
      routes,
      knowledge: knowledge(routes),
      driver,
      executeTool,
      transcript: memorySink(),
      hunterPoolMin: 1,
      hunterPoolMax: 1,
      onEvent: kind => events.push(kind),
    })
    assert.deepEqual(seen, ['orders', 'reports', 'growth'])
    assert.equal(events.filter(e => e === 'unit_demoted_dead_module').length, 1)
  })
})

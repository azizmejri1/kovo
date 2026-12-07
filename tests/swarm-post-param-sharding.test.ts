/**
 * Swarm work-unit sharding, static-op minting, swarm-start turn window, and the verify-before-complete guard.
 * Hermetic: real `planSwarmWorkUnits` / `swarmModuleSignals` / `createV9TurnDriver` / `runSwarmWorkerLoop` with
 * scripted drivers and executors (no network, no LLM).
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import {
  planSwarmWorkUnits,
  routeModuleOf,
  SwarmBlackboard,
} from '../src/server/engine/swarm-blackboard.ts'
import {
  runSwarmWorkerLoop,
  swarmModuleSignals,
  type SwarmWorkerAction,
  type SwarmWorkerHost,
} from '../src/server/engine/swarm-worker.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import {
  resolveSwarmTurnWindow,
  resolveV9GlobalTurnBudget,
  SWARM_MAX_OPS_PER_PROTOCOL_UNIT,
  V9_GLOBAL_TURN_BUDGET_DEFAULTS,
} from '../src/server/run-safety-budgets.ts'
import {
  createUnverifiedAnomalyGuard,
  guardPersonasFromPrincipals,
  UNVERIFIED_ANOMALY_GUARD,
} from '../src/server/engine/swarm-unverified-guard.ts'

const A = 'https://a.test'

function route(method: string, pathTemplate: string, origin = A): GridRoute {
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

/** Every module a planned unit covers (coalesced single-endpoint micro-units included, planned order). */
const modulesOf = (routes: readonly GridRoute[]): string[] =>
  planSwarmWorkUnits([A], routes).flatMap(u => [
    u.module,
    ...(u.coalescedClaimKeys ?? []).map(k => k.slice(`${A}::`.length)),
  ])

describe('post-param resource sharding', () => {
  it('shards XWiki-shaped REST paths past every {param} container into >= 6 units', () => {
    const base = '/xwiki/rest/wikis'
    const routes = [
      route('GET', base),
      route('GET', `${base}/{wikiName}/spaces`),
      route('GET', `${base}/{wikiName}/spaces/{spaceName}/pages`),
      route('PUT', `${base}/{wikiName}/spaces/{spaceName}/pages/{pageName}`),
      route('GET', `${base}/{wikiName}/spaces/{spaceName}/pages/{pageName}/attachments`),
      route('GET', `${base}/{wikiName}/spaces/{spaceName}/search`),
      route('GET', `${base}/{wikiName}/classes`),
      route('GET', `${base}/{wikiName}/classes/{className}`),
      route('GET', `${base}/{wikiName}/search`),
      route('POST', `${base}/{wikiName}/query`),
      route('GET', `${base}/{wikiName}/modifications`),
    ]
    const modules = modulesOf(routes)
    assert.ok(modules.length >= 6, `expected >= 6 xwiki units, got ${modules.join(', ')}`)
    assert.ok(modules.includes('xwiki/rest/wikis/spaces/pages'))
    assert.ok(modules.includes('xwiki/rest/wikis/classes'))
    assert.ok(!modules.includes('xwiki'), 'no monolith tenant-prefix module')
  })

  it('shards Chatwoot-shaped /api/v1/accounts/:id/<resource> into >= 8 units (concrete IDs fold like params)', () => {
    const resources = [
      'conversations',
      'contacts',
      'inboxes',
      'agents',
      'teams',
      'labels',
      'webhooks',
      'canned_responses',
      'automation_rules',
      'campaigns',
    ]
    const routes = resources.flatMap(r => [
      route('GET', `/api/v1/accounts/:account_id/${r}`),
      route('PATCH', `/api/v1/accounts/:account_id/${r}/:id`),
    ])
    const modules = modulesOf(routes)
    assert.ok(modules.length >= 8, `expected >= 8 chatwoot units, got ${modules.join(', ')}`)
    assert.ok(!modules.includes('api/v1/accounts'))
    // A concrete numeric / UUID observation lands in the same unit as its template.
    assert.equal(routeModuleOf('/api/v1/accounts/42/contacts/7'), 'api/v1/accounts/contacts')
    assert.equal(
      routeModuleOf('/api/v1/accounts/3f2b8a7c-1d2e-4f5a-9b8c-7d6e5f4a3b2c/contacts'),
      'api/v1/accounts/contacts',
    )
    // A static action segment after a family (no param between) stays in that family.
    assert.equal(
      routeModuleOf('POST /api/v1/accounts/{id}/conversations/filter'),
      'api/v1/accounts/conversations',
    )
  })

  it('shards Formbricks-shaped /environments/:id/<resource> into >= 6 units', () => {
    const resources = [
      'surveys',
      'actions',
      'attributes',
      'integrations',
      'webhooks',
      'segments',
      'responses',
    ]
    const routes = resources.map(r => route('POST', `/environments/[environmentId]/${r}`))
    const modules = modulesOf(routes)
    assert.ok(modules.length >= 6, `expected >= 6 formbricks units, got ${modules.join(', ')}`)
    assert.ok(modules.every(m => m.startsWith('environments/')))
  })

  it('splits an oversized protocol family into bounded op-domain chunks, every op in exactly one chunk', () => {
    const entities = ['Person', 'Company', 'Opportunity', 'Note', 'Task', 'Workflow']
    const verbs = ['createOne', 'updateOne', 'deleteOne', 'createMany', 'updateMany', 'deleteMany']
    const ops = entities.flatMap(e => verbs.map(v => `${v}${e}`))
    const routes = ops.map(op => route('POST', `/graphql#gql:mutation:${op}`))
    const units = planSwarmWorkUnits([A], routes)
    assert.ok(units.length >= Math.ceil(ops.length / SWARM_MAX_OPS_PER_PROTOCOL_UNIT))
    assert.ok(units.every(u => u.module.startsWith('graphql/mutations/')))
    const listed = units.flatMap(
      u => /operation\(s\): ([^.]+)\./.exec(u.brief ?? '')?.[1]?.split(', ') ?? [],
    )
    assert.equal(listed.length, ops.length)
    assert.deepEqual([...listed].sort(), [...ops].sort())
    for (const u of units) {
      const n = /: (\d+) operation\(s\)/.exec(u.brief ?? '')?.[1]
      assert.ok(Number(n) <= SWARM_MAX_OPS_PER_PROTOCOL_UNIT, `${u.module} holds ${n} ops`)
    }
    // A domain stays whole when it fits: every Person op shares one chunk.
    const personUnits = units.filter(
      u =>
        (u.brief ?? '').includes('createOnePerson') || (u.brief ?? '').includes('deleteManyPerson'),
    )
    assert.equal(new Set(personUnits.map(u => u.module)).size, 1)
  })
})

describe('static-op work unit minting', () => {
  it('mints >= 4 units from static tRPC routers + GraphQL ops when the live harvest captured 0 wire frames', () => {
    const index = buildAppKnowledgeIndex({
      routes: [
        route('POST', '/api/trpc/document.deleteDocument'),
        route('GET', '/api/trpc/document.getDocument'),
        route('POST', '/api/trpc/team.inviteMember'),
        route('GET', '/api/trpc/template.findTemplates'),
        route('POST', '/api/trpc/recipient.setRecipients'),
      ],
      sdlOperations: [{ type: 'Mutation', field: 'updateOrder', file: 'schema.graphql', line: 3 }],
    })
    assert.ok(index.surface.trpcProcedures.length >= 5)
    const liveRoutes: GridRoute[] = [] // zero live wire frames
    const units = planSwarmWorkUnits([A], liveRoutes, swarmModuleSignals(index))
    const trpcUnits = units.filter(u => u.module.startsWith('api/trpc/'))
    assert.ok(
      trpcUnits.length >= 4,
      `expected >= 4 minted tRPC router units, got ${units.map(u => u.module).join(', ')}`,
    )
    assert.ok(units.every(u => u.origin === A))
    assert.ok(trpcUnits.every(u => /Static white-box module/.test(u.brief ?? '')))
    assert.ok(!units.some(u => u.module === '/'), 'minted units replace the route-less fallback')
    // Mutating routers rank ahead of read-only ones.
    const rank = (m: string) => units.findIndex(u => u.module === m)
    assert.ok(rank('api/trpc/document') < rank('api/trpc/template'))
  })

  it('never mints over a live module: signals then only re-rank', () => {
    const index = buildAppKnowledgeIndex({ routes: [route('POST', '/api/trpc/team.inviteMember')] })
    const live = [route('GET', '/api/trpc/team.listMembers')]
    const units = planSwarmWorkUnits([A], live, swarmModuleSignals(index))
    assert.deepEqual(
      units.map(u => u.module),
      ['api/trpc/team'],
    )
    assert.equal(units[0]!.brief, undefined)
  })
})

describe('swarm-start turn window', () => {
  it('pre-swarm elapsed wall clock does not crush maxGlobalTurns', () => {
    const now = 1_000_000
    const almostSpent = { deadlineMs: now + 5_000, nowMs: now }
    const legacy = resolveV9GlobalTurnBudget({
      maxDurationMs: almostSpent.deadlineMs - almostSpent.nowMs,
      budgetUsd: 1,
    }).maxTurns
    const window = resolveSwarmTurnWindow(almostSpent)
    assert.equal(window.source, 'default_window')
    assert.equal(window.windowMs, V9_GLOBAL_TURN_BUDGET_DEFAULTS.defaultDurationMs)
    assert.equal(window.preSwarmShrinkAbsorbed, true)
    assert.ok(
      resolveV9GlobalTurnBudget({ maxDurationMs: window.windowMs, budgetUsd: 1 }).maxTurns > legacy,
    )
    const configured = resolveSwarmTurnWindow({ ...almostSpent, maxDurationMs: 3_600_000 })
    assert.deepEqual([configured.source, configured.windowMs], ['run_duration', 3_600_000])
    const roomy = resolveSwarmTurnWindow({ deadlineMs: now + 7_200_000, nowMs: now })
    assert.deepEqual(
      [roomy.source, roomy.windowMs, roomy.preSwarmShrinkAbsorbed],
      ['remaining', 7_200_000, false],
    )
  })

  it('the live turn driver sizes its ceiling from the swarm window and reports the absorbed pre-swarm shrink', () => {
    const events: { kind: string; detail: Record<string, unknown> }[] = []
    createV9TurnDriver({
      storage: {
        event: (_id: string, kind: string, _m: string, detail: Record<string, unknown>) =>
          void events.push({ kind, detail }),
      } as never,
      signal: new AbortController().signal,
      run: { id: 'r-window', budgetUsd: 1 } as never,
      pool: [],
      secrets: [],
      metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
      deadlineMs: Date.now() + 5_000,
      checkRunLimit: () => null,
      assertRunLimit: () => undefined,
    })
    const ev = events.find(e => e.kind === 'v9.turn_budget.swarm_window')
    assert.ok(ev, 'swarm window event emitted')
    assert.ok(
      Number(ev.detail.maxTurns) >
        resolveV9GlobalTurnBudget({ maxDurationMs: 5_000, budgetUsd: 1 }).maxTurns,
    )
    assert.ok(Number(ev.detail.remainingMs) <= 5_000)
  })
})

describe('UNVERIFIED_ANOMALY_GUARD', () => {
  const PATH = '/api/v1/accounts/1/conversations/7'
  const host = (onTool: (tool: string, result: string) => void): SwarmWorkerHost => ({
    blackboard: new SwarmBlackboard(),
    knowledge: buildAppKnowledgeIndex({
      routes: [route('GET', '/api/v1/accounts/{id}/conversations/{cid}')],
    }),
    routeCatalog: '',
    onToolResult: onTool,
    spawnWorker: () => ({ accepted: false }),
    isOriginQuarantined: () => false,
    turnBudgetExhausted: () => false,
  })
  const send = (principalId: string): SwarmWorkerAction => ({
    tool: 'http_send',
    principalId,
    origin: A,
    method: 'GET',
    path: PATH,
  })
  let seq = 0
  const executeTool = async (_w: string, a: SwarmWorkerAction) => {
    if (a.tool === 'http_send')
      return JSON.stringify({ status: 200, exchangeId: `ex-${++seq}`, wireSent: true })
    return JSON.stringify({ tool: a.tool, verified: false, confirmed: false })
  }

  it('fires once with the exact exchangeIds, then allows completion', async () => {
    seq = 0
    const results: { tool: string; result: string }[] = []
    const script: SwarmWorkerAction[][] = [
      [send('org_a_owner')],
      [send('org_b_member')],
      [{ tool: 'complete', reason: 'done' }],
      [{ tool: 'complete', reason: 'done' }],
    ]
    const summary = await runSwarmWorkerLoop({
      spec: {
        workerId: 'hunter-1',
        role: 'hunter',
        brief: 'b',
        focus: { origin: A, module: 'api/v1/accounts/conversations' },
        maxTurns: 10,
      },
      driver: async req => ({ actions: script[req.turn - 1] ?? [] }),
      executeTool,
      host: host((tool, result) => results.push({ tool, result })),
      onTurn: () => undefined,
    })
    const completes = results.filter(r => r.tool === 'complete')
    assert.equal(completes.length, 2)
    const nudge = JSON.parse(completes[0]!.result) as Record<string, unknown>
    assert.equal(nudge.error, UNVERIFIED_ANOMALY_GUARD)
    assert.deepEqual(nudge.verify, [
      {
        operation: 'GET /api/v1/accounts/:id/conversations/:id',
        kind: 'cross_principal',
        exchangeIds: ['ex-1', 'ex-2'],
      },
    ])
    assert.equal((JSON.parse(completes[1]!.result) as Record<string, unknown>).completed, true)
    assert.equal(summary.stopReason, 'complete')
    assert.equal(summary.turnsUsed, 4)
  })

  it('a covering verify_finding call lets the first complete() through', async () => {
    seq = 0
    const results: { tool: string; result: string }[] = []
    const script: SwarmWorkerAction[][] = [
      [send('org_a_owner'), send('org_b_member')],
      [{ tool: 'verify_finding', exchangeIds: ['ex-1', 'ex-2'] }],
      [{ tool: 'complete', reason: 'done' }],
    ]
    const summary = await runSwarmWorkerLoop({
      spec: { workerId: 'hunter-2', role: 'hunter', brief: 'b', maxTurns: 10 },
      driver: async req => ({ actions: script[req.turn - 1] ?? [] }),
      executeTool,
      host: host((tool, result) => results.push({ tool, result })),
      onTurn: () => undefined,
    })
    assert.equal(summary.stopReason, 'complete')
    assert.equal(summary.turnsUsed, 3)
  })

  it('flags a low-privilege 2xx on a role-premise operation (sandbox exchanges), never a privileged one', () => {
    const premises = [
      { operationKey: 'DELETE /api/teams/{teamId}/members/{id}', requiredRoles: ['ADMIN'] },
    ]
    const exchanges = (persona: string, id: string) =>
      JSON.stringify({
        tool: 'run_sandbox_script',
        scriptRunId: `repl-${id}`,
        exchanges: [
          {
            hostExchangeId: id,
            origin: A,
            method: 'DELETE',
            path: '/api/teams/5/members/9',
            status: 204,
            persona,
          },
        ],
      })
    const personas = [
      { id: 'org_a_admin', role: 'admin', rank: 3 },
      { id: 'org_a_member', role: 'member', rank: 1 },
    ]
    const admin = createUnverifiedAnomalyGuard(premises, personas)
    admin.observe({ tool: 'run_sandbox_script' }, exchanges('org_a_admin', 'x-1'))
    assert.equal(admin.checkComplete(), null)
    const member = createUnverifiedAnomalyGuard(premises, personas)
    member.observe({ tool: 'run_sandbox_script' }, exchanges('org_a_member', 'x-2'))
    const nudge = JSON.parse(member.checkComplete() ?? '{}') as {
      verify?: { kind: string; exchangeIds: string[] }[]
    }
    assert.deepEqual(
      nudge.verify?.map(v => [v.kind, v.exchangeIds]),
      [['role_premise', ['x-2']]],
    )
    assert.equal(member.checkComplete(), null, 'bounded: one nudge per unit')
    const covered = createUnverifiedAnomalyGuard(premises, personas)
    covered.observe({ tool: 'run_sandbox_script' }, exchanges('org_a_member', 'x-3'))
    covered.observe(
      { tool: 'verify_finding', scriptRunId: 'repl-x-3' },
      JSON.stringify({ verified: false }),
    )
    assert.equal(covered.checkComplete(), null)
  })

  it('classifies role-premise hits from structured principal roles only — persona handles are never substring-matched', () => {
    const premises = [{ operationKey: 'POST /api/projects/{id}/archive', requiredRoles: ['admin'] }]
    const hit = (persona: string, id: string) =>
      JSON.stringify({
        tool: 'run_sandbox_script',
        exchanges: [
          {
            hostExchangeId: id,
            origin: A,
            method: 'POST',
            path: '/api/projects/3/archive',
            status: 200,
            persona,
          },
        ],
      })
    const kinds = (raw: string | null) =>
      (
        (JSON.parse(raw ?? '{}') as { verify?: { kind: string; exchangeIds: string[] }[] })
          .verify ?? []
      ).map(v => [v.kind, v.exchangeIds])
    const personas = guardPersonasFromPrincipals([
      {
        id: 'alice',
        tenantId: 't1',
        role: 'member',
        privilegeTier: 'low',
        authState: 'active',
        multiTenant: false,
      },
      {
        id: 'bob',
        tenantId: 't1',
        role: 'admin',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
      {
        id: 'carol',
        tenantId: 't1',
        role: 'owner',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
      // A handle that CONTAINS the premise role but declares a low-privilege role: must still be flagged.
      {
        id: 'admin_lookalike',
        tenantId: 't1',
        role: 'viewer',
        privilegeTier: 'low',
        authState: 'active',
        multiTenant: false,
      },
    ])
    const run = (persona: string, id: string) => {
      const g = createUnverifiedAnomalyGuard(premises, personas)
      g.observe({ tool: 'run_sandbox_script' }, hit(persona, id))
      return kinds(g.checkComplete())
    }
    assert.deepEqual(
      run('alice', 'a-1'),
      [['role_premise', ['a-1']]],
      'declared member -> low-privilege hit',
    )
    assert.deepEqual(
      run('bob', 'b-1'),
      [],
      'declared admin satisfies the premise without any handle text',
    )
    assert.deepEqual(
      run('carol', 'c-1'),
      [],
      'owner outranks admin via the structured privilege tier',
    )
    assert.deepEqual(
      run('admin_lookalike', 'l-1'),
      [['role_premise', ['l-1']]],
      'handle text never grants a role',
    )
    assert.deepEqual(
      run('ghost_admin', 'g-1'),
      [['role_premise', ['g-1']]],
      'undeclared persona fails closed',
    )
    const noMetadata = createUnverifiedAnomalyGuard(premises)
    noMetadata.observe({ tool: 'run_sandbox_script' }, hit('org_a_admin', 'n-1'))
    assert.deepEqual(
      kinds(noMetadata.checkComplete()),
      [['role_premise', ['n-1']]],
      'no metadata -> fail closed',
    )
  })
})

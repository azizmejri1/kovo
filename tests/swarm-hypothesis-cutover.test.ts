/**
 * Swarm hypothesis cutover (hermetic, <5s): the run session's ONE `SessionStaticSurface` drives the swarm.
 *
 * - Tier-0 `hyp/*` units are minted from the session's route-bound sink hypotheses (family x route cluster) and
 *   Tier-1 `proto/*` units from the protocol surface; repo-wide `wb-audit/*` wandering units no longer exist.
 * - Static `'use server'` exports no live Next-Action id paired with (`sourceOnly`) stay in the `ProtocolSurface`.
 * - Briefings are bounded by the context-window ceiling only (300 ops render in full, no 4K one-page cut).
 * - Hunters receive their unit's full sink dossier; workers have no per-worker turn cliff (480-turn runaway backstop).
 * - Live `run_sandbox_script` exchanges enrich the shared blackboard through the real engine seam.
 * - No pipeline flag rides along (`scripts/pipeline-flags-baseline.json` stays `[]`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/index.ts'
import {
  buildAppKnowledgeIndex,
  type AppKnowledgeStaticSurface,
} from '../src/server/engine/app-knowledge-index.ts'
import {
  buildExploreProtocolSurface,
  buildUnitSinkDossier,
} from '../src/server/engine/app-knowledge-unit-dossier.ts'
import { maybeRunV9Option7Engine } from '../src/server/engine/index.ts'
import {
  attachSessionStaticSurface,
  type InvestigatorAction,
  type Option7RunResult,
  type Option7TurnRequest,
} from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import type { SandboxReplPool } from '../src/server/engine/sandbox-repl.ts'
import {
  isHypothesisUnitModule,
  planSwarmWorkUnits,
  routeModuleOf,
  SwarmBlackboard,
} from '../src/server/engine/swarm-blackboard.ts'
import {
  runSwarm,
  SWARM_WORKER_RUNAWAY_TURN_BACKSTOP,
  type SwarmTranscriptSink,
} from '../src/server/engine/swarm-coordinator.ts'
import {
  swarmModuleSignals,
  type SwarmWorkerTurnDriver,
} from '../src/server/engine/swarm-worker.ts'
import { SWARM_WORK_CLASS_LEASES } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { SessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import type { ExploreRpcServer } from '../src/server/verify/rpc/explore-rpc.ts'
import { PIPELINE_FLAG_RE } from '../scripts/check-seam-reachability.ts'

const ORIGIN = 'http://127.0.0.1:4791'
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`,
  origin: ORIGIN,
  method,
  pathTemplate,
  authSchemes: ['cookie'],
  isMutation: method !== 'GET',
  isAuthInfra: false,
  authoritative: true,
})
const ROUTES = [
  route('POST', '/api/orders'),
  route('GET', '/api/orders/{id}'),
  route('POST', '/api/trpc/team.delete'),
  route('POST', '/graphql'),
]
const SDL = [{ type: 'Mutation' as const, field: 'renameProject', file: 'schema.graphql', line: 3 }]
const LIVE_ACTION = {
  origin: ORIGIN,
  actionId: 'abc123',
  exportName: 'saveOrder',
  pageRoute: '/orders',
}

const hypothesis = (over: Partial<CompiledSinkHypothesis>): CompiledSinkHypothesis => ({
  id: 'sink_x',
  family: 'orm_tenant_scope',
  kind: 'unscoped_orm_access',
  file: 'src/orders.ts',
  line: 12,
  entrypointFile: 'src/orders.ts',
  entrypointLine: 4,
  entrypointKind: 'http',
  operationKey: 'http:POST /api/orders',
  hops: 0,
  unboundParams: ['orderId'],
  codeSlice: 'return db.order.update({ where: { id: orderId }, data })',
  suggestedOracle: 'tenancy_canary',
  summary: 'ORM write keyed by a caller-controlled id without a tenant predicate',
  ...over,
})

const SINKS: readonly CompiledSinkHypothesis[] = [
  hypothesis({ id: 'sink_orm' }),
  hypothesis({
    id: 'sink_role',
    family: 'role_guard_tier',
    kind: 'weak_or_missing_role_guard',
    entrypointKind: 'server_action',
    operationKey: 'POST /orders#next-action:abc123',
    unboundParams: [],
    hops: 1,
  }),
  hypothesis({
    id: 'sink_ssrf',
    family: 'outbound_ssrf',
    kind: 'outbound_ssrf_sink',
    file: 'src/settings/actions.ts',
    line: 30,
    entrypointFile: 'src/settings/actions.ts',
    entrypointLine: 8,
    entrypointKind: 'server_action',
    operationKey: 'server_action:POST /settings#action:updateWebhook',
    unboundParams: ['url'],
    suggestedOracle: 'ssrf',
  }),
]

const SOURCE_ONLY = [
  {
    id: 'action-src:src/settings/actions.ts:8:updateWebhook',
    pathTemplate: '/settings',
    file: 'src/settings/actions.ts',
    line: 8,
    symbol: 'updateWebhook',
    summary:
      'server action updateWebhook on /settings (source only; live Next-Action id not harvested)',
  },
  {
    id: 'action-src:src/settings/actions.ts:20:deleteWorkspace',
    pathTemplate: '/settings',
    file: 'src/settings/actions.ts',
    line: 20,
    symbol: 'deleteWorkspace',
    summary:
      'server action deleteWorkspace on /settings (source only; live Next-Action id not harvested)',
  },
]

const IR: readonly RouteGuardIRRecord[] = [
  {
    opKey: 'trpc:MUTATION #trpc:project.archive',
    protocol: 'trpc',
    method: 'MUTATION',
    pathTemplate: '#trpc:project.archive',
    sourceFile: 'src/server/routers/project.ts',
    line: 5,
  } as unknown as RouteGuardIRRecord,
]

/** The session surface the index consumes: `SessionStaticSurface` must stay structurally assignable to it. */
const STATIC_SURFACE: AppKnowledgeStaticSurface = {
  routeIr: IR,
  sinkHypotheses: SINKS,
  serverActions: { sourceOnly: SOURCE_ONLY },
}
const sessionSurfaceCompat = (s: SessionStaticSurface): AppKnowledgeStaticSurface => s

const knowledge = () =>
  buildAppKnowledgeIndex({
    routes: ROUTES,
    sdlOperations: SDL,
    serverActions: [LIVE_ACTION],
    staticSurface: STATIC_SURFACE,
  })

const memorySink = (): SwarmTranscriptSink => {
  let n = 0
  return { recordTurn: () => void (n += 1), flush: async () => undefined, turnsWritten: () => n }
}
const userKickoff = (messages: readonly { role: string; content: unknown }[]): string =>
  String(messages.find(m => m.role === 'user')?.content ?? '')
const focusOf = (kickoff: string): string => /Focus: (\S+) on /.exec(kickoff)?.[1] ?? ''

describe('swarm hypothesis cutover', () => {
  it('mints Tier-0 hyp/* and Tier-1 proto/* units from the session static surface and zero wb-audit units', async () => {
    assert.equal(typeof sessionSurfaceCompat, 'function')
    const index = knowledge()
    const kickoffs: string[] = []
    const events: Array<{ kind: string; detail: Readonly<Record<string, unknown>> }> = []
    const driver: SwarmWorkerTurnDriver = async req => {
      if (req.role === 'hunter') kickoffs.push(userKickoff(req.messages))
      return { actions: [{ tool: 'complete' }] }
    }
    await runSwarm({
      runId: 'r-hyp-cutover',
      origins: [ORIGIN],
      routes: ROUTES,
      knowledge: index,
      driver,
      executeTool: async () => 'ok',
      transcript: memorySink(),
      hunterPoolMin: 1,
      hunterPoolMax: 1,
      onEvent: (kind, detail) => events.push({ kind, detail }),
    })
    const focuses = kickoffs.map(focusOf)
    assert.equal(focuses.filter(f => f.startsWith('wb-audit/')).length, 0)
    const hyp = focuses.filter(f => f.startsWith('hyp/'))
    const proto = focuses.filter(f => f.startsWith('proto/'))
    assert.ok(hyp.length > 0 && proto.length > 0, focuses.join(','))
    assert.ok(hyp.includes('hyp/orm_tenant_scope/api/orders'))
    assert.ok(
      proto.includes('proto/next-action') &&
        proto.includes('proto/trpc') &&
        proto.includes('proto/graphql'),
    )
    const scheduled = events.find(e => e.kind === 'swarm.hypothesis_units.scheduled')?.detail
    assert.ok(Number(scheduled?.units) > 0 && scheduled?.hypotheses === SINKS.length)
    assert.ok(
      Number(events.find(e => e.kind === 'swarm.protocol_units.scheduled')?.detail.units) > 0,
    )
    // Every hyp unit's hunter kickoff carries its full sink dossier (entrypoint, sink file:line, source slice).
    const ormKickoff = kickoffs.find(k => focusOf(k) === 'hyp/orm_tenant_scope/api/orders')!
    assert.match(ormKickoff, /Sink dossier for hyp\/orm_tenant_scope\/api\/orders/)
    assert.match(ormKickoff, /sink: src\/orders\.ts:12 hops=0 unbound=orderId/)
    assert.ok(ormKickoff.includes(SINKS[0]!.codeSlice))
    const injected = events.filter(e => e.kind === 'swarm.hunter.dossier_ops_injected')
    assert.ok(injected.length > 0 && injected.every(e => Number(e.detail.hypotheses) > 0))
  })

  it('keeps every static source-only Server Action in the ProtocolSurface and indexes sink hypotheses first', () => {
    const index = knowledge()
    const sourceOnly = index.surface.serverActions.filter(a => a.sourceOnly)
    assert.deepEqual(sourceOnly.map(a => a.exportName).sort(), ['deleteWorkspace', 'updateWebhook'])
    assert.equal(index.surface.serverActions.length, 3)
    // Risk ranking: the sink-bound source-only action outranks the unbound one.
    assert.equal(sourceOnly[0]!.exportName, 'updateWebhook')
    assert.equal(sourceOnly[0]!.sinkHypotheses, 1)
    assert.ok(index.stats.staticActionsCount >= SOURCE_ONLY.length)
    assert.equal(index.stats.byKind.sink_hypothesis, SINKS.length)
    assert.equal(index.entries[0]!.kind, 'sink_hypothesis')
    assert.match(index.turnOneBriefing, /^# Turn-1[^\n]*\n## Route-bound sink hypotheses/)
    assert.ok(index.turnOneBriefing.includes('export=deleteWorkspace [source only'))
    // The REPL catalog lists only invocable (live-id) actions plus static IR tRPC procedures.
    const explore = buildExploreProtocolSurface({
      routes: ROUTES,
      serverActions: [LIVE_ACTION],
      sdlOperations: SDL,
      staticSurface: STATIC_SURFACE,
    })
    assert.deepEqual(
      explore.serverActions?.map(a => a.actionId),
      ['abc123'],
    )
    assert.ok(
      explore.trpcProcedures?.some(p => p.procedure === 'project.archive' && p.kind === 'mutation'),
    )
    assert.ok(explore.graphqlOperations?.some(o => o.field === 'renameProject'))
  })

  it('mints unguarded static REST mutations + CWE-306 leads ahead of the bulk ORM hyp units', () => {
    const http = (
      method: string,
      path: string,
      guardChain: readonly string[],
    ): RouteGuardIRRecord => ({
      opKey: `http:${method} ${path}`,
      protocol: 'http',
      framework: 'hono',
      method,
      pathTemplate: path,
      sourceFile: 'server/uploads.ts',
      line: 4,
      mountChain: [],
      guardChain,
      paramSlots: [],
      provenance: 'proven',
      confidence: 0.9,
    })
    const ir = [
      ...IR,
      http('POST', '/api/uploads/pdf', []),
      http('POST', '/api/admin/purge', ['requireAdmin']),
      http('POST', '/api/auth/login', []),
      http('GET', '/api/uploads/list', []),
    ]
    const bulk = Array.from({ length: 50 }, (_, i) =>
      hypothesis({
        id: `orm_${i}`,
        operationKey: `http:GET /api/res${i}/{id}`,
        unboundParams: ['id', 'teamId'],
      }),
    )
    const auth = hypothesis({
      id: 'sink_auth',
      family: 'authentication',
      kind: 'missing_authentication',
      operationKey: 'http:POST /api/uploads/pdf',
      unboundParams: [],
      suggestedOracle: 'missing_authentication',
    })
    const index = buildAppKnowledgeIndex({
      routes: ROUTES,
      staticSurface: { ...STATIC_SURFACE, routeIr: ir, sinkHypotheses: [...bulk, ...SINKS, auth] },
    })
    const signals = swarmModuleSignals(index)
    const mutations = signals.filter(s => s.label.startsWith('unguarded static mutation'))
    assert.deepEqual(
      mutations.map(s => [s.pathTemplate, s.tier, s.staticOp]),
      [
        ['POST /api/uploads/pdf', 1, true],
        ['POST /api/auth/login', 1, true],
      ],
      'guarded and read routes mint no static mutation signal; path words never suppress one',
    )
    assert.ok(signals.some(s => s.tier === 0 && s.pathTemplate === 'http:POST /api/uploads/pdf'))
    const units = planSwarmWorkUnits([ORIGIN], ROUTES, signals, {
      hypotheses: index.surface.sinkHypotheses,
    })
    assert.ok(
      units.some(u => u.module === routeModuleOf('/api/uploads/pdf')),
      'the static op mints a unit',
    )
    const hyp = units.filter(u => isHypothesisUnitModule(u.module)).map(u => u.module)
    const authAt = hyp.indexOf('hyp/authentication/api/uploads/pdf')
    const ormAt = hyp.flatMap((m, i) => (m.startsWith('hyp/orm_tenant_scope/') ? [i] : []))
    assert.ok(authAt >= 0 && ormAt.length === 51, hyp.join(','))
    // Rarest-family-first: the single CWE-306 unit runs in the first wave, before every bulk ORM unit.
    assert.ok(authAt < ormAt[0]!, 'the CWE-306 unit precedes every bulk ORM unit')
    const kinds = index.surface.sinkHypotheses.map(h => h.kind)
    assert.ok(kinds.indexOf('missing_authentication') < kinds.indexOf('unscoped_orm_access'))
    // White-box planning off (a seed-only ablation omits `hypotheses`): source-derived signals mint nothing.
    const seedOnly = planSwarmWorkUnits([ORIGIN], ROUTES, signals)
    assert.ok(
      !seedOnly.some(u => u.module === routeModuleOf('/api/uploads/pdf')),
      'no white-box unit leaks',
    )
  })

  it('preserves >4,000-char briefings (300 ops) without a one-page truncation', () => {
    const routes = Array.from({ length: 300 }, (_, i) =>
      route('POST', `/api/trpc/resource${i}.update`),
    )
    const index = buildAppKnowledgeIndex({ routes })
    assert.ok(
      index.turnOneBriefing.length > 4_000,
      `briefing ${index.turnOneBriefing.length} chars`,
    )
    assert.equal(index.briefingStats.listed.trpc_procedures, 300)
    assert.equal(index.briefingStats.charBudgetHit, false)
    assert.ok(Object.values(index.briefingStats.truncated).every(n => n === 0))
    assert.doesNotMatch(index.architectureMap, /map truncated/)
    const dossier = buildUnitSinkDossier(
      {
        surface: {
          ...index.surface,
          sinkHypotheses: Array.from({ length: 300 }, (_, i) => hypothesis({ id: `s${i}` })),
        },
      },
      { module: 'hyp/orm_tenant_scope/api/orders' },
    )
    assert.equal(dossier.total, 300)
    assert.ok(dossier.text.length > 4_000 && dossier.listed + dossier.truncated === 300)
  })

  it('workers run under a finite work-class lease (the 480-turn backstop stays behind it), never an open-ended loop', async () => {
    assert.equal(SWARM_WORKER_RUNAWAY_TURN_BACKSTOP, 480)
    const driver: SwarmWorkerTurnDriver = async req =>
      req.turn < 60
        ? { actions: [{ tool: 'http_send', path: `/t${req.turn}` }] }
        : { actions: [{ tool: 'complete' }] }
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const result = await runSwarm({
      runId: 'r-finite-lease',
      origins: [],
      routes: [],
      knowledge: buildAppKnowledgeIndex({ routes: [] }),
      driver,
      executeTool: async () => 'ok',
      transcript: memorySink(),
      maxTotalTurns: 1_000,
      onEvent: (kind, detail) => void events.push([kind, detail]),
    })
    const scout = result.workers.find(w => w.role === 'scout')!
    assert.equal(scout.stopReason, 'max_turns')
    assert.equal(scout.leaseYield, 'lease_exhausted')
    assert.equal(scout.turnsUsed, SWARM_WORK_CLASS_LEASES.scout)
    const yielded = events.find(([k]) => k === 'swarm.worker.lease_yielded')?.[1]
    assert.equal(yielded?.workClass, 'scout')
    assert.equal(yielded?.reason, 'lease_exhausted')
  })

  it('live run_sandbox_script exchanges enrich the shared blackboard through the engine seam', async () => {
    const runId = 'run_hyp_cutover_repl'
    const factLog = new HostFactLog()
    const exchange = {
      hostExchangeId: 'ex_repl_1',
      op: 'ctx.http',
      origin: ORIGIN,
      method: 'POST',
      path: '/api/orders',
      status: 200,
      persona: null,
      arm: null,
      headers: {},
      bodyPreview: '',
    }
    const server = {
      exchangeCursor: 0,
      nonce: 'nonce',
      drainPending: async () => undefined,
      redactForCaller: (s: string) => s,
      exchangesSince: () => [exchange],
    } as unknown as ExploreRpcServer
    const session = {
      verifyScript: async () => {
        factLog.recordExchange({
          exchangeId: 'ex_repl_1',
          method: 'POST',
          origin: ORIGIN,
          pathAndQuery: '/api/orders?draft=1',
          status: 200,
          op: 'ctx.http',
        })
        return {
          runtime: 'ts',
          exitCode: 0,
          result: { ok: true, value: 1 },
          stdout: '',
          stderr: '',
          durationMs: 1,
          timedOut: false,
        }
      },
    }
    const pool = {
      options: {},
      acquire: async () => ({ server, session, release: async () => undefined }),
      stats: () => ({ live: 1, idle: 0, waiting: 0, created: 1 }),
      close: async () => undefined,
    } as unknown as SandboxReplPool
    const principals: readonly GridPrincipal[] = [
      {
        id: 'org_a_owner',
        tenantId: 'org-a',
        role: 'owner',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
    ]
    const swarmEvents: Array<{ kind: string; detail?: Record<string, unknown> }> = []
    let result: Option7RunResult | null = null
    let replCalls = 0
    // The live seam attaches the session surface to the run's fact log (the object that flows seam -> engine deps).
    attachSessionStaticSurface(factLog, STATIC_SURFACE)
    {
      const ok = await maybeRunV9Option7Engine(
        {
          hostRolePremises: [],
          storage: {
            event: () => undefined,
            listEndpoints: () => [],
            run: id => ({ id, approvedPersonaIds: [] }),
          },
          v9RepoDir: null,
          routes: ROUTES,
          principals,
          allowedOrigins: [ORIGIN],
          runtimeServerActions: [LIVE_ACTION],
          maxTurnsPerBranch: 2,
          swarmRuntime: { factLog, sandboxReplPool: pool },
          onEvent: (kind, _m, detail) => swarmEvents.push({ kind, ...(detail ? { detail } : {}) }),
          onComplete: r => {
            result = r
          },
          v9Transport: async () => ({ status: 200, exchangeId: 'ex_t', bodyText: '{}' }),
          v9TurnDriver: async (req: Option7TurnRequest) => {
            const scout = userKickoff(req.messages).includes('(scout) ---')
            if (scout && req.turn === 1 && replCalls++ === 0)
              return [
                {
                  tool: 'run_sandbox_script',
                  code: 'async ctx => 1',
                  callId: 'c1',
                } as unknown as InvestigatorAction,
              ]
            return [{ tool: 'complete', summary: 'done' } as unknown as InvestigatorAction]
          },
        },
        { id: runId },
      )
      assert.equal(ok, true)
    }
    const built = swarmEvents.find(e => e.kind === 'swarm.knowledge_index.built')?.detail
    assert.equal(built?.sessionStaticSurface, true)
    assert.ok(Number(built?.staticActionsCount) >= SOURCE_ONLY.length)
    assert.equal((built?.byKind as Record<string, number>).sink_hypothesis, SINKS.length)
    assert.ok(
      Number(swarmEvents.find(e => e.kind === 'swarm.hypothesis_units.scheduled')?.detail?.units) >
        0,
    )
    const repl = swarmEvents.find(e => e.kind === 'swarm.repl.blackboard_observations')?.detail
    assert.ok(Number(repl?.observations) > 0, 'REPL exchanges were shared with peer hunters')
    assert.ok((result as Option7RunResult | null)!.swarm.blackboard.observations > 0)
    // The blackboard primitive the engine feeds: `repl` observations are counted by source.
    const bb = new SwarmBlackboard()
    bb.ingestObservation({
      source: 'repl',
      origin: ORIGIN,
      method: 'POST',
      pathTemplate: '/api/orders',
      status: 200,
    })
    assert.equal(bb.observationCount('repl'), 1)
  })

  it('rides no pipeline flag (baseline stays []) and the cutover files mint no KOVO_ pipeline toggle', () => {
    const baseline = JSON.parse(readFileSync('scripts/pipeline-flags-baseline.json', 'utf8')) as {
      pipelineFlags: string[]
    }
    assert.deepEqual(baseline.pipelineFlags, [])
    for (const file of [
      'src/server/engine/app-knowledge-index.ts',
      'src/server/engine/swarm-blackboard.ts',
      'src/server/engine/swarm-coordinator.ts',
      'src/server/engine/swarm-worker.ts',
      'src/server/engine/option7-coordinator.ts',
      'src/server/engine/live-adapters.ts',
    ]) {
      const tokens = readFileSync(file, 'utf8').match(/KOVO_[A-Z0-9_]+/g) ?? []
      assert.deepEqual(
        tokens.filter(t => PIPELINE_FLAG_RE.test(t)),
        [],
        file,
      )
    }
  })
})

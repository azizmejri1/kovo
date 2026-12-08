/**
 * Code-Auditor CAM primitives: tiered mission planning, kickoff budget, elastic mission scheduling, two-gate
 * blueprint admission (deterministic Gate A + 1-turn skeptic Gate B), on-demand `Next-Action` pairing, and Tier-D
 * variant-sweep minting. Structural fixtures only (no app-specific names).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import {
  parseRelationLensId,
  RELATION_LENS_IDS,
  renderRelationLenses,
} from '../src/server/engine/code-auditor-lenses.ts'
import {
  CODE_AUDITOR_MISSION_BOUNDS,
  CODE_AUDITOR_MISSION_SYSTEM_PREFIX,
  planCodeAuditorMissions,
  renderMissionKickoff,
  type CamRouteRecord,
  type CamStaticSurface,
} from '../src/server/engine/code-auditor-missions.ts'
import {
  auditorMissionsIncompleteEvent,
  blueprintWatermarks,
  ElasticMissionScheduler,
  missionCoverageMet,
  missionUsdCap,
  missionWorkerCap,
  type MissionRunOutcome,
} from '../src/server/engine/code-auditor-scheduler.ts'
import {
  admitBlueprintGateA,
  BlueprintGateLedger,
  type BlueprintCandidate,
  type BlueprintGateAState,
} from '../src/server/engine/swarm-blueprint-gate.ts'
import { runFlashSkeptic, type SkepticLlmPort } from '../src/server/engine/code-auditor-skeptic.ts'
import {
  newPairChunkCache,
  pairNextActionOnDemand,
} from '../src/server/engine/next-action-on-demand.ts'
import { mintVariantSweepMission } from '../src/server/engine/code-auditor-variant-mission.ts'
import { resolveCodeAuditorTurnCeiling } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { resolveSwarmGlobalTurnCeiling } from '../src/server/engine/option7-coordinator.ts'
import {
  CAM_GRAPHQL_DI_OPS_PER_MISSION,
  CAM_SKEPTIC_BUDGET_BYTES,
  CODE_AUDITOR_POOL_BOUNDS,
  NEXT_ACTION_ON_DEMAND_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import {
  RECIPE_REJECTED_PRE_GATE,
  serveEmitBlueprint,
  type BlueprintAdmission,
} from '../src/server/engine/code-auditor-emit.ts'
import {
  KICKOFF_CONTEXT_PACKED,
  renderCamKickoff,
  type CamRunState,
} from '../src/server/engine/code-auditor-cam.ts'
import type { CamVerificationRecipeV1 } from '../src/server/engine/code-auditor-recipe.ts'
import type { AppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import {
  SwarmBlackboard,
  type SwarmExploitBlueprint,
} from '../src/server/engine/swarm-blackboard.ts'
import type { CodeCallSite } from '../src/server/discovery/graph/code-graph-port.ts'

const route = (
  file: string,
  method: string,
  path: string,
  line = 10,
  extra: Partial<CamRouteRecord> = {},
) => ({
  opKey: `http:${method} ${path}`,
  protocol: 'http' as const,
  method,
  pathTemplate: path,
  sourceFile: file,
  line,
  ...extra,
})

/** Monorepo with ONLY `apps/` + `packages/` roots: 6 backend modules x 5 ops, plus a tRPC package. */
function monorepoSurface(): CamStaticSurface {
  const routeIr: CamRouteRecord[] = []
  const guard = [{ label: 'requireAuth', file: 'packages/core/src/auth/verify.ts', line: 4 }]
  for (const mod of ['alpha', 'beta', 'gamma', 'delta', 'epsilon', 'zeta']) {
    for (const [i, method] of ['GET', 'POST', 'PATCH', 'DELETE', 'GET'].entries()) {
      routeIr.push(
        route(
          `apps/api/src/modules/${mod}/${mod}.controller.ts`,
          method,
          `/api/${mod}/${i}`,
          10 + i,
          {
            guardOrigins: guard,
          },
        ),
      )
    }
  }
  for (const proc of ['list', 'create', 'remove']) {
    routeIr.push({
      opKey: `trpc:${proc === 'list' ? 'QUERY' : 'MUTATION'} #trpc:items.${proc}`,
      protocol: 'trpc',
      method: proc === 'list' ? 'QUERY' : 'MUTATION',
      pathTemplate: `#trpc:items.${proc}`,
      sourceFile: 'packages/rpc/src/routers/items.ts',
      line: 3,
      guardOrigins: [{ label: 'scopedProcedure', file: 'packages/rpc/src/trpc.ts', line: 9 }],
    })
  }
  return {
    routeIr,
    sinkHypotheses: [
      {
        id: 'h1',
        family: 'orm_tenant_scope',
        kind: 'unscoped_orm_access',
        file: 'apps/api/src/modules/alpha/alpha.repo.ts',
        line: 40,
        operationKey: 'POST /api/alpha/1',
      },
    ],
  }
}

describe('code-auditor relation lenses', () => {
  it('renders Lens 0 (sibling guard diff) plus the 6 structural lenses in stable order', () => {
    assert.equal(RELATION_LENS_IDS.length, 7)
    const all = renderRelationLenses()
    assert.ok(all.indexOf('Lens 0 [sibling_guard_diff]') < all.indexOf('Lens 6 [credential_scope]'))
    const subset = renderRelationLenses(['credential_scope', 'predicate_disjunction'])
    assert.ok(subset.indexOf('predicate_disjunction') < subset.indexOf('credential_scope'))
    assert.ok(!subset.includes('privilege_ceiling'))
    assert.equal(parseRelationLensId('lens 4'), 'global_identifier_write')
    assert.equal(parseRelationLensId('STEP_UP_ABSENT'), 'step_up_absent')
    assert.equal(parseRelationLensId('lens 9'), undefined)
  })
})

describe('code-auditor mission planner', () => {
  it('splits a monorepo with only apps/ + packages/ into >= 8 tiered sub-module missions', () => {
    const plan = planCodeAuditorMissions(
      {
        entries: [
          {
            id: 'rp1',
            kind: 'role_premise',
            file: 'apps/api/src/modules/beta/beta.controller.ts',
            line: 11,
            summary: 'x',
          },
          { id: 'live', kind: 'live_route', summary: 'ignored' },
        ],
        advisoryLeads: [
          {
            id: 'gl1',
            kind: 'privilege_lattice_amplification',
            file: 'apps/api/src/modules/zeta/z.ts',
            line: 3,
          },
        ],
      },
      monorepoSurface(),
    )
    assert.ok(plan.missions.length >= 8, `missions=${plan.missions.length}`)
    assert.equal(plan.operations, 33)
    assert.ok(plan.byTier.A >= 1 && plan.byTier.B >= 2 && plan.byTier.C >= 4)
    // Tier order: A before B before C.
    const tiers = plan.missions.map(m => m.tier).join('')
    assert.match(tiers, /^A+B+C+$/)
    for (const m of plan.missions) {
      assert.ok(m.targets.length <= CODE_AUDITOR_MISSION_BOUNDS.opsPerMission, m.id)
      if (m.tier === 'A')
        assert.ok(m.files.length <= CODE_AUDITOR_MISSION_BOUNDS.filesPerTrustMission)
    }
    const tierC = plan.missions.filter(m => m.tier === 'C')
    // Cohorts are sub-modules (boilerplate `apps/api/src/modules` stripped to the branching level).
    assert.ok(tierC.some(m => m.cohort.includes('alpha')))
    assert.ok(
      tierC.every(m => !m.cohort.includes('/src/modules/') || m.cohort.startsWith('ops/apps/api')),
    )
    // Every operation is covered once; mutations and reads both, mutations first within a mission.
    const opTargets = tierC.flatMap(m => m.targets)
    assert.equal(new Set(opTargets.map(t => t.key)).size, 33)
    assert.ok(
      opTargets.some(t => t.mutating === false) && opTargets.some(t => t.transport === 'trpc'),
    )
    for (const m of tierC) {
      const firstRead = m.targets.findIndex(t => !t.mutating)
      assert.ok(firstRead < 0 || m.targets.slice(firstRead).every(t => !t.mutating))
    }
  })

  it('renders cross-file cohort lead evidence into the Tier B kickoff', () => {
    const plan = planCodeAuditorMissions(
      {
        entries: [],
        advisoryLeads: [
          {
            id: 'c1',
            kind: 'cohort_guard_divergence',
            file: 'src/p/activity.resolver.ts',
            line: 5,
            operationHint: 'timeline',
            cohort: {
              cohort: 'read|graphql|project',
              guardedSiblings: ['project'],
              summary: 'timeline enforces none while 1/1 cohort sibling(s) enforce a guard',
              nextActionId: 'act1',
            },
          },
        ],
      },
      { routeIr: [], sinkHypotheses: [] },
    )
    const authz = plan.missions.find(m => m.tier === 'B')
    assert.ok(authz)
    const { kickoff } = renderMissionKickoff(authz, [], [])
    for (const part of [
      'cohort_guard_divergence timeline',
      'read|graphql|project',
      'guarded siblings: project',
    ])
      assert.ok(kickoff.includes(part), part)
    assert.ok(kickoff.includes('next-action: act1'))
  })

  it('splits a 400-route backend into 15-40 crisp cohorts', () => {
    const routeIr: CamRouteRecord[] = []
    for (let m = 0; m < 25; m += 1) {
      for (let i = 0; i < 16; i += 1) {
        routeIr.push(
          route(
            `apps/server/src/domains/mod${m}/handlers.ts`,
            i % 3 ? 'POST' : 'GET',
            `/m${m}/${i}`,
          ),
        )
      }
    }
    const plan = planCodeAuditorMissions({ entries: [] }, { routeIr, sinkHypotheses: [] })
    assert.ok(plan.byTier.C >= 15 && plan.byTier.C <= 40, `tierC=${plan.byTier.C}`)
  })

  it('keeps every kickoff <= 12 KB and the system prefix frozen across missions', () => {
    const plan = planCodeAuditorMissions({ entries: [] }, monorepoSurface())
    const contracts = Array.from({ length: 400 }, (_, i) => ({
      guardSymbol: `guard${i}`,
      file: 'packages/core/src/auth/verify.ts',
      line: i + 1,
      summary: 'checks a signed bearer and the caller scope '.repeat(4),
    }))
    const refuted = [
      {
        sinkFile: 'apps/api/src/modules/alpha/alpha.controller.ts',
        vulnClass: 'idor',
        reason: 'scoped',
      },
    ]
    const kickoffs = plan.missions.map(m => renderMissionKickoff(m, contracts, refuted))
    for (const k of kickoffs) {
      assert.ok(k.bytes <= CODE_AUDITOR_POOL_BOUNDS.kickoffBytes, `bytes=${k.bytes}`)
      assert.equal(k.systemPrefix, CODE_AUDITOR_MISSION_SYSTEM_PREFIX)
    }
    const trust = kickoffs[plan.missions.findIndex(m => m.tier === 'A')]!
    assert.ok(trust.omitted > 0 && trust.kickoff.includes('omitted for the kickoff budget'))
    const alpha = plan.missions.findIndex(
      m => m.tier === 'C' && m.files.some(f => f.includes('alpha')),
    )
    assert.ok(kickoffs[alpha]!.kickoff.includes('Refuted live'))
    // No global surface duplication: a mission never lists another cohort's operations.
    const other = plan.missions.find(
      m => m.tier === 'C' && !m.files.some(f => f.includes('alpha')),
    )!
    assert.ok(!renderMissionKickoff(other, [], refuted).kickoff.includes('/api/alpha/'))
  })
})

const outcome = (costUsd: number, checked = 4): MissionRunOutcome => ({
  assignedTargets: 4,
  checkedTargets: checked,
  turnsUsed: 6,
  costUsd,
})

describe('elastic mission scheduler', () => {
  it('derives watermarks, worker caps, USD caps and the coverage gate', () => {
    assert.deepEqual(blueprintWatermarks(4), { high: 16, low: 8 })
    assert.deepEqual(blueprintWatermarks(12), { high: 24, low: 12 })
    assert.equal(missionUsdCap(8), 3.2)
    assert.equal(missionUsdCap(10), 4)
    assert.equal(missionWorkerCap(undefined), 2)
    assert.equal(missionWorkerCap(10), 3)
    assert.equal(missionWorkerCap(100), 8)
    assert.equal(missionCoverageMet({ assignedTargets: 4, checkedTargets: 3, turnsUsed: 2 }), true)
    assert.equal(missionCoverageMet({ assignedTargets: 4, checkedTargets: 2, turnsUsed: 2 }), false)
    assert.equal(missionCoverageMet({ assignedTargets: 4, checkedTargets: 0, turnsUsed: 24 }), true)
  })

  it('pauses on the HIGH watermark, resumes at LOW, and respects <= 30% of governor permits', async () => {
    const plan = planCodeAuditorMissions({ entries: [] }, monorepoSurface())
    let depth = 20
    let running = 0
    let peak = 0
    const events: string[] = []
    const scheduler = new ElasticMissionScheduler({
      missions: plan.missions,
      governor: { snapshot: () => ({ limit: 10 }) },
      runBudgetUsd: 100,
      poolCap: 4,
      blueprintQueueDepth: () => depth,
      onEvent: e => events.push(e.kind),
      runMission: async () => {
        running += 1
        peak = Math.max(peak, running)
        await new Promise(r => setTimeout(r, 2))
        running -= 1
        return outcome(0.01)
      },
    })
    const done = scheduler.run()
    await new Promise(r => setTimeout(r, 10))
    assert.equal(peak, 0, 'no lease above the HIGH watermark')
    depth = 12
    scheduler.poke()
    await new Promise(r => setTimeout(r, 5))
    assert.equal(peak, 0, 'still paused between LOW and HIGH (hysteresis)')
    depth = 8
    scheduler.poke()
    const result = await done
    assert.equal(result.completed.length, plan.missions.length)
    assert.ok(peak <= 3 && result.maxConcurrent <= 3, `peak=${peak}`)
    assert.deepEqual(events.slice(0, 2), ['paused', 'resumed'])
  })

  it('stops leasing at 40% of the run USD budget and reports auditor_missions_incomplete', async () => {
    const plan = planCodeAuditorMissions({ entries: [] }, monorepoSurface())
    const scheduler = new ElasticMissionScheduler({
      missions: plan.missions,
      runBudgetUsd: 8,
      poolCap: 2,
      blueprintQueueDepth: () => 0,
      runMission: async () => outcome(1.5),
    })
    const result = await scheduler.run()
    assert.equal(result.stoppedBy, 'usd')
    assert.ok(result.spentUsd <= 3.2 + 1.5, `spent=${result.spentUsd}`)
    assert.ok(result.completed.length < plan.missions.length)
    const ev = auditorMissionsIncompleteEvent(result)
    assert.equal(ev?.kind, 'auditor.missions_incomplete')
    assert.equal(ev?.detail.reason, 'auditor_missions_incomplete')
    assert.equal(ev?.detail.missions, plan.missions.length - result.completed.length)
  })

  it('sizes the coordinator CAM turn share from the same short window as the turn driver', () => {
    const startedAt = 1_000_000
    const deadline = startedAt + 120_000
    const driver = resolveSwarmGlobalTurnCeiling({
      maxDurationMs: 120_000,
      deadlineMs: deadline,
      nowMs: startedAt + 30_000,
      budgetUsd: 8,
    })
    assert.equal(driver.maxTurns, 480)
    const coordinator = resolveSwarmGlobalTurnCeiling({
      maxDurationMs: deadline - startedAt,
      deadlineMs: deadline,
      nowMs: startedAt,
      budgetUsd: 8,
    })
    assert.equal(coordinator.maxTurns, driver.maxTurns)
    assert.equal(
      resolveCodeAuditorTurnCeiling(coordinator.maxTurns),
      192,
      'missionTurnCap <= 40% of 480',
    )
  })

  it('caps mission turns at 40% of the run turn budget at $0/turn, leaving >= 60% for hunters', async () => {
    assert.equal(resolveCodeAuditorTurnCeiling(480), 192)
    assert.equal(resolveCodeAuditorTurnCeiling(30), 24, 'floored at one full mission')
    assert.equal(resolveCodeAuditorTurnCeiling(10), 10, 'never above the run budget')
    assert.equal(resolveCodeAuditorTurnCeiling(undefined), Number.POSITIVE_INFINITY)
    const base = planCodeAuditorMissions({ entries: [] }, monorepoSurface()).missions[0]!
    const missions = Array.from({ length: 120 }, (_, i) => ({ ...base, id: `${base.id}#${i}` }))
    let running = 0
    let peak = 0
    let spent = 0
    const scheduler = new ElasticMissionScheduler({
      missions,
      governor: { snapshot: () => ({ limit: 100 }) },
      runBudgetUsd: 8,
      maxTotalTurns: 480,
      poolCap: 8,
      blueprintQueueDepth: () => 0,
      runMission: async m => {
        running += 1
        peak = Math.max(peak, running)
        await new Promise(r => setTimeout(r, 1))
        running -= 1
        if (m.id.endsWith('#0')) throw new Error('worker crashed') // unknown turns: counted as the worst case
        spent += 24
        return { assignedTargets: 4, checkedTargets: 0, turnsUsed: 24, costUsd: 0 }
      },
    })
    const result = await scheduler.run()
    assert.equal(result.stoppedBy, 'turn_budget')
    assert.ok(
      result.turnsUsed <= 192 && spent + 24 <= result.turnsUsed,
      `turns=${result.turnsUsed}`,
    )
    assert.ok(result.incomplete.some(m => m.id.endsWith('#0')))
    assert.ok(480 - result.turnsUsed >= 288, '>= 60% of the run turn budget untouched')
    assert.ok(peak > 1, 'missions still run concurrently under the turn cap')
    assert.equal(result.spentUsd, 0)
    const ev = auditorMissionsIncompleteEvent(result)
    assert.equal(ev?.detail.cutoff, 'turn_budget')
    assert.equal(ev?.detail.missions, missions.length - result.completed.length)
  })

  it('re-queues a mission once below the coverage gate and winds down cleanly on stop()', async () => {
    const plan = planCodeAuditorMissions({ entries: [] }, monorepoSurface())
    const attempts = new Map<string, number>()
    let scheduler!: ElasticMissionScheduler
    scheduler = new ElasticMissionScheduler({
      missions: plan.missions.slice(0, 3),
      runBudgetUsd: 100,
      poolCap: 2,
      blueprintQueueDepth: () => 0,
      runMission: async (m, attempt) => {
        attempts.set(m.id, attempt)
        if (m.id === plan.missions[2]!.id) scheduler.stop()
        return outcome(0, m.id === plan.missions[0]!.id ? 1 : 4)
      },
    })
    const result = await scheduler.run()
    assert.equal(result.stoppedBy, 'stop')
    assert.ok(result.incomplete.some(m => m.id === plan.missions[0]!.id))
    assert.equal(
      auditorMissionsIncompleteEvent(result),
      undefined,
      'a manual stop is not a budget cutoff',
    )
  })
})

describe('mission worker failures are never silent', () => {
  it('a failing mission carries its error on requeued / incomplete and on the leftover', async () => {
    const plan = planCodeAuditorMissions({ entries: [] }, monorepoSurface())
    const events: Array<Record<string, unknown>> = []
    const scheduler = new ElasticMissionScheduler({
      missions: plan.missions.slice(0, 1),
      runBudgetUsd: 100,
      poolCap: 2,
      blueprintQueueDepth: () => 0,
      onEvent: e => void events.push({ ...e }),
      runMission: async () => {
        throw new Error('worker transport reset')
      },
    })
    const result = await scheduler.run()
    const requeued = events.find(e => e.kind === 'requeued')
    const incomplete = events.find(e => e.kind === 'incomplete')
    assert.equal(requeued?.error, 'worker transport reset')
    assert.deepEqual([incomplete?.reason, incomplete?.error], ['error', 'worker transport reset'])
    assert.equal(result.incomplete[0]?.error, 'worker transport reset')
  })
})

describe('two-gate blueprint admission', () => {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-cam-gate-'))
  after(() => rmSync(repoDir, { recursive: true, force: true }))
  const write = (rel: string, body: string) => {
    mkdirSync(dirname(join(repoDir, rel)), { recursive: true })
    writeFileSync(join(repoDir, rel), body)
  }
  write(
    'src/items/handler.ts',
    [
      'export async function update(req) {',
      '  const item = await db.find(req.params.id)',
      '  await item.save(req.body)',
      '}',
    ].join('\n'),
  )
  write(
    'src/mw/check.ts',
    ['export function check(req) {', '  if (!req.user) throw new Error("401")', '}'].join('\n'),
  )

  const candidate = (extra: Partial<BlueprintCandidate> = {}): BlueprintCandidate => ({
    vulnClass: 'idor',
    origin: 'http://app.test',
    method: 'patch',
    endpoint: '/items/:id',
    sinkFile: 'src/items/handler.ts',
    sinkLine: 3,
    emittedBy: 'mission:C/ops/items',
    ...extra,
  })
  const state = (extra: Partial<BlueprintGateAState> = {}): BlueprintGateAState => ({
    repoDir,
    readFiles: new Set(['src/items/handler.ts']),
    fileLineCounts: new Map([['src/items/handler.ts', 4]]),
    ledger: new BlueprintGateLedger(),
    ...extra,
  })

  it('Gate A rejects unread, escaping, out-of-bounds and dead-module sinks', () => {
    const unread = admitBlueprintGateA(candidate({ sinkFile: 'src/mw/check.ts' }), state())
    assert.equal(!unread.admitted && unread.reason, 'UNREAD_SINK_FILE')
    const escape = admitBlueprintGateA(candidate({ sinkFile: '../outside.ts' }), state())
    assert.equal(!escape.admitted && escape.reason, 'SINK_OUTSIDE_REPO')
    const bounds = admitBlueprintGateA(candidate({ sinkLine: 99 }), state())
    assert.equal(!bounds.admitted && bounds.reason, 'SINK_LINE_OUT_OF_BOUNDS')
    const dead = admitBlueprintGateA(candidate(), state({ isDeadEndpoint: () => true }))
    assert.equal(!dead.admitted && dead.reason, 'DEAD_MODULE')
  })

  it('Gate A normalizes the sink path and saturates at 3 unconfirmed blueprints per root cause', () => {
    const s = state()
    const first = admitBlueprintGateA(candidate({ sinkFile: './src/items/handler.ts' }), s)
    assert.ok(first.admitted)
    assert.equal(first.admitted && first.blueprint.sinkFile, 'src/items/handler.ts')
    assert.ok(admitBlueprintGateA(candidate({ endpoint: '/items/:id/a' }), s).admitted)
    assert.ok(admitBlueprintGateA(candidate({ endpoint: '/items/:id/b' }), s).admitted)
    const fourth = admitBlueprintGateA(candidate({ endpoint: '/items/:id/c' }), s)
    assert.equal(!fourth.admitted && fourth.reason, 'ROOT_CAUSE_SATURATED')
    if (first.admitted) s.ledger.noteResolved(first.rootCauseKey)
    assert.ok(admitBlueprintGateA(candidate({ endpoint: '/items/:id/c' }), s).admitted)
  })

  it('Gate A damps a refuted root cause unless a new guardFile or evidenceKind is cited', () => {
    const ledger = new BlueprintGateLedger([
      {
        sinkFile: 'src/items/handler.ts',
        vulnClass: 'IDOR',
        guardFile: 'src/mw/check.ts',
        evidenceKind: 'diff',
      },
    ])
    const damped = admitBlueprintGateA(
      candidate({ guardFile: 'src/mw/check.ts' }),
      state({ ledger }),
    )
    assert.equal(!damped.admitted && damped.reason, 'ROOT_CAUSE_REFUTED')
    assert.ok(
      admitBlueprintGateA(candidate({ guardFile: 'src/mw/other.ts' }), state({ ledger })).admitted,
    )
    assert.ok(
      admitBlueprintGateA(candidate({ evidenceKind: 'readback' }), state({ ledger })).admitted,
    )
  })

  const claim = {
    vulnClass: 'idor',
    sinkFile: 'src/items/handler.ts',
    sinkLine: 3,
    traceChain: [{ file: 'src/items/handler.ts', line: 2 }],
    guardChain: [{ file: 'src/mw/check.ts', line: 2 }],
    guardGapKind: 'missing_ownership_check',
    dominatingPredicateKind: 'ownership_check',
  } as const
  const llm = (answer: string | Error, seen: string[] = []): SkepticLlmPort => ({
    complete: async req => {
      seen.push(req.user)
      if (answer instanceof Error) throw answer
      return { text: answer, costUsd: 0.002 }
    },
  })

  it('Gate B skeptic admits / refutes from jailed slices only', async () => {
    const seen: string[] = []
    const admit = await runFlashSkeptic(claim, {
      repoDir,
      llm: llm('{"decision":"admit","reason":"no scope predicate on the lookup"}', seen),
    })
    assert.equal(admit.decision, 'admit')
    assert.equal(admit.failSafe, undefined)
    assert.ok(admit.sliceBytes > 0 && admit.sliceBytes <= CAM_SKEPTIC_BUDGET_BYTES)
    assert.ok(
      seen[0]!.includes('src/mw/check.ts lines') && seen[0]!.includes('src/items/handler.ts lines'),
    )
    const refute = await runFlashSkeptic(claim, {
      repoDir,
      llm: llm(
        'Sure: {"decision":"refute","counterLine":"src/mw/check.ts:2","predicateKind":"ownership_check",' +
          '"reason":"dominating check"}',
      ),
    })
    assert.equal(refute.decision, 'refute')
    assert.deepEqual(refute.counterLine, { file: 'src/mw/check.ts', line: 2 })
    assert.equal(refute.invariantMatched, true)
  })

  it('Gate B: an authentication guard never refutes a tenant / owner (BOLA) or role ceiling (BFLA) claim', async () => {
    const authn = llm(
      '{"decision":"refute","counterLine":"src/mw/check.ts:2","predicateKind":"auth_middleware","reason":"401"}',
    )
    for (const dominatingPredicateKind of ['tenant_scope_filter', 'role_guard'] as const) {
      const out = await runFlashSkeptic(
        { ...claim, dominatingPredicateKind },
        { repoDir, llm: authn },
      )
      assert.equal(out.decision, 'admit', dominatingPredicateKind)
      assert.equal(out.invariantMatched, false)
      assert.equal(out.citedPredicateKind, 'auth_middleware')
    }
    const missingAuthn = await runFlashSkeptic(
      {
        ...claim,
        guardGapKind: 'missing_authentication',
        dominatingPredicateKind: 'auth_middleware',
      },
      { repoDir, llm: authn },
    )
    assert.equal(missingAuthn.decision, 'refute')
    assert.equal(missingAuthn.invariantMatched, true)
    const unnamed = await runFlashSkeptic(claim, {
      repoDir,
      llm: llm('{"decision":"refute","counterLine":"src/mw/check.ts:2","reason":"r"}'),
    })
    assert.ok(unnamed.decision === 'admit' && unnamed.failSafe)
  })

  it('Gate B counts cited locations the slice budget could not show (omittedLocations)', async () => {
    const wide = Array.from({ length: 90 }, (_, i) => `const v${i} = '${'x'.repeat(300)}'`).join(
      '\n',
    )
    write('src/wide/a.ts', wide)
    const chain = [13, 40, 67].map(line => ({ file: 'src/wide/a.ts', line }))
    const out = await runFlashSkeptic(
      {
        ...claim,
        sinkFile: 'src/wide/a.ts',
        sinkLine: undefined,
        traceChain: chain,
        guardChain: [],
      },
      { repoDir, llm: llm('{"decision":"admit","reason":"r"}') },
    )
    assert.ok(out.sliceBytes <= CAM_SKEPTIC_BUDGET_BYTES)
    assert.ok(out.omittedLocations >= 1, JSON.stringify(out))
    assert.equal((await runFlashSkeptic(claim, { repoDir, llm: llm('{}') })).omittedLocations, 0)
  })

  it('Gate B fails safe to admit on errors, timeouts, and uncited refutations', async () => {
    const err = await runFlashSkeptic(claim, { repoDir, llm: llm(new Error('boom')) })
    assert.ok(err.decision === 'admit' && err.failSafe)
    const hang: SkepticLlmPort = { complete: () => new Promise(() => {}) }
    const timeout = await runFlashSkeptic(claim, { repoDir, llm: hang, timeoutMs: 20 })
    assert.ok(
      timeout.decision === 'admit' && timeout.failSafe && timeout.reason.includes('timeout'),
    )
    const invented = await runFlashSkeptic(claim, {
      repoDir,
      llm: llm('{"decision":"refute","counterLine":"src/other.ts:7","reason":"made up"}'),
    })
    assert.ok(invented.decision === 'admit' && invented.failSafe)
    const garbage = await runFlashSkeptic(claim, { repoDir, llm: llm('not json') })
    assert.ok(garbage.decision === 'admit' && garbage.failSafe)
  })
})

describe('on-demand Next-Action pairing', () => {
  const ID = 'a'.repeat(40)
  const pageHtml =
    '<html><script src="/_next/static/chunks/app/settings/page-1.js"></script></html>'
  const chunk = `let r=(0,a.createServerReference)("${ID}",a.callServer,void 0,a.findSourceMapURL,"saveSettings");`

  it('pairs a source-only export with its live hash via one page GET + chunk lookup', async () => {
    const urls: string[] = []
    const res = await pairNextActionOnDemand(
      { origin: 'http://app.test', page: '/settings', exportName: 'saveSettings' },
      {
        fetchText: async url => {
          urls.push(url)
          return url.endsWith('/settings')
            ? { status: 200, text: pageHtml }
            : { status: 200, text: chunk }
        },
      },
    )
    assert.deepEqual(res, {
      paired: true,
      actionId: ID,
      chunkUrl: 'http://app.test/_next/static/chunks/app/settings/page-1.js',
      fetches: 2,
    })
    assert.deepEqual(urls, [
      'http://app.test/settings',
      'http://app.test/_next/static/chunks/app/settings/page-1.js',
    ])
  })

  it('uses the chunk cache, and reports unpaired outcomes structurally', async () => {
    const chunkCache = newPairChunkCache()
    chunkCache.bodies.set('http://app.test/_next/static/chunks/app/settings/page-1.js', chunk)
    const cached = await pairNextActionOnDemand(
      { origin: 'http://app.test', page: '/settings', exportName: 'saveSettings' },
      { fetchText: async () => ({ status: 200, text: pageHtml }), chunkCache },
    )
    assert.ok(cached.paired && cached.fetches === 1)
    const missing = await pairNextActionOnDemand(
      { origin: 'http://app.test', page: '/settings', exportName: 'otherExport' },
      { fetchText: async () => ({ status: 200, text: pageHtml }), chunkCache },
    )
    assert.equal(!missing.paired && missing.reason, 'export_not_found')
    const down = await pairNextActionOnDemand(
      { origin: 'http://app.test', page: '/settings', exportName: 'saveSettings' },
      { fetchText: async () => ({ status: 500, text: '' }) },
    )
    assert.equal(!down.paired && down.reason, 'page_unreachable')
    const already = await pairNextActionOnDemand(
      { origin: 'http://app.test', page: '/settings', exportName: 'x', actionId: ID },
      { fetchText: async () => undefined },
    )
    assert.equal(!already.paired && already.reason, 'already_paired')
  })

  it('repeated pairings in one run reuse fetched chunk bodies (no duplicate chunk fetch)', async () => {
    const chunkCache = newPairChunkCache()
    const urls: string[] = []
    const fetchText = async (url: string) => {
      urls.push(url)
      return url.endsWith('/settings')
        ? { status: 200, text: pageHtml }
        : { status: 200, text: chunk }
    }
    const target = { origin: 'http://app.test', page: '/settings', exportName: 'saveSettings' }
    const first = await pairNextActionOnDemand(target, { fetchText, chunkCache })
    const second = await pairNextActionOnDemand(target, { fetchText, chunkCache })
    assert.ok(first.paired && first.fetches === 2)
    assert.ok(second.paired && second.fetches === 1 && second.actionId === ID)
    const chunkUrl = 'http://app.test/_next/static/chunks/app/settings/page-1.js'
    assert.equal(urls.filter(u => u === chunkUrl).length, 1)
    assert.equal(chunkCache.bodies.get(chunkUrl), chunk)
    assert.equal(chunkCache.bytes, chunk.length)
  })

  it('a chunk fetch budget cut reports truncation, and failed fetches are counted (never export_not_found)', async () => {
    const refs = Array.from(
      { length: 20 },
      (_, i) => `<script src="/_next/static/chunks/c${i}.js"></script>`,
    )
    const many = await pairNextActionOnDemand(
      { origin: 'http://app.test', page: '/settings', exportName: 'saveSettings' },
      {
        fetchText: async url =>
          url.endsWith('/settings')
            ? { status: 200, text: `<html>${refs.join('')}</html>` }
            : url.endsWith('c0.js')
              ? undefined
              : { status: 503, text: '' },
      },
    )
    assert.ok(!many.paired)
    assert.equal(many.reason, 'chunk_budget_exhausted')
    assert.ok(many.unsearchedChunks > 0 && many.failedFetches === many.fetches - 1)
  })

  it('a page or chunk body at its byte bound reports truncatedBytes (never silent)', async () => {
    const target = { origin: 'http://app.test', page: '/settings', exportName: 'saveSettings' }
    const bigChunk = chunk + ' '.repeat(NEXT_ACTION_ON_DEMAND_BOUNDS.maxChunkBytes)
    const clipped = await pairNextActionOnDemand(target, {
      fetchText: async url =>
        url.endsWith('/settings')
          ? { status: 200, text: pageHtml }
          : { status: 200, text: bigChunk },
    })
    assert.ok(clipped.paired && clipped.truncatedBytes === true)
    const bigPage = pageHtml + ' '.repeat(NEXT_ACTION_ON_DEMAND_BOUNDS.maxPageBytes)
    const clippedPage = await pairNextActionOnDemand(target, {
      fetchText: async url =>
        url.endsWith('/settings') ? { status: 200, text: bigPage } : { status: 200, text: chunk },
    })
    assert.ok(clippedPage.paired && clippedPage.truncatedBytes === true)
    const whole = await pairNextActionOnDemand(target, {
      fetchText: async url =>
        url.endsWith('/settings') ? { status: 200, text: pageHtml } : { status: 200, text: chunk },
    })
    assert.equal(whole.truncatedBytes, undefined)
  })
})

describe('Tier-D variant sweep missions', () => {
  const surface = monorepoSurface()
  const callers: CodeCallSite[] = [
    {
      callee: 'loadRecord',
      language: 'typescript',
      file: 'apps/api/src/modules/alpha/alpha.repo.ts',
      line: 40,
    },
    {
      callee: 'loadRecord',
      language: 'typescript',
      file: 'apps/api/src/modules/beta/beta.controller.ts',
      line: 12,
    },
    {
      callee: 'loadRecord',
      language: 'typescript',
      file: 'packages/rpc/src/routers/items.ts',
      line: 7,
      caller: 'x',
    },
  ]
  const graph = { findCallers: (symbol: string) => (symbol === 'loadRecord' ? callers : []) }

  it('mints one high-priority Tier-D mission over cross-package callers, deduped by root cause', () => {
    const minted = new Set<string>()
    const seed = {
      kind: 'finding' as const,
      vulnClass: 'idor',
      sinkFile: 'apps/api/src/modules/alpha/alpha.repo.ts',
      sinkLine: 40,
      helperSymbol: 'loadRecord',
    }
    const res = mintVariantSweepMission(seed, surface, graph, minted)
    const [mission] = res.missions
    assert.equal(res.missions.length, 1)
    assert.equal(mission?.tier, 'D')
    assert.equal(mission?.targets.length, 2, 'the confirmed site itself is excluded')
    assert.ok(mission!.files.includes('packages/rpc/src/routers/items.ts'))
    assert.ok(mission!.targets.some(t => t.method === 'POST' || t.method === 'GET'))
    const plan = planCodeAuditorMissions({ entries: [] }, surface)
    assert.ok(plan.missions.every(m => m.priority < mission!.priority))
    assert.equal(mintVariantSweepMission(seed, surface, graph, minted).reason, 'duplicate')
    const guardSeed = {
      kind: 'guard_contract' as const,
      vulnClass: 'idor',
      contract: {
        guardSymbol: 'loadRecord',
        file: 'packages/core/src/auth/verify.ts',
        summary: 'x',
        flawed: true,
      },
    }
    const viaGuard = mintVariantSweepMission(guardSeed, surface, graph, minted)
    assert.equal(viaGuard.missions[0]?.targets.length, 3)
    const none = mintVariantSweepMission(
      { ...guardSeed, contract: { ...guardSeed.contract, guardSymbol: 'nobody' } },
      surface,
      graph,
      minted,
    )
    assert.equal(none.reason, 'no_callers')
  })

  it('packs every call site past one mission bound into further Tier-D missions, reporting the ceiling overflow', () => {
    const per = CODE_AUDITOR_MISSION_BOUNDS.opsPerMission
    const ceiling = CODE_AUDITOR_POOL_BOUNDS.maxVariantMissionsPerSeed
    const sites = per * ceiling + 5
    const many = Array.from({ length: sites }, (_, i): CodeCallSite => ({
      callee: 'loadRecord',
      language: 'typescript',
      file: `packages/rpc/src/routers/r${String(i).padStart(4, '0')}.ts`,
      line: 7,
    }))
    const seed = {
      kind: 'finding' as const,
      vulnClass: 'idor',
      sinkFile: 'apps/api/src/modules/alpha/alpha.repo.ts',
      sinkLine: 40,
      helperSymbol: 'loadRecord',
    }
    const res = mintVariantSweepMission(seed, surface, { findCallers: () => many }, new Set())
    assert.equal(res.missions.length, ceiling)
    assert.equal(new Set(res.missions.map(m => m.id)).size, ceiling, 'mission ids stay unique')
    assert.equal(res.missions.flatMap(m => m.targets).length, per * ceiling)
    assert.equal(res.overflowCallSites, 5, 'sites past the registered ceiling are reported')
    const small = mintVariantSweepMission(
      { ...seed, sinkFile: 'other.ts' },
      surface,
      { findCallers: () => many.slice(0, per + 1) },
      new Set(),
    )
    assert.deepEqual(
      small.missions.map(m => m.targets.length),
      [per, 1],
      'the 17th call site rides a second mission instead of being dropped',
    )
    assert.equal(small.overflowCallSites, 0)
  })
})

describe('C34 recipe emission + packed kickoff context', () => {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-cam-recipe-'))
  after(() => rmSync(repoDir, { recursive: true, force: true }))
  const write = (rel: string, body: string) => {
    mkdirSync(dirname(join(repoDir, rel)), { recursive: true })
    writeFileSync(join(repoDir, rel), body)
  }
  write(
    'src/ws/ws.resolver.ts',
    [
      'export class WsResolver {',
      '  updateWorkspace(id, input) {',
      '    return this.svc.update(id, input)',
      '  }',
      '}',
    ].join('\n'),
  )
  const knowledge = {
    entries: [],
    surface: {
      serverActions: [],
      trpcProcedures: [],
      graphqlMounts: ['/metadata'],
      graphqlOperations: [],
      tenantHeaders: [],
      rolePremises: [],
      sinkHypotheses: [],
    },
    graphqlMountByOp: new Map([['mutation:updateWorkspace', '/metadata']]),
    routeIr: [],
  } as unknown as AppKnowledgeIndex
  const draft = (over: Record<string, unknown> = {}) => ({
    schema: 'kovo.cam.recipe/v1',
    wireTarget: {
      transport: 'graphql',
      method: 'POST',
      endpoint: '/graphql#gql:mutation:updateWorkspace',
    },
    requestTemplate: { contentType: 'json', headers: { Authorization: 'Bearer x' } },
    prereqSteps: [],
    defect: {
      vulnClass: 'bola',
      oracle: 'tenancy_canary',
      proveMethod: 'ctx.prove.mutation',
      attackerRole: 'cross_tenant_member',
    },
    guardAnchor: {
      sinkFile: 'src/ws/ws.resolver.ts',
      sinkLine: 3,
      handlerSymbol: 'WsResolver.updateWorkspace',
      traceChain: ['src/ws/ws.resolver.ts:2'],
      guardChain: [],
      guardGapKind: 'missing_tenant_scope',
    },
    cleanTwinFalsifier: {
      dominatingPredicateKind: 'tenant_scope_filter',
      expectedCleanBehavior: 'deny',
    },
    ...over,
  })
  const harness = () => {
    const board = new SwarmBlackboard()
    const enqueued: SwarmExploitBlueprint[] = []
    board.onBlueprintUnit((_u, bp) => enqueued.push(bp))
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const admission: BlueprintAdmission = {
      repoDir,
      ledger: board.blueprintGate,
      readFiles: new Set(['src/ws/ws.resolver.ts']),
      fileLineCounts: new Map([['src/ws/ws.resolver.ts', 5]]),
      admitted: new Map(),
    }
    const host = {
      blackboard: board,
      knowledge,
      origins: ['http://app.test'],
      onEvent: (k: string, d: Readonly<Record<string, unknown>>) => void events.push([k, d]),
    }
    const scope = { workerId: 'mission:C/ops/ws', tier: 'C' as const, emitted: 0 }
    return { board, enqueued, events, admission, host, scope }
  }

  it('enqueues the full canonical recipe (mount-resolved, credential-free) without prose flattening', async () => {
    const h = harness()
    const out = JSON.parse(
      await serveEmitBlueprint(h.host, h.admission, h.scope, {
        tool: 'emit_blueprint',
        ...draft(),
      }),
    )
    assert.equal(out.ok, true, JSON.stringify(out))
    assert.equal(h.enqueued.length, 1)
    const bp = h.enqueued[0] as SwarmExploitBlueprint & { recipe: CamVerificationRecipeV1 }
    assert.equal(bp.endpoint, '/metadata')
    assert.equal(bp.oracleId, 'tenancy_canary')
    assert.equal(bp.requestShape, undefined)
    assert.equal(bp.recipe.wireTarget.origin, 'http://app.test')
    assert.equal(bp.recipe.wireTarget.operation, 'updateWorkspace')
    assert.equal(bp.recipe.requestTemplate.headers, undefined)
    assert.equal(bp.recipe.cleanTwinFalsifier.dominatingPredicateKind, 'tenant_scope_filter')
    assert.equal(
      h.admission.admitted.get('POST /metadata')?.helperSymbol,
      'WsResolver.updateWorkspace',
    )
  })

  it('a draft the canonicalizer refuses never reaches Gate A and is reported pre-gate', async () => {
    const h = harness()
    const bad = draft({ defect: { vulnClass: 'bola', oracle: 'made_up', proveMethod: 'mutation' } })
    const out = JSON.parse(
      await serveEmitBlueprint(h.host, h.admission, h.scope, { tool: 'emit_blueprint', ...bad }),
    )
    assert.equal(out.error, 'RECIPE_REJECTED')
    assert.equal(h.enqueued.length, 0)
    const rejected = h.events.find(([k]) => k === RECIPE_REJECTED_PRE_GATE)
    assert.deepEqual(rejected?.[1], {
      workerId: 'mission:C/ops/ws',
      code: 'INVALID_ENUM',
      field: 'defect.oracle',
    })
    assert.ok(!h.events.some(([k]) => k === 'swarm.blueprint_gate.evaluated'))
  })

  it('packs resolved GraphQL mounts + depth-2 call chains into the kickoff and reports them', () => {
    const events: Array<[string, Readonly<Record<string, unknown>>]> = []
    const ops = Array.from({ length: CAM_GRAPHQL_DI_OPS_PER_MISSION + 2 }, (_, i) => ({
      kind: 'operation' as const,
      key: `graphql:POST /graphql#gql:mutation:updateWorkspace${i}`,
      file: 'src/ws/ws.resolver.ts',
      line: 2,
      method: 'POST',
      pathTemplate: i === 0 ? '/graphql#gql:mutation:updateWorkspace' : `/graphql#gql:query:op${i}`,
      transport: 'graphql' as const,
    }))
    const mission = {
      id: 'C/ops/ws',
      tier: 'C' as const,
      cohort: 'ops/ws',
      priority: 1,
      targets: ops,
      files: ['src/ws/ws.resolver.ts'],
      lenses: [],
    }
    const board = new SwarmBlackboard()
    const state = {
      admission: { ledger: board.blueprintGate },
      runtime: { repoDir },
      guardContracts: [],
      serverActionShapes: () => [],
      onEvent: (k: string, d: Readonly<Record<string, unknown>>) => void events.push([k, d]),
    } as unknown as CamRunState
    const kick = renderCamKickoff(state, mission, knowledge)
    assert.ok(kick.bytes <= CODE_AUDITOR_POOL_BOUNDS.kickoffBytes)
    assert.match(kick.kickoff, /GraphQL mounts: \/metadata/)
    assert.match(kick.kickoff, /POST \/metadata \[graphql mutation updateWorkspace\]/)
    assert.match(kick.kickoff, /Call chains \(depth 2/)
    assert.match(kick.kickoff, /src\/ws\/ws\.resolver\.ts:2/)
    assert.doesNotMatch(kick.kickoff, /Server Actions declared/)
    const packed = events.find(([k]) => k === KICKOFF_CONTEXT_PACKED)?.[1] as {
      callchainsPacked: number
      mountsInjected: number
      omitted: { callchains: number }
    }
    assert.equal(packed.callchainsPacked, CAM_GRAPHQL_DI_OPS_PER_MISSION)
    assert.equal(packed.omitted.callchains, 2)
    assert.ok(packed.mountsInjected > ops.length)
  })
})

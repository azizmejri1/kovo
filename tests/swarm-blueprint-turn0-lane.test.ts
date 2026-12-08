/**
 * `$0` Turn-0 recipe lane wired into the production `SwarmCoordinator` (hermetic fake drivers / executors, < 3s):
 *   - a kernel-confirmed recipe settles its `bp/*` unit at zero hunter turns and lands its finding on the board
 *     (Sibling-Sweep fan-out), through the swarm's ONE `verify_finding` tool executor;
 *   - a genuine denial (HTTP 403 / GraphQL FORBIDDEN) settles `refuted` at `$0`: no hunter wakes, the Gate-A ledger
 *     damps the root cause;
 *   - a ceremony failure (400 / `claims_missing`) or an unbindable persona wakes ONE repair hunter carrying the
 *     structured `turn0Diagnostic` (`swarm.blueprint.hunter_repair_launched`);
 *   - recipe-less blueprints keep the plain hunter path; recipe actors bind from structured principals only.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import type { CamVerificationRecipeV1 } from '../src/server/engine/code-auditor-recipe.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  SwarmBlackboard,
  type SwarmExploitBlueprint,
} from '../src/server/engine/swarm-blackboard.ts'
import {
  BLUEPRINT_HUNTER_REPAIR_EVENT,
  BLUEPRINT_OUTCOME_SETTLED_EVENT,
} from '../src/server/engine/swarm-blueprint-settlement.ts'
import { resolveTurn0Personas, turn0VerdictOf } from '../src/server/engine/swarm-blueprint-turn0.ts'
import {
  SwarmCoordinator,
  type SwarmTranscriptSink,
} from '../src/server/engine/swarm-coordinator.ts'
import { SWARM_LANE_ADMITTED_EVENT } from '../src/server/engine/swarm-unit-admission.ts'
import type { SwarmToolOutcome, SwarmWorkerAction } from '../src/server/engine/swarm-worker.ts'

const A = 'https://a.test'

const principal = (
  id: string,
  tenantId: string,
  privilegeTier: GridPrincipal['privilegeTier'],
): GridPrincipal => ({
  id,
  tenantId,
  role: 'member',
  privilegeTier,
  authState: 'active',
  multiTenant: false,
  originAllowlist: [A],
})
const PRINCIPALS: GridPrincipal[] = [
  principal('p_owner_t1', 't1', 'high'),
  principal('p_member_t1', 't1', 'low'),
  principal('p_member_t2', 't2', 'mid'),
  { ...principal('anon', '', 'anon'), originAllowlist: [] },
]

function recipe(
  attackerRole: CamVerificationRecipeV1['defect']['attackerRole'],
): CamVerificationRecipeV1 {
  return {
    schema: 'kovo.cam.recipe/v1',
    wireTarget: { transport: 'rest', method: 'GET', endpoint: '/api/reports' },
    requestTemplate: { contentType: 'none' },
    prereqSteps: [],
    defect: {
      vulnClass: 'idor',
      oracle: 'tenancy_canary',
      verifyMode: 'witness_replay',
      proveMethod: 'isolation',
      attackerRole,
    },
    guardAnchor: {
      sinkFile: 'src/routes/reports.ts',
      sinkLine: 7,
      handlerSymbol: 'listReports',
      traceChain: [],
      guardChain: [],
      guardGapKind: 'missing_tenant_scope',
    },
    cleanTwinFalsifier: {
      dominatingPredicateKind: 'tenant_scope_filter',
      expectedCleanBehavior: 'cross-tenant read is denied',
    },
  }
}

let bpSeq = 0
const blueprint = (withRecipe = true): SwarmExploitBlueprint => ({
  vulnClass: 'idor',
  origin: A,
  method: 'GET',
  endpoint: `/api/reports/${++bpSeq}`,
  sinkFile: `src/routes/reports-${bpSeq}.ts`,
  emittedBy: 'code_auditor-1',
  ...(withRecipe ? { recipe: recipe('cross_tenant_member') } : {}),
})

const route: GridRoute = {
  routeKey: `GET ${A}/api/reports`,
  origin: A,
  method: 'GET',
  pathTemplate: '/api/reports',
  authSchemes: [],
  isMutation: false,
  isAuthInfra: false,
  authoritative: true,
}

function memorySink(): SwarmTranscriptSink {
  let n = 0
  return { recordTurn: () => void (n += 1), flush: async () => undefined, turnsWritten: () => n }
}

const verdict = {
  confirmed: (id: string): SwarmToolOutcome => ({
    result: JSON.stringify({
      tool: 'verify_finding',
      verified: true,
      confirmed: true,
      mode: 'C',
      oracleId: 'tenancy_canary',
      vulnClass: 'idor',
      reason: 'kernel confirmed',
      roundsConfirmed: 2,
      findingId: id,
      exchangeIds: ['x1'],
    }),
    confirmedFinding: {
      findingId: id,
      origin: A,
      method: 'GET',
      pathTemplate: '/api/reports',
      oracle: 'tenancy_canary',
      summary: 'kernel confirmed',
    },
  }),
  rejected: (failureCode: string, responsePreview = ''): string =>
    JSON.stringify({
      tool: 'verify_finding',
      verified: false,
      confirmed: false,
      mode: 'C',
      failureCode,
      rejectedBy: 'kernel:tenancy_canary',
      offendingKey: null,
      responsePreview,
      nextHint: 'repair',
      round: 1,
    }),
}

async function runWith(
  blueprints: readonly SwarmExploitBlueprint[],
  verify: () => string | SwarmToolOutcome,
  principals: readonly GridPrincipal[] = PRINCIPALS,
) {
  const events: { kind: string; detail: Readonly<Record<string, unknown>> }[] = []
  const verifyCalls: SwarmWorkerAction[] = []
  const hunterKickoffs: string[] = []
  const blackboard = new SwarmBlackboard()
  const coordinator = new SwarmCoordinator({
    runId: 'run-turn0-lane',
    origins: [A],
    routes: [route],
    knowledge: buildAppKnowledgeIndex({ routes: [route] }),
    blackboard,
    driver: async req => {
      if (req.workerId.startsWith('hunter') && req.turn === 1)
        hunterKickoffs.push(String(req.messages[0]?.content ?? ''))
      return { actions: [{ tool: 'complete', callId: `c${req.turn}`, reason: 'done' }] }
    },
    executeTool: async (workerId, action) => {
      if (action.tool !== 'verify_finding') return '{"ok":true}'
      assert.match(workerId, /^blueprint_turn0-\d+$/, 'Turn 0 verifies through the swarm executor')
      verifyCalls.push(action)
      return verify()
    },
    transcript: memorySink(),
    blueprintTurn0: { principals },
    hunterPoolMin: 1,
    hunterPoolMax: 1,
    maxTotalTurns: 40,
    onEvent: (kind, detail) => void events.push({ kind, detail }),
  })
  coordinator.start()
  for (const bp of blueprints) assert.equal(blackboard.enqueueBlueprintUnit(bp).enqueued, true)
  await coordinator.whenIdle()
  const result = coordinator.result()
  const of = (kind: string) => events.filter(e => e.kind === kind).map(e => e.detail)
  // Hunter slots admitted for `bp/*` units (planned route units still get their own hunters).
  const bpHunters = of(SWARM_LANE_ADMITTED_EVENT).filter(d => String(d.module).startsWith('bp/'))
  return { result, of, verifyCalls, bpHunters, hunterKickoffs, blackboard }
}

describe('Turn-0 recipe lane in the production swarm coordinator', () => {
  it('a kernel-confirmed recipe settles at $0: zero hunter turns, finding on the board, sibling sweep fanned out', async () => {
    const run = await runWith([blueprint()], () => verdict.confirmed('vf_turn0_1'))
    assert.equal(run.verifyCalls.length, 1)
    const call = run.verifyCalls[0]!
    assert.equal(call.oracle, 'tenancy_canary')
    assert.ok(Array.isArray(call.reproducer), 'witness_replay recipe => Mode C reproducer')
    assert.equal(run.bpHunters.length, 0, 'no hunter woke for the confirmed blueprint')
    assert.deepEqual(
      run.result.confirmedFindings.map(f => f.findingId),
      ['vf_turn0_1'],
    )
    assert.equal(run.result.siblingSweepsSpawned, 1)
    assert.equal(run.result.blueprintVerification.confirmed, 1)
    assert.equal(run.result.blueprintVerification.launched, 0)
    const settled = run.of(BLUEPRINT_OUTCOME_SETTLED_EVENT)
    assert.deepEqual(
      settled.map(d => [d.outcome, d.stopReason]),
      [['confirmed', 'blueprint_turn0']],
    )
    const executed = run.of('swarm.blueprint.turn0_executed')
    assert.deepEqual(
      executed.map(d => d.outcome),
      ['confirmed'],
    )
  })

  it('a genuine 403 / GraphQL FORBIDDEN denial settles refuted at $0 and never wakes a hunter', async () => {
    const answers = [
      verdict.rejected('http_403'),
      verdict.rejected('kernel_rejected', '{"errors":[{"extensions":{"code":"FORBIDDEN"}}]}'),
    ]
    const run = await runWith([blueprint(), blueprint()], () => answers.shift()!)
    assert.equal(run.verifyCalls.length, 2)
    assert.equal(run.bpHunters.length, 0)
    assert.equal(run.result.blueprintVerification.refuted, 2)
    assert.equal(run.result.confirmedFindings.length, 0)
    assert.deepEqual(
      run.of(BLUEPRINT_OUTCOME_SETTLED_EVENT).map(d => [d.outcome, d.refutationSource]),
      [
        ['refuted', 'turn0'],
        ['refuted', 'turn0'],
      ],
    )
  })

  it('a ceremony failure wakes ONE repair hunter carrying the structured turn0Diagnostic', async () => {
    const run = await runWith([blueprint()], () => verdict.rejected('claims_missing'))
    assert.equal(run.verifyCalls.length, 1)
    assert.equal(run.bpHunters.length, 1)
    const queued = run.of('swarm.blueprint_unit.queued')
    assert.deepEqual(
      queued.map(d => d.turn0Receipt),
      [true],
    )
    const repair = run.of(BLUEPRINT_HUNTER_REPAIR_EVENT)
    assert.equal(repair.length, 1)
    assert.equal(repair[0]!.reasonCode, 'claims_missing')
    assert.ok(run.hunterKickoffs.some(k => /Turn-0 recipe receipt/.test(k)))
    assert.equal(run.result.blueprintVerification.launched, 1)
  })

  it('an unbindable persona pair fails closed to a repair hunter without a verify call', async () => {
    const run = await runWith([blueprint()], () => verdict.confirmed('never'), [
      principal('p_solo', 't1', 'high'),
    ])
    assert.equal(run.verifyCalls.length, 0)
    assert.equal(run.bpHunters.length, 1)
    assert.equal(run.of(BLUEPRINT_HUNTER_REPAIR_EVENT)[0]?.reasonCode, 'persona_unbound')
  })

  it('a recipe-less blueprint keeps the plain hunter path (no Turn-0 execution)', async () => {
    const run = await runWith([blueprint(false)], () => verdict.confirmed('never'))
    assert.equal(run.verifyCalls.length, 0)
    assert.equal(run.bpHunters.length, 1)
    assert.equal(run.of('swarm.blueprint.turn0_executed').length, 0)
    assert.equal(run.of(BLUEPRINT_HUNTER_REPAIR_EVENT).length, 0)
  })
})

describe('Turn-0 persona binding and verdict parsing', () => {
  it('binds recipe actors from structured tier + tenant attestation only', () => {
    assert.deepEqual(resolveTurn0Personas(PRINCIPALS, recipe('cross_tenant_member')), {
      victim: 'p_owner_t1',
      attacker: 'p_member_t2',
      anonymous: 'anon',
    })
    assert.deepEqual(resolveTurn0Personas(PRINCIPALS, recipe('same_tenant_lower_role')), {
      victim: 'p_owner_t1',
      attacker: 'p_member_t1',
      anonymous: 'anon',
    })
    assert.deepEqual(resolveTurn0Personas(PRINCIPALS, recipe('anonymous')), {
      victim: 'p_owner_t1',
      attacker: null,
      anonymous: 'anon',
    })
    const untenanted = PRINCIPALS.map(p => ({ ...p, tenantId: '' }))
    assert.equal(resolveTurn0Personas(untenanted, recipe('cross_tenant_member')), null)
    assert.equal(resolveTurn0Personas(untenanted, recipe('same_tenant_lower_role')), null)
    const revoked = PRINCIPALS.map(p => ({ ...p, authState: 'revoked' as const }))
    assert.equal(resolveTurn0Personas(revoked, recipe('anonymous')), null)
  })

  it('parses the production verify_finding summary into a kernel settlement (tool errors stay structured)', () => {
    const ok = turn0VerdictOf(String(verdict.confirmed('vf_1').result))
    assert.equal(ok.verified, true)
    assert.equal(ok.verified && ok.findingId, 'vf_1')
    const rej = turn0VerdictOf(verdict.rejected('http_403'))
    assert.equal(!rej.verified && rej.failureCode, 'http_403')
    const toolErr = turn0VerdictOf(
      JSON.stringify({ ok: false, tool: 'verify_finding', errorCode: 'FORK_FAILED', message: 'x' }),
    )
    assert.equal(!toolErr.verified && toolErr.failureCode, 'FORK_FAILED')
    const garbage = turn0VerdictOf('not json')
    assert.equal(!garbage.verified && garbage.failureCode, 'turn0_unparsed_verdict')
  })
})

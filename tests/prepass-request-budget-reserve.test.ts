// Class-level guard: deterministic pre-investigator stages (Phase-0 + the $0-LLM matrix sweep) can never exhaust a run's
// `budgetRequests` before the agentic investigator takes a turn, and speculative (no ledger entity match) `/:id`
// fallback bindings across a large static surface are ranked last and capped instead of probed blindly.
// Regression shape: org-in-a-box Layer 2 (250 un-deployed monolith `/api/mono/moduleNNN/:id` routes, budget 800).
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  MATRIX_SWEEP_UNBOUND_FALLBACK_DEFAULTS,
  MATRIX_SWEEP_UNBOUND_FALLBACK_TAG,
  PREPASS_REQUEST_CEILING_STOP_REASON,
  resolveMatrixSweepUnboundFallbackCap,
  resolvePrepassRequestCeiling,
  withPrepassRequestCeiling,
} from '../src/server/run-safety-budgets.ts'
import {
  buildMatrixSweepPlan,
  personasFromGridPrincipals,
} from '../src/server/engine/matrix-sweep.ts'
import { runOption7MatrixSweepPipeline } from '../src/server/engine/matrix-sweep-confirm.ts'
import {
  runOption7V9Engine,
  type Option7EngineDeps,
} from '../src/server/engine/option7-coordinator.ts'
import { resolveMatrixSweepSlotStop } from '../src/server/orchestration/run-session-pre-swarm.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'

const ORIGIN = 'http://127.0.0.1:4777'
const RUN_BUDGET = 800
const STATIC_ROUTES = 250
const PRINCIPALS: GridPrincipal[] = [
  {
    id: 'org-a:owner',
    tenantId: 'org-a',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org-b:owner',
    tenantId: 'org-b',
    role: 'owner',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  },
]
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`,
  origin: ORIGIN,
  method,
  pathTemplate,
  authSchemes: ['cookie'],
  isMutation: false,
  isAuthInfra: false,
  authoritative: true,
})
const monoRoutes = (): GridRoute[] =>
  Array.from({ length: STATIC_ROUTES }, (_, i) =>
    route('GET', `/api/mono/module${String(i).padStart(3, '0')}/:id`),
  )
const ROUTES: GridRoute[] = [route('GET', '/api/projects/:id'), ...monoRoutes()]

function seededLedger(): PersonaObjectLedger {
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  for (const [resourceId, tenant] of [
    ['1001', 'org-a'],
    ['2002', 'org-b'],
  ] as const) {
    ledger.record({
      resourceId,
      entityKind: 'project',
      ownerPersona: `${tenant}:owner`,
      tenant,
      role: 'owner',
      fieldName: 'id',
      mintSource: 'resource_harvest',
      origin: ORIGIN,
    })
    // Real-run shape: resource samples keyed on a generic `id` (e.g. `/api/me`) hydrate an `id`-kind entry.
    ledger.record({
      resourceId: tenant === 'org-a' ? '101' : '202',
      entityKind: 'id',
      ownerPersona: `${tenant}:owner`,
      tenant,
      role: 'owner',
      fieldName: 'id',
      mintSource: 'resource_harvest',
      origin: ORIGIN,
    })
  }
  return ledger
}

test('prepass ceiling: half of budgetRequests, the rest always reserved; unlimited budgets have no ceiling', () => {
  assert.deepEqual(resolvePrepassRequestCeiling({ runBudgetRequests: RUN_BUDGET }), {
    ceiling: 400,
    runBudgetRequests: RUN_BUDGET,
    share: 0.5,
    reservedForAgent: 400,
  })
  assert.equal(resolvePrepassRequestCeiling({ runBudgetRequests: 0 }), null)
  assert.equal(resolvePrepassRequestCeiling({ runBudgetRequests: undefined }), null)
  assert.equal(resolvePrepassRequestCeiling({ runBudgetRequests: Number.NaN }), null)
  assert.equal(
    resolveMatrixSweepUnboundFallbackCap(0),
    MATRIX_SWEEP_UNBOUND_FALLBACK_DEFAULTS.floor,
  )
  assert.equal(
    resolveMatrixSweepUnboundFallbackCap(10_000),
    MATRIX_SWEEP_UNBOUND_FALLBACK_DEFAULTS.ceiling,
  )
})

test('withPrepassRequestCeiling: host stop wins, trips once at the ceiling with ONE structured event, spreadable when inert', () => {
  let spent = 399
  let hostStop: string | null = null
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const { shouldStop } = withPrepassRequestCeiling({
    stage: 'matrix_sweep',
    runBudgetRequests: RUN_BUDGET,
    spentRequests: () => spent,
    shouldStop: () => hostStop,
    onEvent: (kind, _m, detail) => events.push({ kind, detail }),
  })
  assert.ok(shouldStop)
  assert.equal(shouldStop(), null)
  spent = 400
  assert.equal(shouldStop(), PREPASS_REQUEST_CEILING_STOP_REASON)
  assert.equal(shouldStop(), PREPASS_REQUEST_CEILING_STOP_REASON)
  assert.equal(events.length, 1)
  assert.equal(events[0]!.kind, 'run.prepass_request_ceiling')
  assert.deepEqual(events[0]!.detail, {
    stage: 'matrix_sweep',
    spentRequests: 400,
    ceiling: 400,
    runBudgetRequests: RUN_BUDGET,
    share: 0.5,
    reservedForAgent: 400,
  })
  hostStop = 'budget_exhausted'
  assert.equal(shouldStop(), 'budget_exhausted')
  assert.deepEqual(withPrepassRequestCeiling({ stage: 'x' }), {})
  const upstream = (): string | null => null
  assert.equal(withPrepassRequestCeiling({ stage: 'x', shouldStop: upstream }).shouldStop, upstream)
})

test('matrix plan: speculative /:id fallbacks over a 250-route static surface are capped and ranked after bound slots', () => {
  const plan = buildMatrixSweepPlan({
    routes: ROUTES,
    ledger: seededLedger(),
    catalog: new WireTemplateCatalog(),
    personas: personasFromGridPrincipals(PRINCIPALS),
  })
  const isUnbound = (reason: string): boolean => reason.endsWith(MATRIX_SWEEP_UNBOUND_FALLBACK_TAG)
  const unbound = plan.slots.filter(s => isUnbound(s.reason))
  const bound = plan.slots.filter(s => s.request.path.startsWith('/api/projects/'))
  assert.ok(bound.length >= 1, 'entity-bound route keeps its slot')
  assert.ok(bound.every(s => !isUnbound(s.reason)))
  const monoBound = plan.slots.filter(
    s => s.request.path.startsWith('/api/mono/') && !isUnbound(s.reason),
  )
  assert.equal(
    monoBound.length,
    0,
    'a `:id` placeholder never binds an `id`-kind ledger entry to an unrelated route',
  )
  assert.ok(unbound.length >= 1, 'speculative fallback is ranked + capped, not deleted')
  const frames = new Set(plan.slots.map(s => s.attackerPersona)).size
  assert.ok(
    unbound.length <= frames * MATRIX_SWEEP_UNBOUND_FALLBACK_DEFAULTS.ceiling,
    `unbound=${unbound.length}`,
  )
  const lastBound = Math.max(...bound.map(s => plan.slots.indexOf(s)))
  const firstUnbound = Math.min(...unbound.map(s => plan.slots.indexOf(s)))
  assert.ok(lastBound < firstUnbound, 'every evidence-bound slot runs before any speculative one')
  const capSkips = plan.skipped.filter(s => s.reason === 'unbound_fallback_cap')
  assert.ok(capSkips.length >= 1, 'cap emits structured skip telemetry')
})

/**
 * The agentic RunSession order: the shared pre-swarm stage sweeps under the pre-investigator slot stop (as
 * `runSessionPreSwarmStage` wires it over the run row), THEN the engine launches with the frozen `preSwarm` handoff.
 */
async function runEngine(phase0Spent: number) {
  let spent = phase0Spent,
    monoSends = 0,
    blindIdProbes = 0,
    sweepEndSpent = phase0Spent
  const turns: number[] = [],
    events: string[] = []
  const runStop = () => (spent >= RUN_BUDGET ? 'budget_exhausted' : null)
  const onEvent = (kind: string) => {
    events.push(kind)
  }
  const transport: Option7EngineDeps['transport'] = async req => {
    spent += 1
    if (req.path.startsWith('/api/mono/')) {
      monoSends += 1
      if (/\/module\d+\/[^/]+$/.test(req.path)) blindIdProbes += 1 // un-observed template hydrated with a fallback id
      return { status: 404, exchangeId: `ex_${spent}`, bodyText: '{}' }
    }
    return { status: 200, exchangeId: `ex_${spent}`, bodyText: '{"ok":true}' }
  }
  const personaLedger = seededLedger(),
    wireCatalog = new WireTemplateCatalog()
  const slot = resolveMatrixSweepSlotStop({
    runStop,
    deadlineMs: Number.POSITIVE_INFINITY,
    now: Date.now,
    budgetRequests: RUN_BUDGET,
    spentRequests: () => spent,
    onEvent,
  })
  const pipeline = await runOption7MatrixSweepPipeline({
    allowedOrigins: [ORIGIN],
    routes: ROUTES,
    principals: PRINCIPALS,
    transport,
    wireCatalog,
    personaLedger,
    shouldStop: slot.shouldStop,
    confirmShouldStop: runStop,
    onEvent,
  })
  const deps: Option7EngineDeps = {
    hostRolePremises: [],
    runId: `run_prepass_reserve_${phase0Spent}`,
    routes: ROUTES,
    principals: PRINCIPALS,
    allowedOrigins: [ORIGIN],
    assetConcurrency: 1,
    maxTurnsPerBranch: 2,
    personaLedger,
    wireCatalog,
    preSwarm: { matrixSweep: pipeline.result, confirmed: [], autorizeDossiers: [] },
    shouldStop: runStop,
    onEvent,
    transport,
    verifier: async () => ({ verified: false, reason: 'control and variant identical' }),
    turnDriver: async req => {
      if (turns.length === 0) sweepEndSpent = spent // first LLM turn: every deterministic pre-investigator stage is done
      turns.push(req.turn)
      return [{ tool: 'complete' }]
    },
  }
  await runOption7V9Engine(deps)
  return { spent, monoSends, blindIdProbes, sweepEndSpent, turns, events }
}

test('engine: 250 static /:id routes + budgetRequests 800 never exhaust the run before the investigator takes a turn', async () => {
  const out = await runEngine(238) // the org-in-a-box Phase-0 spend
  const { ceiling, reservedForAgent } = resolvePrepassRequestCeiling({
    runBudgetRequests: RUN_BUDGET,
  })!
  assert.ok(out.turns.length > 0, 'investigator took at least one turn')
  assert.ok(out.spent < RUN_BUDGET, `spent=${out.spent}`)
  // a slot may finish its in-flight variant/anon/victim arms after the ceiling trips
  assert.ok(out.sweepEndSpent <= ceiling + 4, `pre-investigator spend=${out.sweepEndSpent}`)
  assert.ok(
    RUN_BUDGET - out.sweepEndSpent >= reservedForAgent - 4,
    'agentic reserve intact when the investigator starts',
  )
  assert.ok(
    out.blindIdProbes <= 2 * MATRIX_SWEEP_UNBOUND_FALLBACK_DEFAULTS.ceiling,
    `blind /:id probes=${out.blindIdProbes}`,
  )
})

test('engine: a Phase-0 that already used the pre-investigator share leaves the sweep 0 requests and the agent its reserve', async () => {
  const ceiling = resolvePrepassRequestCeiling({ runBudgetRequests: RUN_BUDGET })!.ceiling
  const out = await runEngine(ceiling)
  assert.ok(out.events.includes('run.prepass_request_ceiling'), 'structured ceiling event emitted')
  assert.equal(out.monoSends, 0)
  assert.ok(out.sweepEndSpent <= ceiling + 4, `pre-investigator spend=${out.sweepEndSpent}`)
  assert.ok(out.turns.length > 0, 'investigator still runs')
  assert.ok(out.spent < RUN_BUDGET, `spent=${out.spent}`)
})

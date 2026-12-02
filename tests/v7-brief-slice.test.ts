/**
 * v7 brief-slice + precision guard.
 *
 * Completes the white-box evidence hop and adds the reviewer's diminishing-returns guard:
 *
 *   1. Phase-0 `codeSlice` hypotheses persist a bounded slice (+ deduped `guardDiff`) on the
 *      `det_lead` fact;
 *   2. a `(normalizedRoute, vulnClass)` pair is re-investigated at most twice unless a chain
 *      primitive / parent evidence unlocks another pass;
 *   3. the deterministic floor's lead ranking is unchanged by the slice payload.
 *
 * No benchmark app, seed, route or truth file is consulted; fixtures are synthetic.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test } from 'node:test'

import {
  KOVO_VERIFY_HELPER_GUIDANCE_MAX_BYTES,
  KOVO_VERIFY_SPEC_SHAPE,
  formatReplaySpecValidationIssues,
  kovoVerifyHelperGuidance,
  kovoVerifyPromptHint,
} from '../src/server/runtime/agent/agent-session.ts'
import { declarativeReplaySpecSchema } from '../src/replay-spec.ts'
import {
  CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS,
  CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS,
  Execution,
  MULTI_STEP_ASSIGNMENT_MAX_TURNS,
  MULTI_STEP_ASSIGNMENT_MIN_TURNS,
  REINVESTIGATION_CAP,
  ReinvestigationGuard,
  SINGLE_STEP_ASSIGNMENT_MAX_TURNS,
  SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS,
  isMultiStepAssignment,
  planAssignmentBudget,
} from '../src/server/execution.ts'
import {
  DET_LEAD_CODE_SLICE_MAX_BYTES,
  codeToRuntimeLead,
  graphLeadTargets,
  seedCodeToRuntimeLeads,
} from '../src/server/graph-leads.ts'
import type { CodeDataflowSlice, CodeToRuntimeHypothesis } from '../src/server/discovery/graph/program-graph.ts'
import type { Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://brief.slice.test'
const ADMIN_ROUTE = 'PATCH /v3/admin/users/:id'

function internals(execution: Execution): Record<string, any> {
  return execution as unknown as Record<string, any>
}

/** Deterministic four-hop slice with an explicit sibling `missing_guard` contrast. */
function adminSlice(overrides: Partial<CodeDataflowSlice> = {}): CodeDataflowSlice {
  return {
    route: ADMIN_ROUTE,
    mounts: ['/v3'],
    methods: ['PATCH'],
    input: { params: ['role'] },
    auth: 'unguarded',
    guards: [],
    root: 'services/admin/src/',
    hops: [
      { at: 'routes.ts:14', kind: 'route' },
      { at: 'controllers/users.ts:5' },
      { at: 'services/user-service.ts:4' },
      { at: 'repos/user-repo.ts:4' },
    ],
    sink: { at: 'repos/user-repo.ts:4', kind: 'db_query' },
    guardDiff: [{
      kind: 'missing_guard',
      guard: 'admin',
      symbol: 'requireAdmin',
      sibling: 'PATCH /v4/admin/resource-1/:id',
      at: 'routes.generated.runtime.ts:5',
    }],
    ...overrides,
  }
}

function adminHypothesis(index = 1): CodeToRuntimeHypothesis & { codeSlice?: CodeDataflowSlice } {
  return {
    id: `hyp-admin-${index}`,
    kind: 'admin_route_missing_admin_guard',
    severity: 'high',
    confidence: 0.82,
    framework: 'express',
    method: 'PATCH',
    path: '/v3/admin/users/:id',
    file: 'services/admin/src/routes.ts',
    line: 14,
    sinkKind: 'db_query',
    routeId: 'route-admin-1',
    rationale: 'Privileged route has no admin/RBAC middleware in its mounted chain.',
    evidence: ['missing_guard=admin requireAdmin@routes.generated.runtime.ts:5'],
    probeClass: 'auth_bypass',
    codeSlice: adminSlice(),
  }
}

async function approvedRun(storage: Store) {
  const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 3, budgetRequests: 900 })
  storage.updateRun(setup.runId, { phase: 'investigation', status: 'running' })
  const run = storage.run(setup.runId)
  const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'v7 brief-slice fixture', 'exercise brief wiring', {
    sourceOrigins: [ORIGIN],
  })
  const assignment = storage.updateWorker(worker.id, { status: 'running', lease: randomUUID() })!
  return { runId: setup.runId, run: storage.run(setup.runId), assignment }
}

// ============================================================================
// 1. Persistence: bounded slice + deduped guardDiff on the det_lead fact
// ============================================================================

test('phase-0 code slices persist bounded, deduped and idempotently on det_lead facts', async t => {
  const { storage } = makeStore(t, 'kovo-v7-brief-db-')
  const { run, assignment } = await approvedRun(storage)
  const execution = new Execution(storage)
  t.after(() => execution.stop())

  const seeded = internals(execution).seedCodeToRuntimeLeads(run, assignment, [adminHypothesis()])
  assert.equal(seeded, 1)

  const fact = storage.listFacts(run.id, { includeTainted: false, limit: 20 })
    .find(entry => entry.data?.hypothesisId === 'hyp-admin-1')
  assert.ok(fact, 'the hypothesis became a det_lead fact')
  const data = fact!.data as Record<string, unknown>
  const slice = data.codeSlice as CodeDataflowSlice
  assert.ok(slice, 'the fact carries the code slice')
  assert.equal(slice.route, ADMIN_ROUTE)
  assert.ok(slice.hops.length >= 4, 'the four-hop chain survives persistence')
  assert.ok(Buffer.byteLength(JSON.stringify(slice), 'utf8') <= DET_LEAD_CODE_SLICE_MAX_BYTES)
  assert.ok(Number(data.codeSliceBytes) <= DET_LEAD_CODE_SLICE_MAX_BYTES)
  const guardDiff = data.guardDiff as Array<{ guard: string; symbol: string }> | undefined
  const sliceDiffs = slice.guardDiff ?? []
  assert.equal(sliceDiffs.length, 1, 'the slice keeps exactly one deduped guard diff')
  assert.equal(sliceDiffs[0].guard, 'admin')
  assert.equal(sliceDiffs[0].symbol, 'requireAdmin')
  if (guardDiff) {
    assert.equal(guardDiff.length, 1, 'the optional mirror is deduped too')
    assert.equal(guardDiff[0].guard, 'admin')
  }

  // Duplicate guard-diff entries are deduped by the persistence helper.
  const duplicated = codeToRuntimeLead({
    ...adminHypothesis(2),
    codeSlice: adminSlice({ guardDiff: [...adminSlice().guardDiff!, ...adminSlice().guardDiff!] }),
  })
  assert.equal((duplicated.data.codeSlice as CodeDataflowSlice).guardDiff?.length, 1)

  assert.equal(
    internals(execution).seedCodeToRuntimeLeads(run, storage.run(run.id), [adminHypothesis()]),
    0,
    're-seeding the same hypothesis never duplicates the lead',
  )
})

// ============================================================================
// 3. Precision guard: cap third investigation without new evidence
// ============================================================================

test('reinvestigation guard caps the third pass per route/class unless evidence unlocks it', () => {
  const guard = new ReinvestigationGuard()
  const key = `${ADMIN_ROUTE}|authz_matrix`
  assert.equal(guard.countFor(key), 0)
  assert.equal(guard.record(key).allowed, true)
  assert.equal(guard.record(key).allowed, true)

  const third = guard.record(key)
  assert.equal(third.allowed, false, 'third pass without new evidence is capped')
  assert.equal(third.capped, true)
  assert.equal(guard.countFor(key), REINVESTIGATION_CAP)
  assert.equal(guard.cappedCount(), 1)

  // Same route, different class is a different key and is allowed.
  assert.equal(guard.record(`${ADMIN_ROUTE}|sqli_boolean`).allowed, true)

  // A chain primitive / parent evidence unlocks another pass and is recorded.
  const unlocked = guard.record(key, true)
  assert.equal(unlocked.allowed, true)
  assert.equal(unlocked.unlocked, true)
  assert.equal(guard.countFor(key), 3)
  assert.equal(guard.record(key).allowed, false, 'after the unlocked pass the cap applies again')
})

// ============================================================================
// 5. Floor unchanged: the slice payload does not alter lead ranking
// ============================================================================

test('persisted slices do not change the floor lead ranking', async t => {
  const { storage } = makeStore(t, 'kovo-v7-brief-floor-db-')
  const { run, assignment } = await approvedRun(storage)
  const execution = new Execution(storage)
  t.after(() => execution.stop())

  const withSlice = adminHypothesis(1)
  const withoutSlice = adminHypothesis(2)
  delete (withoutSlice as { codeSlice?: CodeDataflowSlice }).codeSlice

  const leadWith = codeToRuntimeLead(withSlice)
  const leadWithout = codeToRuntimeLead(withoutSlice)
  assert.deepEqual(
    { runtime: leadWith.runtime, probeClass: leadWith.probeClass, summary: leadWith.summary },
    { runtime: leadWithout.runtime, probeClass: leadWithout.probeClass, summary: leadWithout.summary },
    'the slice is additive fact payload only',
  )

  internals(execution).seedCodeToRuntimeLeads(run, assignment, [withSlice, withoutSlice])
  const targets = graphLeadTargets(storage.listFacts(run.id, { includeTainted: false, limit: 40 }))
  assert.equal(targets.length, 1, 'same route/method dedupes to one floor target')
  assert.equal(targets[0].riskScore, 92, 'high severity keeps its floor risk score')
  assert.deepEqual(targets[0].params, [])
})

test('seedCodeToRuntimeLeads remains usable as a pure helper', async t => {
  const { storage } = makeStore(t, 'kovo-v7-brief-pure-db-')
  const { run, assignment } = await approvedRun(storage)
  const seeded = new Set<string>()
  const created = seedCodeToRuntimeLeads(storage, run, assignment, [adminHypothesis()], seeded, ORIGIN)
  assert.equal(created, 1)
  assert.equal(seeded.size, 1)
  assert.equal(seedCodeToRuntimeLeads(storage, run, assignment, [adminHypothesis()], seeded, ORIGIN), 0)
})

// ============================================================================
// 6. Spec-shape first-try guidance + exact repair feedback
// ============================================================================

test('kovo_verify guidance stays compact and KOVO_VERIFY_SPEC_SHAPE carries the required DeclarativeReplaySpec fields', () => {
  for (const required of ['severityRationale', 'steps[]', 'description', 'request{origin', 'request.persona']) {
    assert.ok(KOVO_VERIFY_SPEC_SHAPE.includes(required), `KOVO_VERIFY_SPEC_SHAPE names ${required}`)
  }
  const hint = kovoVerifyPromptHint()
  assert.ok(hint.includes('kovo_verify:'))
  assert.ok(hint.includes('prove_composite'))
  assert.ok(!hint.includes(KOVO_VERIFY_SPEC_SHAPE), 'prompt hint omits DeclarativeReplaySpec shape (pruned to repair turns)')
  const guidance = kovoVerifyHelperGuidance()
  assert.ok(guidance.includes('ctx.prove_composite'))
  assert.ok(!guidance.includes(KOVO_VERIFY_SPEC_SHAPE), 'helper guidance omits DeclarativeReplaySpec shape (pruned to repair turns)')
  assert.ok(
    Buffer.byteLength(guidance, 'utf8') <= KOVO_VERIFY_HELPER_GUIDANCE_MAX_BYTES,
    'helper guidance stays inside its prompt budget',
  )
})

test('schema rejection names the exact missing field and repeats the required shape', () => {
  const parsed = declarativeReplaySpecSchema.safeParse({
    version: 1,
    origin: ORIGIN,
    title: 'Missing severity rationale',
    category: 'injection',
    cwe: 'CWE-89',
    severity: 'high',
  })
  assert.equal(parsed.success, false)
  const text = formatReplaySpecValidationIssues(parsed.error!.issues)
  assert.match(text, /Missing required field\(s\): .*spec\.severityRationale/, 'the missing top-level field is named')
  assert.match(text, /spec\.steps/, 'the missing steps array is named')
  assert.ok(text.includes('Required shape: '), 'the repair turn repeats the full shape')
  assert.ok(text.includes('severityRationale'))

  // Step-level fields are named too (description / request.origin).
  const stepParsed = declarativeReplaySpecSchema.safeParse({
    version: 1,
    origin: ORIGIN,
    title: 'Step shape',
    category: 'injection',
    cwe: 'CWE-89',
    severity: 'high',
    severityRationale: 'Differential evidence shows injection.',
    impact: 'An attacker can read rows.',
    remediation: 'Parameterize the query.',
    recheckInstructions: 'Replay the same probe.',
    assertionsJq: '.probe.status == 200',
    steps: [{ id: 'probe', role: 'probe', request: { method: 'GET', pathAndQuery: '/api/items/1' } }],
  })
  assert.equal(stepParsed.success, false)
  const stepText = formatReplaySpecValidationIssues(stepParsed.error!.issues)
  assert.match(stepText, /spec\.steps\.0\.description: missing required field/)
  assert.match(stepText, /spec\.steps\.0\.request\.origin: missing required field/)
})

// ============================================================================
// 7. Turn cap: single-step is 18 (raised from 12 after the held-out turn-limit audit); race/multi-step/chain get 20–30
// ============================================================================

test('race and multi-step assignments get 20–30 turns; single-step stays bounded at 18', () => {
  const single = planAssignmentBudget({
    routes: ['/api/items/:id'],
    parentEvidenceIds: [],
    dependsOnStepIds: [],
    baseMaxTurns: 25,
    baseWallClockMs: 160_000,
  })
  assert.equal(single.kind, 'single_step')
  assert.equal(single.maxTurns, SINGLE_STEP_ASSIGNMENT_MAX_TURNS)
  assert.equal(single.wallClockMs, SINGLE_STEP_ASSIGNMENT_WALL_CLOCK_MS)

  const race = planAssignmentBudget({
    routes: ['/api/orders/:id'],
    parentEvidenceIds: [],
    dependsOnStepIds: [],
    multiStep: true,
    baseMaxTurns: 25,
    baseWallClockMs: 160_000,
  })
  assert.equal(race.kind, 'chain', 'multi-step keeps the long wall cap')
  assert.ok(race.maxTurns >= MULTI_STEP_ASSIGNMENT_MIN_TURNS && race.maxTurns <= MULTI_STEP_ASSIGNMENT_MAX_TURNS)
  assert.ok(race.maxTurns >= 20, 'a 20–29 turn race worker is no longer truncated at 12')
  assert.ok(race.wallClockMs >= CHAIN_ASSIGNMENT_MIN_WALL_CLOCK_MS)
  assert.ok(race.wallClockMs <= CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS)
  assert.equal(race.settlementTurn, race.maxTurns - 2)

  const chain = planAssignmentBudget({
    routes: ['/a', '/b'],
    parentEvidenceIds: ['fact-1'],
    dependsOnStepIds: [],
    baseMaxTurns: 40,
    baseWallClockMs: 200_000,
  })
  assert.equal(chain.kind, 'chain')
  assert.ok(chain.maxTurns >= 20 && chain.maxTurns <= 34)
  assert.ok(chain.wallClockMs <= CHAIN_ASSIGNMENT_MAX_WALL_CLOCK_MS)

  assert.equal(isMultiStepAssignment({ skills: ['bola-idor-race'] }), true)
  assert.equal(isMultiStepAssignment({
    title: 'det_lead upgrade · authz_matrix PATCH /v3/admin/users/:id',
    skills: ['bola-idor-race', 'false-positive-elimination'],
  }), false)
  assert.equal(isMultiStepAssignment({ title: 'Cross-persona BOLA/IDOR matrix' }), true)
  assert.equal(isMultiStepAssignment({ title: 'det_lead upgrade · authz_matrix PATCH /v3/admin/users/:id', category: 'broken-access-control' }), false)
  assert.equal(
    isMultiStepAssignment({
      title: 'det_lead upgrade · sqli_boolean POST /api/orders/:id',
      hypothesis: 'Reproduce it and chain it into a higher-impact finding.',
      category: 'injection',
      skills: ['injection-sqli-nosqli', 'false-positive-elimination'],
    }),
    false,
    'det_lead prose mentioning "chain" is still a single-step assignment',
  )
})

// ============================================================================
// 7b. Provider-stall metrics exposure
// ============================================================================

test('assignment throughput metrics expose providerStallTurns/Retries', async t => {
  const { storage } = makeStore(t, 'kovo-v7-brief-stall-db-')
  const { runId } = await approvedRun(storage)
  const execution = new Execution(storage)
  t.after(() => execution.stop())
  internals(execution).providerStallTurnsByRun.set(runId, 3)
  internals(execution).providerStallRetriesByRun.set(runId, 1)
  internals(execution).recordAssignmentMetrics(runId, 'test')
  const metrics = execution.getAssignmentThroughput(runId)
  assert.ok(metrics, 'throughput metrics are readable')
  assert.equal(metrics!.providerStallTurns, 3)
  assert.equal(metrics!.providerStallRetries, 1)
  const event = storage.eventsAfter(runId, 0, 500).find(e => e.kind === 'agentic.assignment_metrics')
  assert.ok(event, 'metrics are mirrored into a run event')
  assert.equal((event!.detail as Record<string, unknown>).providerStallRetries, 1)
})

/**
 * Stream A — grey-box world-graph crowding, planner stall/replanning, multi-hop early-exit, and
 * default persona isolation. Hermetic: in-memory/temp SQLite, loopback mock LLM, synthetic fixtures
 * with no app/route/tenant literals from any benchmark.
 *
 *  1. CapabilityLedger collapses re-sealed `opaque_object_ref` rows onto one canonical node, and the
 *     World Graph projection ranks every non-opaque capability strictly ahead of (capped) opaque refs.
 *  2. The LLM planner skips redundant zero-step rounds while the evidence watermark is unchanged and
 *     wakes (stall counter reset + highlighted `evidenceDelta`) on a new non-opaque capability or hop;
 *     `--no-llm` is untouched.
 *  3. `hardened_denial` never fires for multi-hop / chain-investigation worker prompts, but still fires
 *     for single-hop standalone probes.
 *  4. Generic grey-box steps in multi-tenant runs never default a peer/secondary-tenant or multi-tenant
 *     persona onto control/variant; explicit cross-tenant steps keep them.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import test, { type TestContext } from 'node:test'

import { CapabilityLedger, type AddCapabilityInput } from '../src/server/capability-ledger.ts'
import {
  buildWorldGraphSnapshot,
  collectWorldGraphFromStore,
  rankCapabilitiesForPlanner,
  serializeWorldGraph,
  type WorldGraphCapability,
  type WorldGraphSnapshot,
} from '../src/server/discovery/graph/world-graph.ts'
import { observePlannerEvidence, planWithWorldGraph, plannerMessages } from '../src/server/llm-planner.ts'
import { selectGreyBoxChainPersonas } from '../src/server/orchestration/planner/greybox-multihop.ts'
import {
  earlyExitEligible,
  workerInvestigationPrompt,
  type RouteObservationSnapshot,
} from '../src/server/runtime/agent/agent-prompts.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN_A = 'https://api.service.example.invalid'
const ORIGIN_B = 'https://edge.service.example.invalid'
const digest = (seed: number) => seed.toString(16).padStart(64, '0')

function capInput(overrides: Partial<AddCapabilityInput> & Pick<AddCapabilityInput, 'capId' | 'kind'>): AddCapabilityInput {
  return {
    provenance: 'runtime_discovery', tenantScope: 'tenant_one', actorPersona: 'attacker_low', serviceOrigin: ORIGIN_A,
    surface: 'http', artifactDigest: digest(1), artifactSummary: 'synthetic sealed handle', createdAtMs: 1_000,
    ...overrides,
  }
}

// ---------------------------------------------------------------------------
// Fix 1 — capability_nodes dedup + non-opaque-first world-graph ranking
// ---------------------------------------------------------------------------

test('Fix 1: re-sealed opaque_object_ref collapses onto one canonical node; distinct tuples and non-opaque lineage rows are kept', () => {
  const ledger = new CapabilityLedger(':memory:', { runId: 'run-dedup' })
  try {
    const first = ledger.addCapability(capInput({ capId: 'cap:hop_r1:ref', kind: 'opaque_object_ref', createdAtMs: 1_000 }))
    for (let i = 2; i <= 90; i += 1) {
      const again = ledger.addCapability(capInput({ capId: `cap:hop_r${i}:ref`, kind: 'opaque_object_ref', createdAtMs: 1_000 + i }))
      assert.equal(again.capId, first.capId, 'duplicate canonical tuple returns the canonical node')
    }
    assert.equal(ledger.listCapabilities({ kind: 'opaque_object_ref' }).length, 1, '90 re-seals of one artifact persist exactly one row')
    assert.equal(ledger.getCapability('cap:hop_r2:ref'), null, 'duplicate capId is never inserted')

    // A different tenant / actor / origin / artifact is a different capability.
    ledger.addCapability(capInput({ capId: 'cap:hop_t2:ref', kind: 'opaque_object_ref', tenantScope: 'tenant_two' }))
    ledger.addCapability(capInput({ capId: 'cap:hop_p2:ref', kind: 'opaque_object_ref', actorPersona: 'attacker_other' }))
    ledger.addCapability(capInput({ capId: 'cap:hop_o2:ref', kind: 'opaque_object_ref', serviceOrigin: ORIGIN_B }))
    ledger.addCapability(capInput({ capId: 'cap:hop_d2:ref', kind: 'opaque_object_ref', artifactDigest: digest(2) }))
    assert.equal(ledger.listCapabilities({ kind: 'opaque_object_ref' }).length, 5)

    // Non-opaque kinds keep per-hop rows: their capIds anchor derived/value-binding causal lineage.
    ledger.addCapability(capInput({ capId: 'cap:hop_s1:session', kind: 'identity_session', artifactDigest: digest(9) }))
    ledger.addCapability(capInput({ capId: 'cap:hop_s2:session', kind: 'identity_session', artifactDigest: digest(9), createdAtMs: 2_000 }))
    assert.equal(ledger.listCapabilities({ kind: 'identity_session' }).length, 2)

    // Same capId is still a hard duplicate error (unchanged contract).
    assert.throws(() => ledger.addCapability(capInput({ capId: 'cap:hop_r1:ref', kind: 'opaque_object_ref' })), /already exists/)
  } finally {
    ledger.close()
  }
})

test('Fix 1: rankCapabilitiesForPlanner keeps signing_material / identity_session / scoped_token ahead of heavy opaque volume', () => {
  const opaque: WorldGraphCapability[] = Array.from({ length: 3177 }, (_, i) => ({
    capId: `cap:hop_o${i}:ref`, kind: 'opaque_object_ref', surface: 'http', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_one',
  }))
  const highValue: WorldGraphCapability[] = [
    { capId: 'cap:hop_k:key', kind: 'signing_material', surface: 'http', serviceOrigin: ORIGIN_B, tenantScope: 'tenant_one' },
    { capId: 'cap:hop_s:session', kind: 'identity_session', surface: 'idp', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_one' },
    { capId: 'cap:hop_t:tok', kind: 'scoped_token', surface: 'http', serviceOrigin: ORIGIN_B, tenantScope: 'tenant_one' },
    { capId: 'cap:hop_h:state', kind: 'state_handle', surface: 'async_job', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_one' },
  ]
  const ranked = rankCapabilitiesForPlanner([...opaque.slice(0, 1500), ...highValue, ...opaque.slice(1500)], { limit: 16 })
  assert.deepEqual(ranked.slice(0, 4).map(c => c.kind), ['signing_material', 'identity_session', 'scoped_token', 'state_handle'])
  assert.ok(ranked.filter(c => c.kind === 'opaque_object_ref').length <= 4, 'opaque refs are capped')
  assert.ok(ranked.length <= 16)
  assert.deepEqual(rankCapabilitiesForPlanner(opaque, { opaqueCap: 0 }), [], 'opaqueCap=0 drops all opaque refs')
})

test('Fix 1: store-backed World Graph projection dedups + ranks so sealed capabilities survive opaque flooding and byte pruning', async (t: TestContext) => {
  const { storage } = makeStore(t, 'kovo-gb-wg-crowd-')
  const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN_A, ORIGIN_B], environment: 'public' })
  const ledger = storage.capabilityLedger(runId)
  // Early high-value capabilities, then a flood of 49 distinct opaque artifacts re-sealed many times.
  ledger.addCapability(capInput({ capId: 'cap:hop_k1:key', kind: 'signing_material', serviceOrigin: ORIGIN_B, artifactDigest: digest(7001), createdAtMs: 10 }))
  ledger.addCapability(capInput({ capId: 'cap:hop_s1:session', kind: 'identity_session', artifactDigest: digest(7002), createdAtMs: 11 }))
  ledger.addCapability(capInput({ capId: 'cap:hop_t1:tok', kind: 'scoped_token', serviceOrigin: ORIGIN_B, artifactDigest: digest(7003), createdAtMs: 12 }))
  let ts = 100
  for (let round = 0; round < 8; round += 1) {
    for (let artifact = 0; artifact < 49; artifact += 1) {
      ledger.addCapability(capInput({ capId: `cap:hop_x${round}_${artifact}:ref`, kind: 'opaque_object_ref', artifactDigest: digest(100 + artifact), createdAtMs: ts++ }))
    }
  }
  assert.equal(ledger.listCapabilities({ kind: 'opaque_object_ref' }).length, 49, '392 opaque writes collapse to 49 canonical rows')

  const snapshot = collectWorldGraphFromStore(storage, run, { approvedOrigins: [ORIGIN_A, ORIGIN_B] })
  const kinds = (snapshot.capabilities ?? []).map(c => c.kind)
  assert.deepEqual(kinds.slice(0, 3), ['signing_material', 'identity_session', 'scoped_token'], 'high-value capabilities lead the projection')
  assert.ok(kinds.filter(k => k === 'opaque_object_ref').length <= 4, 'opaque refs are capped in the projection')

  // Under byte pressure the serializer pops from the tail: sealed capabilities are the last to go.
  const tight = JSON.parse(serializeWorldGraph(snapshot, 1500)) as WorldGraphSnapshot
  const tightKinds = (tight.capabilities ?? []).map(c => c.kind)
  if (tightKinds.length > 0) assert.equal(tightKinds[0], 'signing_material')
  assert.ok(!tightKinds.includes('opaque_object_ref') || tightKinds.includes('signing_material'), 'opaque never survives ahead of sealed capabilities')
})

// ---------------------------------------------------------------------------
// Fix 2 — evidence watermark: suppress zero-step polling, wake on new evidence
// ---------------------------------------------------------------------------

function baseSnapshot(runId: string, capabilities: WorldGraphCapability[] = [], openChainHop = 1): WorldGraphSnapshot {
  return {
    ...buildWorldGraphSnapshot({ runId, approvedOrigins: [ORIGIN_A, ORIGIN_B], endpoints: [], exchanges: [], apiDependencies: [], ledgerEdges: [], capabilities: [], facts: [] }),
    capabilities,
    openChains: [{ id: 'fact-chain-1', origin: ORIGIN_A, declaredHops: 3, maxVerifiedHop: openChainHop, attempts: 1 }],
  }
}

function chatSse(text: string): string {
  const chunk = {
    id: 'chatcmpl-1', object: 'chat.completion.chunk', model: 'mock-model',
    choices: [{ index: 0, delta: { role: 'assistant', content: text }, finish_reason: 'stop' }],
    usage: { prompt_tokens: 40, completion_tokens: 20, total_tokens: 60 },
  }
  return `data: ${JSON.stringify(chunk)}\n\ndata: [DONE]\n\n`
}

/** Loopback mock model endpoints are plaintext HTTP: opt in to the local-model egress allowance for this test only. */
function allowLocalModel(t: TestContext): void {
  const prev = process.env.KOVO_ALLOW_LOCAL_MODEL
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  t.after(() => {
    if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = prev
  })
}

async function mockPlannerServer(t: TestContext, answer: (callIdx: number) => string) {
  allowLocalModel(t)
  const bodies: string[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      bodies.push(Buffer.concat(chunks).toString('utf8'))
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.end(chatSse(answer(bodies.length - 1)))
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => { server.close() })
  return { endpoint: `http://127.0.0.1:${(server.address() as { port: number }).port}/v1`, bodies }
}

function mockProfile(endpoint: string, id: string): ResolvedModelProfile {
  return {
    id, name: 'Mock Planner Profile', endpoint, model: 'mock-model', protocol: 'chat-completions', key: 'sk-test-planner-000000',
    priority: 200, enabled: true, contextWindow: 128_000, maxTokens: 16_384, thinkingLevel: 'medium', roleAffinity: 'any',
    inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0, healthState: 'closed', cooldownUntil: null, lastError: null,
  }
}

const EMPTY_ANSWER = JSON.stringify({ summary: 'No observed unconfirmed surface remains.', done: false, cancelStepIds: [], newSteps: [] })
const STEP_ANSWER = JSON.stringify({
  summary: 'Chain the new capability.', done: false, cancelStepIds: [],
  newSteps: [{ title: 'Present sealed signing material downstream', hypothesis: 'Verify the downstream signed route with control vs variant.', category: 'broken-access-control', priority: 90, origins: [ORIGIN_B], skills: ['multihop-chains'], dependsOnFactIds: [], dependsOnStepIds: [] }],
})

test('Fix 2: zero-step rounds at an unchanged evidence watermark are suppressed (no provider call), then a new non-opaque capability wakes a replanning round with a highlighted delta', async (t: TestContext) => {
  const runId = 'run-gb-watermark-wake'
  const srv = await mockPlannerServer(t, idx => (idx === 0 ? EMPTY_ANSWER : STEP_ANSWER))
  const profiles = [mockProfile(srv.endpoint, 'p-watermark-wake')]
  const opaqueOnly = [{ capId: 'cap:hop_o1:ref', kind: 'opaque_object_ref', surface: 'http', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_one' }]
  const common = { runId, goal: 'Verify authorization boundaries', approvedOrigins: [ORIGIN_A, ORIGIN_B], profiles, remainingStepCap: 4 }

  const r1 = await planWithWorldGraph({ ...common, roundNo: 1, snapshot: baseSnapshot(runId, opaqueOnly) })
  assert.equal(r1.providerCalls, 1)
  assert.equal(r1.newSteps.length, 0)
  assert.equal(r1.suppressed, undefined)
  assert.equal(r1.evidence?.consecutiveEmptyRounds, 1)

  // Identical evidence (even with more opaque refs — opaque IDs are not evidence) -> no LLM call.
  const moreOpaque = [...opaqueOnly, { ...opaqueOnly[0]!, capId: 'cap:hop_o2:ref', endpoint: '/v1/items/:id' }]
  for (let round = 2; round <= 5; round += 1) {
    const r = await planWithWorldGraph({ ...common, roundNo: round, snapshot: baseSnapshot(runId, moreOpaque) })
    assert.equal(r.suppressed, true, `round ${round} suppressed`)
    assert.equal(r.providerCalls, 0)
    assert.equal(r.mode, 'llm')
    assert.equal(r.parseError, null)
    assert.deepEqual(r.newSteps, [])
    assert.equal(r.evidence?.consecutiveEmptyRounds, round)
  }
  assert.equal(srv.bodies.length, 1, 'exactly one provider call across 5 stalled rounds')

  // A worker seals signing_material -> watermark bumps, stall counter resets, planner is woken with the delta.
  const sealed = [...moreOpaque, { capId: 'cap:hop_k9:key', kind: 'signing_material', surface: 'http', serviceOrigin: ORIGIN_B, tenantScope: 'tenant_one', endpoint: '/v1/keys' }]
  const wake = await planWithWorldGraph({ ...common, roundNo: 6, snapshot: baseSnapshot(runId, sealed) })
  assert.equal(wake.suppressed, undefined)
  assert.equal(wake.providerCalls, 1)
  assert.equal(wake.newSteps.length, 1)
  assert.equal(wake.evidence?.wake, true)
  assert.equal(wake.evidence?.consecutiveEmptyRounds, 0, 'diminishing-returns counter reset on new evidence')
  assert.equal(srv.bodies.length, 2)
  const wakeBody = srv.bodies[1]!
  assert.ok(wakeBody.includes('EVIDENCE WAKE'), 'system prompt highlights the wake')
  assert.ok(wakeBody.includes('evidenceDelta') && wakeBody.includes('signing_material'), 'header carries the new capability delta')
})

test('Fix 2: hop advancement and ledger hop edges wake the planner; the first observation is a baseline; provider failures never mark a stall', () => {
  const runId = 'run-gb-watermark-hops'
  const first = observePlannerEvidence(runId, baseSnapshot(runId, [], 1))
  assert.equal(first.wake, false, 'first observation is the baseline')
  assert.equal(observePlannerEvidence(runId, baseSnapshot(runId, [], 1)).wake, false)
  const advanced = observePlannerEvidence(runId, baseSnapshot(runId, [], 2))
  assert.equal(advanced.wake, true)
  assert.equal(advanced.delta?.hopAdvanced, true)
  assert.equal(advanced.delta?.maxVerifiedHop, 2)
  assert.ok(advanced.revision > first.revision, 'revision is monotonic')
  // A regression of the sampled hop depth is never progress (monotonic watermark).
  assert.equal(observePlannerEvidence(runId, baseSnapshot(runId, [], 1)).wake, false)
  const withEdge: WorldGraphSnapshot = { ...baseSnapshot(runId, [], 2), edges: [{ id: 'edge-1', source: 'capability_ledger', fromOrigin: ORIGIN_A, from: 'attacker value_binding', toOrigin: ORIGIN_B, to: 'identity_session http', crossOrigin: true, hostVerified: true }] }
  const edgeWake = observePlannerEvidence(runId, withEdge)
  assert.equal(edgeWake.wake, true)
  assert.equal(edgeWake.delta?.newLedgerHops, 1)
})

test('Fix 2: a provider failure on a stalled run is retried (never suppressed) and --no-llm stays a pure zero-call deterministic floor', async (t: TestContext) => {
  const runId = 'run-gb-watermark-nollm'
  const snapshot = baseSnapshot(runId)
  const floor1 = await planWithWorldGraph({ runId, goal: 'g', roundNo: 1, snapshot, approvedOrigins: [ORIGIN_A], profiles: [], remainingStepCap: 4, noLlm: true })
  const floor2 = await planWithWorldGraph({ runId, goal: 'g', roundNo: 2, snapshot, approvedOrigins: [ORIGIN_A], profiles: [], remainingStepCap: 4, noLlm: true })
  for (const floor of [floor1, floor2]) {
    assert.equal(floor.mode, 'deterministic-fallback')
    assert.equal(floor.providerCalls, 0)
    assert.equal(floor.suppressed, undefined)
    assert.equal(floor.evidence, undefined, '--no-llm never touches the watermark')
  }
  assert.deepEqual(floor2.newSteps, floor1.newSteps, 'deterministic floor is unchanged round over round')

  // Unhealthy endpoint: provider errors are retried each round (a failure is not a zero-step answer).
  allowLocalModel(t)
  const failRun = 'run-gb-watermark-fail'
  const dead = mockProfile('http://127.0.0.1:9/v1', 'p-watermark-dead')
  const a = await planWithWorldGraph({ runId: failRun, goal: 'g', roundNo: 1, snapshot: baseSnapshot(failRun), approvedOrigins: [ORIGIN_A], profiles: [dead], remainingStepCap: 2 })
  assert.equal(a.parseError?.stage, 'provider')
  const b = await planWithWorldGraph({ runId: failRun, goal: 'g', roundNo: 2, snapshot: baseSnapshot(failRun), approvedOrigins: [ORIGIN_A], profiles: [dead], remainingStepCap: 2 })
  assert.equal(b.suppressed, undefined)
  assert.ok(b.providerCalls >= 1)
  t.diagnostic('provider failures are never treated as a stall')
})

test('Fix 2: plannerMessages is unchanged without an evidence delta (prompt contract) and carries it when present', () => {
  const snapshot = baseSnapshot('run-gb-msgs')
  const input = { runId: 'run-gb-msgs', goal: 'g', roundNo: 1, snapshot, approvedOrigins: [ORIGIN_A], profiles: [], remainingStepCap: 2 }
  const plain = plannerMessages(input, '{}', 2)
  assert.deepEqual(plannerMessages(input, '{}', 2, null), plain)
  assert.ok(!plain.systemPrompt.includes('EVIDENCE WAKE') && !plain.user.includes('evidenceDelta'))
  const woke = plannerMessages(input, '{}', 2, { newCapabilities: [{ kind: 'identity_session', surface: 'idp', origin: ORIGIN_A }], newLedgerHops: 0, maxVerifiedHop: 1, hopAdvanced: false, newAnomalies: 0, newConfirmed: 0 })
  assert.ok(woke.systemPrompt.includes('EVIDENCE WAKE'))
  assert.ok(woke.user.includes('"evidenceDelta"') && woke.user.includes('identity_session'))
})

// ---------------------------------------------------------------------------
// Fix 3 — no hardened_denial early exit on multi-hop / chain investigations
// ---------------------------------------------------------------------------

function denialEvidence(): RouteObservationSnapshot {
  return {
    attempts: 4, distinctAttempts: 4, distinctPaths: 2, distinctParams: 2, distinctBodies: 1, anomalyCount: 0,
    statuses: [401, 403, 401, 403], denialStatuses: [401, 403, 401, 403], stateChangeAttempts: 0, staticCatchAll: false,
    refutedHypotheses: 0, routes: [],
  }
}

function promptFor(step: { title: string; hypothesis: string; skills: string[]; dependsOnStepIds?: string[] }): string {
  return workerInvestigationPrompt({
    goal: 'Verify authorization boundaries', origins: [ORIGIN_A], capabilityTier: 2, maxTurns: 30,
    step: { id: 'step-1', category: 'broken-access-control', ...step },
  })
}

test('Fix 3: 4x 401/403 never triggers hardened_denial on a multi-hop chain worker prompt, but still does for a single-hop standalone probe', () => {
  const chainPrompt = promptFor({
    title: 'Minted token escalation chain',
    hypothesis: 'Hop 1 (POST /v1/session) -> Hop 2 (POST /v1/tokens) -> Hop 3 (GET /v1/admin/reports) using the minted token.',
    skills: ['multihop-chains', 'chain-primitives'],
  })
  const chain = earlyExitEligible({ evidence: denialEvidence(), turnsUsed: 5, maxTurns: 30, assignmentText: chainPrompt })
  assert.deepEqual(chain, { eligible: false, blockedBy: 'chain_prerequisites_pending' })

  // Continuation steps (dependsOnStepIds) are chain investigations too, via the same authoritative classifier.
  const continuation = promptFor({ title: 'Continue verified hops', hypothesis: 'Present the sealed handle to the next endpoint.', skills: ['access-control-bola-bfla'], dependsOnStepIds: ['step-0'] })
  assert.equal(earlyExitEligible({ evidence: denialEvidence(), turnsUsed: 5, maxTurns: 30, assignmentText: continuation }).eligible, false)

  const singlePrompt = promptFor({ title: 'Admin report access boundary', hypothesis: 'Verify GET /v1/admin/reports denies low-privilege personas.', skills: ['access-control-bola-bfla'] })
  const single = earlyExitEligible({ evidence: denialEvidence(), turnsUsed: 5, maxTurns: 30, assignmentText: singlePrompt })
  assert.equal(single.eligible && single.reason, 'hardened_denial')

  // No prompt / non-JSON prompt keeps the legacy behaviour.
  const legacy = earlyExitEligible({ evidence: denialEvidence(), turnsUsed: 5, maxTurns: 30 })
  assert.equal(legacy.eligible && legacy.reason, 'hardened_denial')
  const plainText = earlyExitEligible({ evidence: denialEvidence(), turnsUsed: 5, maxTurns: 30, assignmentText: 'plain investigation text' })
  assert.equal(plainText.eligible && plainText.reason, 'hardened_denial')

  // A confirmed proof still exits a chain investigation (only the denial shortcut is disabled).
  const proved = earlyExitEligible({ evidence: denialEvidence(), turnsUsed: 5, maxTurns: 30, assignmentText: chainPrompt, proofConfirmed: true })
  assert.equal(proved.eligible && proved.reason, 'proof_confirmed')
})

// ---------------------------------------------------------------------------
// Fix 4 — generic grey-box steps never default peer/secondary-tenant personas
// ---------------------------------------------------------------------------

const ROSTER = [
  { handle: 'member_b', roleLabel: 'member', tenantRef: 'org_b', privilege: 'member', configIndex: 0 },
  { handle: 'viewer_b', roleLabel: 'viewer', tenantRef: 'org_b', privilege: 'viewer', configIndex: 1 },
  { handle: 'dual_member', roleLabel: 'member [memberships=org_a:member,org_b:member]', tenantRef: null, privilege: 'member', configIndex: 2 },
  { handle: 'member_a', roleLabel: 'member', tenantRef: 'org_a', privilege: 'member', configIndex: 3 },
  { handle: 'admin_a', roleLabel: 'admin', tenantRef: 'org_a', privilege: 'elevated', configIndex: 4 },
]
const PEER_OR_MULTI = new Set(['member_b', 'viewer_b', 'dual_member'])

test('Fix 4: generic grey-box investigation in a multi-tenant run defaults to attacker-side primary-tenant personas only', () => {
  const generic = {
    title: 'Project listing and search inspection for org_a',
    hypothesis: 'Inspect the org_a project listing and search endpoints for an access boundary gap.',
    category: 'broken-access-control',
  }
  const sel = selectGreyBoxChainPersonas({ personas: ROSTER, step: generic, capabilityTier: 2 })
  assert.equal(sel.controlPersona?.handle, 'member_a')
  assert.ok(!sel.variantPersona || !PEER_OR_MULTI.has(sel.variantPersona.handle), `variant ${sel.variantPersona?.handle} must not be a peer/secondary-tenant persona`)
  assert.notEqual(sel.variantPersona?.handle, 'admin_a', 'variant stays non-elevated')

  // Explicitly-named persona and explicit cross-tenant / BOLA steps keep peer personas.
  const named = selectGreyBoxChainPersonas({ personas: ROSTER, step: { ...generic, hypothesis: `${generic.hypothesis} [acting_persona=viewer_b]` }, capabilityTier: 2 })
  assert.equal(named.variantPersona?.handle, 'viewer_b', 'explicit acting_persona tag is honoured')
  const crossTenant = selectGreyBoxChainPersonas({
    personas: ROSTER, capabilityTier: 2,
    step: { title: 'Cross-tenant BOLA on project items', hypothesis: 'Replay org_a project items as another tenant member to test tenant isolation.', category: 'broken-access-control', skills: ['bola-idor-race'] },
  })
  assert.ok(crossTenant.variantPersona && PEER_OR_MULTI.has(crossTenant.variantPersona.handle), 'explicit cross-tenant step keeps a peer-tenant variant')
})

test('Fix 4: --no-llm / tier 0 and single-tenant runs are unchanged; planner guidance names the persona scope', () => {
  const step = { title: 'Generic listing probe', hypothesis: 'Inspect listing endpoints.', category: 'broken-access-control' }
  const tier0 = selectGreyBoxChainPersonas({ personas: ROSTER, step, capabilityTier: 0 })
  assert.equal(tier0.controlPersona?.handle, 'member_b', 'tier 0 keeps legacy first-configured selection')
  const noLlm = selectGreyBoxChainPersonas({ personas: ROSTER, step, capabilityTier: 2, noLlm: true })
  assert.equal(noLlm.controlPersona?.handle, 'member_b')
  const singleTenant = ROSTER.filter(p => p.tenantRef === 'org_a')
  const single = selectGreyBoxChainPersonas({ personas: singleTenant, step, capabilityTier: 2 })
  assert.equal(single.controlPersona?.handle, 'member_a')

  const snapshot = baseSnapshot('run-gb-persona-guidance')
  const msgs = plannerMessages({
    runId: 'run-gb-persona-guidance', goal: 'g', roundNo: 1, snapshot, approvedOrigins: [ORIGIN_A], profiles: [], remainingStepCap: 2,
    personaTenancy: [{ handle: 'member_a', rolesByTenant: { org_a: 'member' } }, { handle: 'member_b', rolesByTenant: { org_b: 'member' } }],
  }, '{}', 2)
  assert.ok(msgs.systemPrompt.includes('Persona scope:') && msgs.systemPrompt.includes('secondary/peer-tenant'))
  const workerPrompt = promptFor({ title: 'Listing probe', hypothesis: 'Inspect listing endpoints.', skills: [] })
  assert.ok(workerPrompt.includes('secondary/peer-tenant personas for generic search/index/listing'))
})

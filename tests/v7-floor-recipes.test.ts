/**
 * v7 M0 Cut 3 — typed floor recipe runner tests.
 *
 * These run the recipes against fake Layer-1 deps (no HTTP server): each fixture is a transcript
 * shape, so a recipe is exercised exactly as the broker adapter will drive it in production.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildProofReceipt } from '../src/server/proof-receipt.ts'
import { isKernelRecipeAllowedForSpecKind } from '../src/server/kernel/support/conversion-guards.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  FLOOR_RECIPE_IDS,
  MAX_FLOOR_RECIPE_STEPS,
  SPEC_KIND_RECIPES,
  WIRED_SPECKIND_RECIPES,
  floorRecipe,
  recipeForSpecKind,
  runFloorRecipe,
  wiredRecipeForSpecKind,
} from '../src/server/verify/floor/floor-recipes.ts'
import { retestPersistedRecipe } from '../src/server/verify/floor/floor-recipe-engine.ts'
import { RETIRED_LEGACY_SPEC_REASON, retestReplaySpec, verifyReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'
import type {
  AccessBoundaryArgs,
  BooleanOrTimingArgs,
  DisclosureArgs,
  FloorExchange,
  FloorRecipe,
  FloorRecipeDeps,
  FloorRequestSpec,
  OobCallbackArgs,
  PersistedMutationArgs,
} from '../src/server/verify/floor/floor-recipes.ts'

const ORIGIN = 'https://app.example.invalid'

function fixtureDeps(
  handler: (spec: FloorRequestSpec) => FloorExchange,
  oob?: FloorRecipeDeps['oob'],
): FloorRecipeDeps {
  let seq = 0
  return {
    runId: 'run-v7-floor-recipes',
    request: spec => handler(spec),
    nextExchangeId: () => `fx-${++seq}`,
    ...(oob ? { oob } : {}),
  }
}

// ============================================================================
// Registry and migration table
// ============================================================================

test('registry exposes exactly the five active Cut 3 core recipes', () => {
  assert.deepEqual([...FLOOR_RECIPE_IDS].sort(), [
    'access_boundary',
    'boolean_or_timing',
    'disclosure',
    'oob_callback',
    'persisted_mutation',
  ])
  const recipe = floorRecipe('access_boundary', accessArgs())
  assert.equal(recipe.id, 'access_boundary')
  assert.equal(recipe.args.pathAndQuery, '/api/invoices/42')
})

test('spec-kind mapping is 1:1 for receipt-shaped kinds and explicit about the gaps', () => {
  for (const id of FLOOR_RECIPE_IDS) {
    assert.ok(SPEC_KIND_RECIPES.some(row => row.recipe === id), `no mapping row for ${id}`)
  }
  assert.equal(recipeForSpecKind('http_chain', 'bola'), 'access_boundary')
  assert.equal(recipeForSpecKind('http_chain', 'bfla'), 'access_boundary')
  assert.equal(recipeForSpecKind('http_chain', 'mass_assignment'), 'persisted_mutation')
  assert.equal(recipeForSpecKind('http_chain', 'workflow_bypass'), 'persisted_mutation')
  assert.equal(recipeForSpecKind('http_chain', 'csrf'), 'persisted_mutation')
  assert.equal(recipeForSpecKind('http_chain', 'info_disclosure'), 'disclosure')
  assert.equal(recipeForSpecKind('http_chain', 'xxe'), 'oob_callback')
  assert.equal(recipeForSpecKind('http_chain', 'ssrf'), 'oob_callback')
  assert.equal(recipeForSpecKind('sql_time_diff', 'sqli'), 'boolean_or_timing')
  assert.equal(recipeForSpecKind('sql_boolean_diff', 'sqli'), 'boolean_or_timing')
  const booleanMapping = SPEC_KIND_RECIPES.find(row => row.specKind === 'sql_boolean_diff')!
  assert.match(booleanMapping.note, /Boolean rule/)
  assert.doesNotMatch(booleanMapping.note, /EXCEPTION/)
  assert.equal(recipeForSpecKind('race_burst', 'race_double_spend'), 'conserved_balance')
  assert.equal(recipeForSpecKind('browser_chain', 'xss_stored'), null)
  assert.equal(recipeForSpecKind('rce_proof', 'ssti'), null)
  assert.equal(recipeForSpecKind('http_chain', 'path_traversal'), null)
  assert.equal(recipeForSpecKind('unknown_kind', 'bola'), null)
})

// ============================================================================
// access_boundary
// ============================================================================

function accessArgs(): AccessBoundaryArgs {
  return {
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/invoices/42',
    vulnClass: 'bola',
    owner: { handle: 'owner', role: 'owner', tenant: 'acme' },
    probe: { handle: 'viewer', role: 'viewer', tenant: 'acme' },
    denied: { handle: 'peer', role: 'viewer', tenant: 'acme' },
    requiredRole: 'admin',
  }
}

function accessDeps(probeStatus = 200): FloorRecipeDeps {
  return fixtureDeps(spec => {
    if (spec.role === 'entitled_read') return { exchangeId: 'ex-owner', status: 200, json: { owner_id: 'u-owner' } }
    if (spec.role === 'denied_control') return { exchangeId: 'ex-peer', status: 403, json: { error: 'forbidden' } }
    return { exchangeId: 'ex-probe', status: probeStatus, json: { owner_id: 'u-owner' } }
  })
}

test('access_boundary confirms a served lower-privileged probe and names a denied probe', async () => {
  const confirmed = await runFloorRecipe(floorRecipe('access_boundary', accessArgs()), accessDeps())
  assert.equal(confirmed.failure, undefined, confirmed.failure?.message ?? "unexpected failure")
  assert.equal(confirmed.result.confirmed, true)
  assert.equal(confirmed.result.verification.confirmed, true, confirmed.result.verification.reason)
  assert.equal(confirmed.result.verification.rule, 'impact')
  assert.deepEqual(confirmed.result.exchangeIds, ['ex-owner', 'ex-peer', 'ex-probe'])

  const hardened = await runFloorRecipe(floorRecipe('access_boundary', accessArgs()), accessDeps(403))
  assert.equal(hardened.result.confirmed, false)
  assert.equal(hardened.result.verification.confirmed, false)
  assert.ok(hardened.failure)
  assert.ok(hardened.failure!.missingRoles.includes('probe_request'), hardened.failure!.missingRoles.join(','))
})

test('access_boundary rejects a control that was not denied, naming denied_control', async () => {
  const deps = fixtureDeps(spec => {
    if (spec.role === 'entitled_read') return { exchangeId: 'ex-owner', status: 200, json: { owner_id: 'u-owner' } }
    if (spec.role === 'denied_control') return { exchangeId: 'ex-peer', status: 200, json: { owner_id: 'u-owner' } }
    return { exchangeId: 'ex-probe', status: 200, json: { owner_id: 'u-owner' } }
  })
  const run = await runFloorRecipe(floorRecipe('access_boundary', accessArgs()), deps)
  assert.equal(run.result.confirmed, false)
  assert.ok(run.failure)
  assert.equal(run.failure!.code, 'precondition_unsatisfied')
  assert.ok(run.failure!.missingRoles.includes('denied_control'), run.failure!.missingRoles.join(','))
})

// ============================================================================
// persisted_mutation
// ============================================================================

function mutationArgs(vulnClass = 'mass_assignment'): PersistedMutationArgs {
  return {
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/invoices/42',
    vulnClass,
    actor: { handle: 'member', role: 'member', tenant: 'acme' },
    body: { owner_id: 'u2' },
  }
}

function mutationDeps(after: { owner_id: string }): FloorRecipeDeps {
  return fixtureDeps(spec => {
    if (spec.role === 'baseline_read') return { exchangeId: 'ex-before', status: 200, json: { owner_id: 'u1', status: 'open' } }
    if (spec.role === 'mutation_probe') return { exchangeId: 'ex-write', status: 200, json: after }
    return { exchangeId: 'ex-after', status: 200, json: { ...after, status: 'open' } }
  })
}

test('persisted_mutation confirms a body field read back by a separate GET', async () => {
  const run = await runFloorRecipe(floorRecipe('persisted_mutation', mutationArgs()), mutationDeps({ owner_id: 'u2' }))
  assert.equal(run.failure, undefined, run.failure?.message ?? "unexpected failure")
  assert.equal(run.result.confirmed, true)
  assert.equal(run.result.verification.rule, 'impact')
  assert.deepEqual(run.result.exchangeIds, ['ex-before', 'ex-write', 'ex-after'])
})

test('persisted_mutation rejects a mutation echo whose readback is unchanged', async () => {
  const run = await runFloorRecipe(floorRecipe('persisted_mutation', mutationArgs()), mutationDeps({ owner_id: 'u1' }))
  assert.equal(run.result.confirmed, false)
  assert.ok(run.failure)
  assert.equal(run.failure!.code, 'receipt_rejected')
  assert.ok(run.failure!.missingRoles.includes('persisted_delta'), run.failure!.missingRoles.join(','))
})

test('persisted_mutation rejects a baseline-less chain, naming baseline_read', async () => {
  const deps = fixtureDeps(spec => {
    if (spec.role === 'baseline_read') return { exchangeId: 'ex-before', status: 200 }
    if (spec.role === 'mutation_probe') return { exchangeId: 'ex-write', status: 200, json: { owner_id: 'u2' } }
    return { exchangeId: 'ex-after', status: 200, json: { owner_id: 'u2' } }
  })
  const run = await runFloorRecipe(floorRecipe('persisted_mutation', mutationArgs()), deps)
  assert.equal(run.result.confirmed, false)
  assert.ok(run.failure!.missingRoles.includes('baseline_read'), run.failure!.missingRoles.join(','))
})

// ============================================================================
// boolean_or_timing
// ============================================================================

function timingArgs(mode: 'boolean' | 'timing' = 'timing'): BooleanOrTimingArgs {
  // One shared `{{delayToken}}` template: the host renders the zero-delay control and delay probe.
  return {
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: `/search?q=${encodeURIComponent("kovo' AND {{delayToken}}-- -")}`,
    vulnClass: 'blind_sqli',
    timingDialect: 'mysql',
    mode,
  }
}

function timingDeps(controlMs: number, probeMs: number): FloorRecipeDeps {
  return fixtureDeps(spec => spec.role === 'timing_control'
    ? { exchangeId: 'ex-control', status: 200, durationMs: controlMs, body: '3 results' }
    : { exchangeId: 'ex-probe', status: 200, durationMs: probeMs, body: '3 results' })
}

test('boolean_or_timing confirms a stable >3x timing separation and rejects a noisy one', async () => {
  const confirmed = await runFloorRecipe(floorRecipe('boolean_or_timing', timingArgs()), timingDeps(40, 2_400))
  assert.equal(confirmed.failure, undefined, confirmed.failure?.message ?? "unexpected failure")
  assert.equal(confirmed.result.verification.rule, 'timing')
  assert.equal(confirmed.result.confirmed, true)
  // The host rendered the construct: zero-delay control arms, host-minted delay probe arms.
  const sentValues = (arm: string) => confirmed.result.steps.filter(step => step.arm === arm)
    .map(step => new URL(step.pathAndQuery, ORIGIN).searchParams.get('q') ?? '')
  assert.ok(sentValues('control').length >= 5 && sentValues('control').every(v => v.includes('SLEEP(0)')))
  assert.ok(sentValues('probe').length >= 5 && sentValues('probe').every(v => v.includes('SLEEP(2)') && !v.includes('{{')))

  const hardened = await runFloorRecipe(floorRecipe('boolean_or_timing', timingArgs()), timingDeps(40, 500))
  assert.equal(hardened.result.confirmed, false)
  assert.ok(hardened.failure!.missingRoles.includes('probe_delay'), hardened.failure!.missingRoles.join(','))
})

function booleanArgs(overrides: Partial<BooleanOrTimingArgs> = {}): BooleanOrTimingArgs {
  return {
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: "/search?q=kovo%27+AND+%271%27%3D%271",
    controlPathAndQuery: "/search?q=kovo%27+AND+%271%27%3D%271",
    probePathAndQuery: "/search?q=kovo%27+AND+%271%27%3D%272",
    vulnClass: 'sqli',
    param: 'q',
    mode: 'boolean',
    rounds: 2,
    ...overrides,
  }
}

/** One R4-C-1 round: benign baseline (defaults to the control shape), true arm, false arm. */
type BooleanRound = { baseline?: FloorExchange; control: FloorExchange; probe: FloorExchange }

function booleanDeps(rounds: BooleanRound[]): FloorRecipeDeps {
  let baselineIndex = 0
  let controlIndex = 0
  let probeIndex = 0
  return fixtureDeps(spec => {
    if (spec.role === 'benign_baseline') {
      const round = rounds[baselineIndex++]!
      return round.baseline ?? round.control
    }
    if (spec.role === 'boolean_control') return rounds[controlIndex++]!.control
    assert.equal(spec.role, 'boolean_probe')
    return rounds[probeIndex++]!.probe
  })
}

/** The host-minted value the recipe actually placed in the injected `q` parameter. */
function sentQueryValue(spec: FloorRequestSpec): string {
  return new URL(spec.pathAndQuery, ORIGIN).searchParams.get('q') ?? ''
}

function vulnRounds(rounds = 2): BooleanRound[] {
  return Array.from({ length: rounds }, () => ({
    control: { status: 200, json: { rows: [{ id: 1 }, { id: 2 }], message: 'ok' } },
    probe: { status: 200, json: { rows: [], message: 'ok' } },
  }))
}

test('boolean_or_timing confirms a stable paired boolean differential', async () => {
  const run = await runFloorRecipe(floorRecipe('boolean_or_timing', booleanArgs()), booleanDeps(vulnRounds()))
  assert.equal(run.failure, undefined, run.failure?.message ?? 'unexpected failure')
  assert.equal(run.result.confirmed, true, run.result.verification.reason)
  assert.equal(run.result.verification.rule, 'boolean')
  assert.equal(run.receipt.exchangeIds.length, 6, 'two baseline/true/false rounds make six exchanges')
})

test('boolean_or_timing rejects hardened, echo-only, nonce-only, unstable and 5xx evidence', async () => {
  const hardened = await runFloorRecipe(floorRecipe('boolean_or_timing', booleanArgs()), booleanDeps(
    Array.from({ length: 2 }, () => ({
      control: { status: 200, json: { rows: [{ id: 1 }] } },
      probe: { status: 200, json: { rows: [{ id: 1 }] } },
    })),
  ))
  assert.equal(hardened.result.confirmed, false)
  assert.ok(hardened.failure!.missingRoles.includes('structural_delta'), hardened.failure!.missingRoles.join(','))

  // Echo-only: the false arm merely reflects the host-minted predicate it was sent.
  const echoed = await runFloorRecipe(floorRecipe('boolean_or_timing', booleanArgs()), fixtureDeps(spec => ({
    status: 200,
    json: { result: spec.role === 'boolean_probe' ? sentQueryValue(spec) : '' },
  })))
  assert.equal(echoed.result.confirmed, false)
  assert.match(echoed.result.verification.reason, /echoed|nonce/i)

  const nonce = await runFloorRecipe(floorRecipe('boolean_or_timing', booleanArgs()), booleanDeps(
    Array.from({ length: 2 }, () => ({
      control: { status: 200, json: { rows: [], nonce: 'abc12345' } },
      probe: { status: 200, json: { rows: [], nonce: 'abcdef0123456789abcdef01' } },
    })),
  ))
  assert.equal(nonce.result.confirmed, false)

  const unstable = await runFloorRecipe(floorRecipe('boolean_or_timing', booleanArgs()), booleanDeps([
    { control: { status: 200, json: { rows: [{ id: 1 }] } }, probe: { status: 200, json: { rows: [] } } },
    { control: { status: 200, json: { rows: [{ id: 1 }] } }, probe: { status: 200, json: { rows: [{ id: 1 }] } } },
  ]))
  assert.equal(unstable.result.confirmed, false)
  assert.equal(unstable.result.verification.confirmed, false)
  assert.ok(unstable.failure!.missingRoles.includes('stable_differential'), unstable.failure!.missingRoles.join(','))

  const serverError = await runFloorRecipe(floorRecipe('boolean_or_timing', booleanArgs()), booleanDeps([
    { control: { status: 200, json: { rows: [{ id: 1 }] } }, probe: { status: 500, json: { error: 'boom' } } },
    { control: { status: 200, json: { rows: [{ id: 1 }] } }, probe: { status: 200, json: { rows: [] } } },
  ]))
  assert.equal(serverError.result.confirmed, false)
  assert.ok(serverError.failure!.missingRoles.includes('non_error_arm'), serverError.failure!.missingRoles.join(','))
})

test('boolean_or_timing rejects a request shape that differs beyond the predicate', async () => {
  const run = await runFloorRecipe(
    floorRecipe('boolean_or_timing', booleanArgs({ probePathAndQuery: "/search?q=kovo%27+AND+%271%27%3D%272&extra=1" })),
    booleanDeps(vulnRounds()),
  )
  assert.equal(run.result.confirmed, false)
  assert.ok(run.failure!.missingRoles.includes('request_shape'), run.failure!.missingRoles.join(','))
})

test('boolean_or_timing refuses a worker-chosen delay construct without the host template', async () => {
  const args = { ...timingArgs(), controlPathAndQuery: '/search?q=kovo', probePathAndQuery: '/search?q=kovo%27+AND+SLEEP%282%29--+-' }
  args.pathAndQuery = '/search?q=kovo'
  const run = await runFloorRecipe(floorRecipe('boolean_or_timing', args), timingDeps(40, 2_400))
  assert.equal(run.result.confirmed, false)
  assert.ok(run.failure!.missingRoles.includes('timing_template'), run.failure!.missingRoles.join(','))
  assert.equal(run.result.verification.confirmed, false, 'unstamped arms never satisfy the timing receipt')
})

test('boolean_or_timing names a missing host duration', async () => {
  const deps = fixtureDeps(spec => spec.role === 'timing_control'
    ? { exchangeId: 'ex-control', status: 200, body: '3 results' }
    : { exchangeId: 'ex-probe', status: 200, durationMs: 2_400, body: '3 results' })
  const run = await runFloorRecipe(floorRecipe('boolean_or_timing', timingArgs()), deps)
  assert.equal(run.result.confirmed, false)
  assert.ok(run.failure!.missingRoles.includes('control_duration'), run.failure!.missingRoles.join(','))
})

// ============================================================================
// oob_callback
// ============================================================================

const CANARY = 'kovo-canary-0123456789abcdef01234567'

function oobArgs(): OobCallbackArgs {
  return {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/integrations/webhook-test',
    vulnClass: 'ssrf',
    token: CANARY,
    injectJsonBody: { url: `https://relay.invalid/c/${CANARY}` },
  }
}

function oobDeps(event: FloorRecipeDeps['oob']): FloorRecipeDeps {
  return fixtureDeps(
    () => ({ exchangeId: 'ex-inject', status: 202, json: { accepted: true } }),
    event,
  )
}

test('oob_callback confirms only a delivered callback that post-dates the carried token', async () => {
  const confirmed = await runFloorRecipe(floorRecipe('oob_callback', oobArgs()), oobDeps(() => ({
    id: 'sub-1',
    canaryId: 'c-1',
    token: CANARY,
    targetOrigin: ORIGIN,
    delivered: true,
    stage: 'late',
    receivedAtMs: 30_000,
    injectedAtMs: 1_000,
    latencyMs: 29_000,
  })))
  assert.equal(confirmed.failure, undefined, confirmed.failure?.message ?? "unexpected failure")
  assert.equal(confirmed.result.verification.rule, 'oob')
  assert.equal(confirmed.result.confirmed, true)
  assert.deepEqual(confirmed.result.oobEventIds, ['sub-1'])

  const missing = await runFloorRecipe(floorRecipe('oob_callback', oobArgs()), oobDeps(() => null))
  assert.equal(missing.result.confirmed, false)
  assert.ok(missing.failure!.missingRoles.includes('delivered_callback'), missing.failure!.missingRoles.join(','))

  const undelivered = await runFloorRecipe(floorRecipe('oob_callback', oobArgs()), oobDeps(() => ({
    id: 'sub-2',
    token: CANARY,
    targetOrigin: ORIGIN,
    delivered: false,
    receivedAtMs: 30_000,
    injectedAtMs: 1_000,
  })))
  assert.equal(undelivered.result.confirmed, false)
  assert.ok(undelivered.failure!.missingRoles.includes('delivered_callback'), undelivered.failure!.missingRoles.join(','))
})

test('oob_callback rejects a callback that arrived before injection, naming callback_causality', async () => {
  const run = await runFloorRecipe(floorRecipe('oob_callback', oobArgs()), oobDeps(() => ({
    id: 'sub-3',
    token: CANARY,
    targetOrigin: ORIGIN,
    delivered: true,
    receivedAtMs: 500,
    injectedAtMs: 1_000,
  })))
  assert.equal(run.result.confirmed, false)
  assert.ok(run.failure!.missingRoles.includes('callback_causality'), run.failure!.missingRoles.join(','))
})

// ============================================================================
// race_burst (retired legacy floor recipe -> superseded by conserved_balance)
// ============================================================================

test('legacy floor race_burst recipe is retired from registries, kernel allowlists, and persisted replay/retest', async () => {
  assert.equal((FLOOR_RECIPE_IDS as readonly string[]).includes('race_burst'), false)
  assert.equal(SPEC_KIND_RECIPES.some(row => (row.recipe as string | null) === 'race_burst'), false)
  assert.equal(WIRED_SPECKIND_RECIPES.some(row => (row.recipe as string | null) === 'race_burst'), false)
  assert.equal(wiredRecipeForSpecKind('race_burst', 'race_double_spend'), 'conserved_balance')
  assert.equal(isKernelRecipeAllowedForSpecKind('race_burst', 'race_burst'), false)
  assert.equal(isKernelRecipeAllowedForSpecKind('http_chain', 'race_burst'), false)
  assert.equal(isKernelRecipeAllowedForSpecKind('race_burst', 'conserved_balance'), true)

  let transportCalls = 0
  const broker = new RequestBroker({
    transport: async () => {
      transportCalls += 1
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"balance":0}' }
    },
  })
  const grant: Grant = {
    tier: 3,
    allowLocalLab: true,
    canRead: (origin: string) => origin === ORIGIN,
    audit: () => {},
  } as unknown as Grant
  const legacyEnvelope = {
    recipeId: 'race_burst' as const,
    args: {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/checkout/redeem',
      vulnClass: 'race_double_spend',
      actor: { handle: 'member', role: 'member', tenant: 'acme' },
      body: { code: 'GIFT-1' },
      burst: 3,
    },
  }
  const legacySpec = {
    version: 1 as const,
    kind: 'race_burst' as const,
    title: 'Legacy persisted race_burst recipe',
    cwe: 'CWE-362',
    category: 'race_double_spend',
    severity: 'high' as const,
    severityRationale: 'Concurrent redemption race on checkout endpoint.',
    impact: 'Repeated redemption beyond single-use limit.',
    remediation: 'Enforce atomic transaction isolation on redemption.',
    recheckInstructions: 'Re-run conserved_balance recipe.',
    origin: ORIGIN,
    burst: [
      { origin: ORIGIN, method: 'POST' as const, pathAndQuery: '/api/checkout/redeem', jsonBody: { code: 'GIFT-1' } },
      { origin: ORIGIN, method: 'POST' as const, pathAndQuery: '/api/checkout/redeem', jsonBody: { code: 'GIFT-1' } },
    ],
    recipe: legacyEnvelope,
  }

  const directRetest = await retestPersistedRecipe({
    envelope: legacyEnvelope,
    specKind: 'race_burst',
    vulnClass: 'race_double_spend',
    endpoint: '/api/checkout/redeem',
    origin: ORIGIN,
    broker,
    grant,
    signal: AbortSignal.timeout(5_000),
  })
  assert.equal(directRetest.verdict, 'inconclusive')
  assert.equal(directRetest.replay.verdict, 'inconclusive')
  assert.equal(directRetest.replay.outcome.confirmed, false)
  assert.equal(directRetest.replay.evidencePayload.retired, true)
  assert.equal(directRetest.replay.outcome.reason, RETIRED_LEGACY_SPEC_REASON)

  const backend = new LinuxWorkerBackend()
  const verified = await verifyReplaySpec({
    spec: legacySpec,
    broker,
    backend,
    grant,
    signal: AbortSignal.timeout(5_000),
    envelopeTrust: 'host_persisted',
  })
  assert.equal(verified.verdict, 'inconclusive')
  assert.equal(verified.outcome.confirmed, false)
  assert.equal(verified.evidencePayload.retired, true)
  assert.equal(verified.outcome.reason, RETIRED_LEGACY_SPEC_REASON)

  const retested = await retestReplaySpec({
    spec: legacySpec,
    broker,
    backend,
    grant,
    signal: AbortSignal.timeout(5_000),
    envelopeTrust: 'host_persisted',
  })
  assert.equal(retested.verdict, 'inconclusive')
  assert.equal(retested.replay.verdict, 'inconclusive')
  assert.equal(retested.replay.outcome.confirmed, false)
  assert.equal(retested.replay.evidencePayload.retired, true)
  assert.equal(retested.replay.outcome.reason, RETIRED_LEGACY_SPEC_REASON)
  assert.equal(transportCalls, 0, 'retired race_burst floor recipe must perform zero network calls')
})

// ============================================================================
// disclosure
// ============================================================================

function disclosureArgs(): DisclosureArgs {
  return {
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/documents/42',
    vulnClass: 'disclosure',
    owner: { handle: 'owner', role: 'owner', tenant: 'acme' },
    probe: { handle: 'member-a', role: 'member', tenant: 'acme' },
    denied: { handle: 'peer', role: 'member', tenant: 'acme' },
    baselinePathAndQuery: '/api/documents/self',
  }
}

function disclosureDeps(probeJson: Record<string, unknown>): FloorRecipeDeps {
  return fixtureDeps(spec => {
    if (spec.role === 'probe_baseline') return { exchangeId: 'ex-baseline', status: 200, json: { owner_id: 'u-member-a', status: 'active' } }
    if (spec.role === 'entitled_read') return { exchangeId: 'ex-owner', status: 200, json: { owner_id: 'u-victim', private_note: 'victim only' } }
    if (spec.role === 'denied_control') return { exchangeId: 'ex-peer', status: 403, json: { error: 'forbidden' } }
    return { exchangeId: 'ex-probe', status: 200, json: probeJson }
  })
}

test('disclosure confirms an owner-scoped field read while a peer is denied', async () => {
  const run = await runFloorRecipe(floorRecipe('disclosure', disclosureArgs()), disclosureDeps({
    owner_id: 'u-victim',
    private_note: 'victim only',
  }))
  assert.equal(run.failure, undefined, run.failure?.message ?? "unexpected failure")
  assert.equal(run.result.confirmed, true)
  assert.equal(run.result.verification.rule, 'impact')
  assert.equal(run.result.exchangeIds.length, 4)
})

test('disclosure rejects a response that only contains the probe actor\'s own data', async () => {
  const run = await runFloorRecipe(floorRecipe('disclosure', disclosureArgs()), disclosureDeps({
    status: 'active',
    result_count: 0,
  }))
  assert.equal(run.result.confirmed, false)
  assert.ok(run.failure)
  assert.equal(run.failure!.code, 'receipt_rejected')
  assert.ok(run.failure!.missingRoles.includes('disclosed_field'), run.failure!.missingRoles.join(','))
})

// ============================================================================
// Runner invariants
// ============================================================================

function normalizeTranscriptTiming(run: Awaited<ReturnType<typeof runFloorRecipe>>) {
  return {
    ...run,
    result: {
      ...run.result,
      transcript: {
        ...run.result.transcript,
        ...(run.result.transcript.entries
          ? { entries: run.result.transcript.entries.map(entry => ({ ...entry, durationMs: null })) }
          : {}),
      },
    },
  }
}

test('runs are byte-deterministic for identical fixtures', async () => {
  const first = await runFloorRecipe(floorRecipe('access_boundary', accessArgs()), accessDeps())
  const second = await runFloorRecipe(floorRecipe('access_boundary', accessArgs()), accessDeps())
  assert.equal(JSON.stringify(normalizeTranscriptTiming(first)), JSON.stringify(normalizeTranscriptTiming(second)))

  const rejectedFirst = await runFloorRecipe(floorRecipe('persisted_mutation', mutationArgs()), mutationDeps({ owner_id: 'u1' }))
  const rejectedSecond = await runFloorRecipe(floorRecipe('persisted_mutation', mutationArgs()), mutationDeps({ owner_id: 'u1' }))
  assert.equal(JSON.stringify(normalizeTranscriptTiming(rejectedFirst)), JSON.stringify(normalizeTranscriptTiming(rejectedSecond)))
})

test('runFloorRecipe validates the receipt against the transcript (no ghost exchanges)', async () => {
  const recipe: FloorRecipe = {
    id: 'access_boundary',
    args: accessArgs(),
    run: async ctx => {
      const step = await ctx.send({ arm: 'probe', role: 'probe_request', method: 'GET', pathAndQuery: '/api/invoices/42', actor: { handle: 'viewer' } })
      assert.equal(step.exchangeId, 'ex-ghost')
      return buildProofReceipt({
        vulnClass: 'bola',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/invoices/42' },
        exchangeIds: ['ex-ghost', 'ex-not-sent'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'A cited exchange must exist.',
      })
    },
  }
  const deps = fixtureDeps(() => ({ exchangeId: 'ex-ghost', status: 200, json: { owner_id: 'u-owner' } }))
  const run = await runFloorRecipe(recipe, deps)
  assert.equal(run.result.confirmed, false)
  assert.equal(run.result.verification.confirmed, false)
  assert.equal(run.failure!.code, 'receipt_rejected')
  assert.match(run.failure!.message, /ex-not-sent/)
})

test('a recipe that overruns the step budget fails with a named bound, never a partial proof', async () => {
  const recipe: FloorRecipe = {
    id: 'access_boundary',
    args: accessArgs(),
    run: async ctx => {
      for (let index = 0; index < MAX_FLOOR_RECIPE_STEPS + 1; index += 1) {
        await ctx.send({ arm: 'probe', role: `probe_${index}`, method: 'GET', pathAndQuery: '/api/invoices/42', actor: { handle: 'viewer' } })
      }
      throw new Error('unreachable')
    },
  }
  const deps = fixtureDeps(spec => ({ exchangeId: `ex-${spec.role}`, status: 200, json: { ok: true } }))
  const run = await runFloorRecipe(recipe, deps)
  assert.equal(run.result.confirmed, false)
  assert.equal(run.result.steps.length, MAX_FLOOR_RECIPE_STEPS)
  assert.equal(run.failure!.code, 'step_budget_exceeded')
  assert.ok(run.failure!.missingRoles.includes('step_budget'))
})

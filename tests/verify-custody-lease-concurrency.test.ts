/**
 * Verify custody lease concurrency contract: the 3-tier `verify_finding` custody plan (none / entity_op /
 * origin_tenant_global) over the reader/writer tenant custody lease, the client-side AIMD LLM concurrency governor,
 * and surface-density-scaled swarm worker slots. Pure in-process timing (no I/O), well under 5s.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  resolveSurfaceScaledConcurrency,
  SWARM_SURFACE_SCALED_CONCURRENCY,
} from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { LLM_CONCURRENCY_GOVERNOR_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import {
  participatingTenantCustodyKeys,
  verifyCustodyOracleClass,
  verifyFindingCustodyTerminal,
} from '../src/server/engine/live-adapters.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import { resolveV9AssetConcurrency } from '../src/server/orchestration/run-session-turn-sources.ts'
import { createLlmConcurrencyGovernor } from '../src/server/runtime/llm/llm-concurrency-governor.ts'
import {
  createTenantCustodyLease,
  resolveVerifyCustodyLeaseKeys,
  verifyCustodyTerminalOf,
  withTenantCustodyLease,
  type VerifyCustodyLeasePlan,
  type TenantCustodyLease,
} from '../src/server/verify/inline/tenant-custody-lease.ts'

const ORIGIN = 'http://127.0.0.1:9'
const PERSONAS = new Map([
  ['alpha_owner', { handle: 'alpha_owner', tenantRef: 'tenant-alpha' }],
  ['beta_owner', { handle: 'beta_owner', tenantRef: 'tenant-beta' }],
])
const HOLD_MS = 60
const sleep = (ms: number): Promise<void> => new Promise(resolve => setTimeout(resolve, ms))

const fact = (
  exchangeId: string,
  method: string,
  pathAndQuery: string,
  body: string | null = null,
) =>
  ({
    exchangeId,
    origin: ORIGIN,
    method,
    pathAndQuery,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: body,
  }) as unknown as HostExchangeFact

/** Plan one verify call exactly as the live seam does: oracle class + cited terminal + participating tenants. */
function planVerify(
  oracle: string | undefined,
  terminal: HostExchangeFact,
): VerifyCustodyLeasePlan {
  return resolveVerifyCustodyLeaseKeys({
    oracleClass: verifyCustodyOracleClass(oracle),
    terminal: verifyFindingCustodyTerminal({}, [terminal.exchangeId], id =>
      id === terminal.exchangeId ? terminal : undefined,
    ),
    tenantKeys: participatingTenantCustodyKeys(
      [{ origin: ORIGIN, principalId: 'beta_owner' }],
      PERSONAS,
    ),
  })
}

/** Run one simulated verify (fixed hold) under its plan; returns [start, end] timestamps. */
async function runVerify(
  lease: TenantCustodyLease,
  plan: VerifyCustodyLeasePlan,
): Promise<[number, number]> {
  const body = async (): Promise<[number, number]> => {
    const start = performance.now()
    await sleep(HOLD_MS)
    return [start, performance.now()]
  }
  return plan.tier === 'none'
    ? body()
    : withTenantCustodyLease(lease, plan.exclusiveKeys, body, undefined, {
        shared: plan.sharedKeys,
      })
}

const overlaps = (spans: ReadonlyArray<[number, number]>): boolean =>
  spans.some((a, i) => spans.some((b, j) => i !== j && a[0] < b[1] && b[0] < a[1]))

test('custody tiers: stateless oracles take no lease, entity-bound AuthZ is entity_op, unbound writes stay global', () => {
  const sqli = planVerify('sqli_boolean', fact('e1', 'GET', '/search?q=x'))
  assert.equal(sqli.tier, 'none')
  assert.deepEqual([sqli.exclusiveKeys, sqli.sharedKeys], [[], []])
  assert.equal(planVerify('xss_reflected', fact('e2', 'GET', '/p')).tier, 'none')
  assert.equal(planVerify('step_up_bypass', fact('e3', 'POST', '/account/email')).tier, 'none')

  const authz = planVerify(undefined, fact('e4', 'GET', '/api/items/4711'))
  assert.equal(authz.tier, 'entity_op')
  assert.deepEqual(authz.sharedKeys, [
    `${ORIGIN}|tenant:tenant-alpha`,
    `${ORIGIN}|tenant:tenant-beta`,
  ])
  assert.ok(
    authz.exclusiveKeys.every(k => k.includes('::op::get /api/items/:id::entity::4711')),
    authz.exclusiveKeys.join(),
  )
  assert.equal(
    planVerify('mass_assignment', fact('e5', 'PATCH', '/api/items/4711')).tier,
    'entity_op',
  )

  const collectionDelete = planVerify('tenancy_canary', fact('e6', 'DELETE', '/api/items'))
  assert.equal(collectionDelete.tier, 'origin_tenant_global')
  assert.deepEqual(collectionDelete.sharedKeys, [])
  assert.equal(collectionDelete.exclusiveKeys.length, 2)
  const singleton = planVerify(undefined, fact('e7', 'PUT', '/api/settings', '{"retention":30}'))
  assert.equal(
    singleton.tier,
    'origin_tenant_global',
    'a numeric body field is never read as an entity id',
  )
  assert.equal(
    planVerify('flow_canary', fact('e8', 'GET', '/api/items/4711')).tier,
    'origin_tenant_global',
  )
  assert.equal(
    resolveVerifyCustodyLeaseKeys({
      oracleClass: 'entity_scoped',
      terminal: null,
      tenantKeys: [`${ORIGIN}|tenant:t`],
    }).tier,
    'origin_tenant_global',
    'script-only trace with no terminal stays exclusive',
  )
})

test('custody terminal: multiplexed op ids come from opaque body ids; attackerSteps tail wins', () => {
  const uuid = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'
  const t = verifyCustodyTerminalOf({
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      query: 'query Doc($id: ID!) { doc(id: $id) { title } }',
      variables: { id: uuid },
    }),
  })
  assert.equal(t.entityId, uuid)
  const facts = new Map([
    ['a', fact('a', 'GET', '/api/items/1')],
    ['b', fact('b', 'GET', '/api/items/2')],
  ])
  const picked = verifyFindingCustodyTerminal({ attackerSteps: ['a'] }, ['a', 'b'], id =>
    facts.get(id),
  )
  assert.equal(picked?.entityId, '1')
  assert.equal(verifyFindingCustodyTerminal({}, ['a', 'b'], id => facts.get(id))?.entityId, '2')
})

test('>= 4 concurrent verifies on distinct entities / stateless oracles run in parallel (< 1.5x single latency)', async () => {
  const lease = createTenantCustodyLease()
  const single = await runVerify(lease, planVerify(undefined, fact('s', 'GET', '/api/items/1')))
  const singleMs = single[1] - single[0]
  const plans = [
    planVerify(undefined, fact('p1', 'GET', '/api/items/101')),
    planVerify(undefined, fact('p2', 'GET', '/api/items/102')),
    planVerify('mass_assignment', fact('p3', 'PATCH', '/api/projects/7')),
    planVerify('sqli_boolean', fact('p4', 'GET', '/search?q=a')),
    planVerify('ssti', fact('p5', 'POST', '/render')),
  ]
  const t0 = performance.now()
  const spans = await Promise.all(plans.map(p => runVerify(lease, p)))
  const wallMs = performance.now() - t0
  assert.ok(overlaps(spans))
  assert.ok(
    wallMs < 1.5 * Math.max(singleMs, HOLD_MS),
    `wall ${wallMs.toFixed(1)}ms vs single ${singleMs.toFixed(1)}ms`,
  )
})

test('Tier-2 global verifies mutually exclude each other AND in-flight Tier-1 entity verifies (0 race)', async () => {
  const lease = createTenantCustodyLease()
  const globalA = planVerify(undefined, fact('g1', 'DELETE', '/api/items'))
  const globalB = planVerify(undefined, fact('g2', 'PUT', '/api/settings'))
  const entity = planVerify(undefined, fact('g3', 'GET', '/api/items/9'))
  const sameEntity = planVerify(undefined, fact('g4', 'DELETE', '/api/items/9'))
  const spans = await Promise.all([
    runVerify(lease, globalA),
    runVerify(lease, globalB),
    runVerify(lease, entity),
  ])
  assert.ok(
    !overlaps(spans),
    'global windows never interleave with any custody holder of the same tenants',
  )
  const sameOp = planVerify(undefined, fact('g5', 'GET', '/api/items/9'))
  assert.ok(
    !overlaps(await Promise.all([runVerify(lease, entity), runVerify(lease, sameOp)])),
    'same op+entity excludes',
  )
  assert.ok(
    overlaps(await Promise.all([runVerify(lease, entity), runVerify(lease, sameEntity)])),
    'distinct ops share an entity',
  )
})

test('legacy exclusive tenant holders still exclude shared Tier-1 holders (FIFO, no writer starvation)', async () => {
  const lease = createTenantCustodyLease()
  const entity = planVerify(undefined, fact('l1', 'GET', '/api/items/5'))
  const order: string[] = []
  let started!: () => void
  const firstHeld = new Promise<void>(resolve => (started = resolve))
  const first = withTenantCustodyLease(
    lease,
    entity.exclusiveKeys,
    async () => {
      order.push('t1-start')
      started()
      await sleep(20)
      order.push('t1-end')
    },
    undefined,
    { shared: entity.sharedKeys },
  )
  await firstHeld
  const writer = withTenantCustodyLease(lease, [`${ORIGIN}|tenant:tenant-beta`], async () => {
    order.push('writer')
  })
  const late = planVerify(undefined, fact('l2', 'GET', '/api/items/6'))
  const second = withTenantCustodyLease(
    lease,
    late.exclusiveKeys,
    async () => {
      order.push('t1b')
    },
    undefined,
    { shared: late.sharedKeys },
  )
  await Promise.all([first, writer, second])
  assert.deepEqual(order, ['t1-start', 't1-end', 'writer', 't1b'])
})

test('AIMD governor: 429 multiplicative decrease to the floor, clean-streak additive recovery, FIFO permits', async () => {
  const b = LLM_CONCURRENCY_GOVERNOR_BOUNDS
  let clock = 0
  const gov = createLlmConcurrencyGovernor({ now: () => clock })
  assert.equal(gov.snapshot().limit, b.initialLimit)
  gov.noteThrottle('http_429')
  assert.equal(gov.snapshot().limit, Math.floor(b.initialLimit * b.decreaseFactor))
  gov.noteThrottle('http_429') // same burst window: counted once
  assert.equal(gov.snapshot().decreases, 1)
  for (let i = 0; i < 10; i++) {
    clock += b.decreaseCooldownMs
    gov.noteThrottle('burst_cooldown')
  }
  assert.equal(gov.snapshot().limit, b.minLimit)
  for (let i = 0; i < b.increaseAfterCleanResponses * 3; i++) gov.noteSuccess()
  assert.equal(gov.snapshot().limit, b.minLimit + 3)
  assert.equal(gov.snapshot().increases, 3)

  const small = createLlmConcurrencyGovernor({ initialLimit: 2, minLimit: 1, maxLimit: 4 })
  const r1 = await small.acquire()
  const r2 = await small.acquire()
  let thirdGranted = false
  const third = small.acquire().then(r => ((thirdGranted = true), r))
  await sleep(5)
  assert.equal(thirdGranted, false, 'limit 2 holds the third caller')
  r1()
  r1() // idempotent
  const r3 = await third
  assert.deepEqual([small.snapshot().inFlight, small.snapshot().permitsGranted], [2, 3])
  const ac = new AbortController()
  const aborted = small.acquire(ac.signal)
  ac.abort()
  await assert.rejects(aborted)
  r2()
  r3()
  assert.deepEqual([small.snapshot().inFlight, small.snapshot().queued], [0, 0])
})

test('AIMD governor reclaims an abandoned permit after the hold ceiling (counted, never silent)', async () => {
  let clock = 0
  const gov = createLlmConcurrencyGovernor({
    initialLimit: 1,
    minLimit: 1,
    maxLimit: 1,
    now: () => clock,
  })
  await gov.acquire() // abandoned: never released
  clock += LLM_CONCURRENCY_GOVERNOR_BOUNDS.permitMaxHoldMs + 1
  const release = await gov.acquire()
  assert.equal(gov.snapshot().reclaimed, 1)
  release()
})

test('surface-scaled concurrency: base + ops/40, single-origin cap 24, multi-origin cap 32, engine clamp reported', () => {
  const s = SWARM_SURFACE_SCALED_CONCURRENCY
  assert.equal(
    resolveSurfaceScaledConcurrency({
      endpoints: 0,
      sdlOperations: 0,
      serverActions: 0,
      origins: 1,
    }).slots,
    s.base,
  )
  const mid = resolveSurfaceScaledConcurrency({
    endpoints: 300,
    sdlOperations: 100,
    serverActions: 40,
    origins: 1,
  })
  assert.deepEqual([mid.effectiveOps, mid.slots, mid.clampedBy], [440, s.base + 11, null])
  const big = resolveSurfaceScaledConcurrency({
    endpoints: 4000,
    sdlOperations: 0,
    serverActions: 0,
    origins: 1,
  })
  assert.deepEqual([big.slots, big.clampedBy], [s.singleOriginMax, 'surface_cap'])
  const multi = resolveSurfaceScaledConcurrency({
    endpoints: 4000,
    sdlOperations: 0,
    serverActions: 0,
    origins: 3,
  })
  assert.equal(multi.slots, s.multiOriginMax)
  const clamped = resolveSurfaceScaledConcurrency({
    endpoints: 4000,
    sdlOperations: 0,
    serverActions: 0,
    origins: 1,
    engineCeiling: 16,
  })
  assert.deepEqual([clamped.slots, clamped.clampedBy], [16, 'engine_ceiling'])
  const bad = resolveSurfaceScaledConcurrency({
    endpoints: Number.NaN,
    sdlOperations: -5,
    serverActions: Infinity,
    origins: 0,
  })
  assert.equal(bad.slots, s.base)
})

test('asset pool width: surface scaling replaces the undefined engine-default fallback; overrides still win', () => {
  const surface = { endpoints: 200, sdlOperations: 0, serverActions: 0, origins: 1 }
  const scaled = resolveV9AssetConcurrency({ workerConcurrency: 6 }, surface, undefined, {})
  assert.deepEqual(
    [scaled.source, scaled.concurrency],
    ['surface', SWARM_SURFACE_SCALED_CONCURRENCY.base + 5],
  )
  assert.equal(resolveV9AssetConcurrency({ workerConcurrency: 6 }, surface, 3, {}).concurrency, 3)
  assert.equal(
    resolveV9AssetConcurrency({ workerConcurrency: 4 }, surface, undefined, {}).source,
    'run',
  )
})

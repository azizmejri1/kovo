/**
 * v7 M0 — retest receipts (Cut 3 retest migration).
 *
 * A proof confirmed by a typed floor recipe persists `{ recipeId, args }` on its spec record, so a
 * retest re-runs that recipe and is judged by a fresh `verifyReceipt()` — not by re-interpreting the
 * legacy declarative shape. These tests pin:
 *   1. the envelope survives the persisted-spec schema,
 *   2. retest reproduces a still-vulnerable fixture and reports fixed after hardening,
 *   3. the declarative `assertionsJq` is NOT consulted for a recipe-owned proof (proves the legacy
 *      branch is bypassed),
 *   4. a spec without an envelope still retests through the legacy replay (agent-authored proofs).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import test from 'node:test'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { declarativeReplaySpecSchema, summarizeVerifiedReplaySpec } from '../src/replay-spec.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { floorRecipe, runFloorRecipe, brokerFloorRecipeDeps } from '../src/server/verify/floor/floor-recipes.ts'
import type { BooleanOrTimingArgs } from '../src/server/verify/floor/floor-recipes.ts'
import { retestPersistedRecipe } from '../src/server/verify/floor/floor-recipe-engine.ts'
import { baseFields } from '../src/server/floor-heuristics.ts'
import { retestReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** Persisted record for a recipe-confirmed boolean SQLi proof (shape the floor recipe engine stored). */
function booleanRecipeSpecRecord(origin: string, args: BooleanOrTimingArgs): Record<string, unknown> {
  return {
    ...baseFields(origin, 'SQL injection differential', 'CWE-89', 'sqli', 'high'),
    kind: 'sql_boolean_diff',
    targetOrigin: origin,
    method: args.method.toUpperCase(),
    pathAndQuery: args.pathAndQuery,
    paramName: args.param ?? 'q',
    paramLocation: 'query',
    baselineValue: args.baselineValue ?? '1',
    quoteStyle: args.quoteStyle ?? 'single',
    recipe: { recipeId: 'boolean_or_timing', args },
  }
}

interface Fixture {
  origin: string
  /** When true the injected predicate no longer separates (the "patched" fixture). */
  hardened: boolean
  close: () => Promise<void>
}

async function startBooleanFixture(): Promise<Fixture> {
  const state = { hardened: false }
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    if (url.pathname !== '/api/search') {
      res.statusCode = 404
      res.end('{}')
      return
    }
    const q = url.searchParams.get('q') ?? ''
    res.setHeader('content-type', 'application/json')
    // A false injected predicate (`AND 1=2`, or the host-minted quoted pair `AND 'a'='b'`) empties
    // the row set; the patched fixture parameterises the query so the same injected text is treated
    // as data and returns the baseline rows.
    const predicate = /\bAND\s+'?(\d+)'?\s*=\s*'?(\d+)'?/i.exec(q)
    const injected = predicate !== null && predicate[1] !== predicate[2]
    const rows = injected && !state.hardened ? [] : [{ id: 1, title: 'widget' }]
    res.end(JSON.stringify({ rows }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const port = (server.address() as { port: number }).port
  return {
    origin: `http://127.0.0.1:${port}`,
    get hardened() { return state.hardened },
    set hardened(value: boolean) { state.hardened = value },
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  } as Fixture
}

test('v7 retest receipts: a recipe-confirmed spec persists its recipe envelope', async (t) => {
  const fixture = await startBooleanFixture()
  t.after(() => fixture.close())
  const origin = fixture.origin
  const grant = makeLabGrant(origin, { tier: 3 })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const signal = AbortSignal.timeout(20_000)
  const args: BooleanOrTimingArgs = {
    origin,
    method: 'GET',
    pathAndQuery: '/api/search?q=widget',
    controlPathAndQuery: '/api/search?q=widget',
    probePathAndQuery: `/api/search?q=${encodeURIComponent("widget' AND 1=2-- -")}`,
    param: 'q',
    vulnClass: 'sqli',
    mode: 'boolean',
    rounds: 2,
  }
  const execution = await runFloorRecipe(floorRecipe('boolean_or_timing', args), brokerFloorRecipeDeps({ broker, grant, signal, origin, runId: 'run-v7-retest-receipts' }))
  assert.equal(execution.result.confirmed, true, execution.failure?.message ?? execution.result.verification.reason)

  const parsed = declarativeReplaySpecSchema.safeParse(booleanRecipeSpecRecord(origin, args))
  assert.equal(parsed.success, true, parsed.success ? '' : JSON.stringify(parsed.error.issues))
  if (!parsed.success) return
  assert.equal(parsed.data.recipe?.recipeId, 'boolean_or_timing')
  assert.deepEqual(parsed.data.recipe?.args.probePathAndQuery, args.probePathAndQuery)
  assert.equal(parsed.data.recipe?.args.vulnClass, 'sqli')
})

test('v7 retest receipts: retest re-runs the recipe and never consults the declarative assertion', async (t) => {
  const fixture = await startBooleanFixture()
  t.after(() => fixture.close())
  const origin = fixture.origin
  const grant = makeLabGrant(origin, { tier: 3 })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const backend = new LocalJqBackend()
  const signal = AbortSignal.timeout(20_000)
  const args: BooleanOrTimingArgs = {
    origin,
    method: 'GET',
    pathAndQuery: '/api/search?q=widget',
    controlPathAndQuery: '/api/search?q=widget',
    probePathAndQuery: `/api/search?q=${encodeURIComponent("widget' AND 1=2-- -")}`,
    param: 'q',
    vulnClass: 'sqli',
    mode: 'boolean',
    rounds: 2,
  }
  const execution = await runFloorRecipe(floorRecipe('boolean_or_timing', args), brokerFloorRecipeDeps({ broker, grant, signal, origin, runId: 'run-v7-retest-receipts' }))
  assert.equal(execution.result.confirmed, true, execution.failure?.message ?? execution.result.verification.reason)
  // A deliberately false assertion proves retest does not fall back to the legacy replay verdict.
  const spec = { ...booleanRecipeSpecRecord(origin, args), assertionsJq: '{ controlPassed: false, confirmed: false, observed: "legacy assertion must not run", expected: "never" }' } as unknown as DeclarativeReplaySpec

  // H-5 default-deny: without host provenance the persisted envelope never re-runs.
  const untrusted = await retestReplaySpec({ spec, broker, backend, grant, signal })
  assert.equal(untrusted.verdict, 'inconclusive', untrusted.replay.outcome.reason ?? 'no reason')

  const before = await retestReplaySpec({ spec, broker, backend, grant, signal, envelopeTrust: 'host_persisted' })
  assert.equal(before.verdict, 'reproduced', before.replay.outcome.reason ?? 'no reason')
  assert.equal(before.replay.receipt?.verification.confirmed, true)
  assert.equal(before.replay.receipt?.receipt.exchangeIds.length, 6, 'two baseline/true/false boolean rounds make six exchanges')

  fixture.hardened = true
  const after = await retestReplaySpec({ spec, broker, backend, grant, signal, envelopeTrust: 'host_persisted' })
  assert.equal(after.verdict, 'fixed', after.replay.outcome.reason ?? 'no reason')
  assert.notEqual(after.replay.receipt?.verification.confirmed, true)
})

test('v7 retest receipts: a recipe that cannot execute is inconclusive, never falsely fixed', async (t) => {
  const fixture = await startBooleanFixture()
  t.after(() => fixture.close())
  const origin = fixture.origin
  const grant = makeLabGrant(origin, { tier: 3 })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const args: BooleanOrTimingArgs = {
    origin,
    method: 'GET',
    pathAndQuery: '/api/search?q=widget',
    controlPathAndQuery: '/api/search?q=widget',
    probePathAndQuery: `/api/search?q=${encodeURIComponent("widget' AND 1=2-- -")}`,
    param: 'q',
    vulnClass: 'sqli',
    mode: 'boolean',
    rounds: 2,
  }
  const result = await retestPersistedRecipe({
    envelope: { recipeId: 'boolean_or_timing', args: args as unknown as Record<string, unknown> },
    specKind: 'sql_boolean_diff',
    vulnClass: 'sqli',
    endpoint: '/api/search',
    origin,
    broker,
    grant,
    signal: AbortSignal.abort(),
  })
  assert.equal(result.verdict, 'inconclusive', result.replay.outcome.reason ?? 'no reason')
})

test('v7 retest receipts: retired race_burst floor envelopes are not summarized as runtime-verified floor recipes', () => {
  const origin = 'http://127.0.0.1:9'
  const burstRequest = { origin, method: 'POST' as const, pathAndQuery: '/api/checkout/redeem', jsonBody: { code: 'GIFT-1' } }
  const raceArgs = { origin, method: 'POST', pathAndQuery: '/api/checkout/redeem', vulnClass: 'race_double_spend', burst: 3 }
  const base = {
    version: 1 as const,
    title: 'Persisted race recipe',
    cwe: 'CWE-362',
    category: 'race_double_spend',
    severity: 'high' as const,
    severityRationale: 'Concurrent redemption race on checkout endpoint.',
    impact: 'Repeated redemption beyond single-use limit.',
    remediation: 'Enforce atomic transaction isolation on redemption.',
    recheckInstructions: 'Re-run the floor recipe.',
    origin,
  }
  const raceSpec = (recipeId: string) => ({ ...base, kind: 'race_burst' as const, burst: [burstRequest, burstRequest], recipe: { recipeId, args: raceArgs } })
  const httpChainSpec = (recipeId: string) => ({
    ...base,
    kind: 'http_chain' as const,
    steps: [
      { id: 'c1', role: 'control', description: 'read balance', request: { origin, method: 'GET', pathAndQuery: '/api/checkout/balance' } },
      { id: 'p1', role: 'probe', description: 'redeem', request: { origin, method: 'POST', pathAndQuery: '/api/checkout/redeem' } },
    ],
    recipe: { recipeId, args: raceArgs },
  })

  // Both envelopes stay schema-valid (the ReplaySpec union keeps `race_burst`); only the summary changes.
  for (const spec of [raceSpec('race_burst'), httpChainSpec('race_burst')]) {
    const parsed = declarativeReplaySpecSchema.safeParse(spec)
    assert.equal(parsed.success, true, parsed.success ? '' : JSON.stringify(parsed.error.issues))
    const summary = summarizeVerifiedReplaySpec(spec)
    assert.equal(summary.currency, 'legacy', `${spec.kind} + retired race_burst recipe must not export as floor_recipe`)
    assert.equal(summary.verificationTier, 'unverified')
    assert.equal(summary.recipeId, undefined)
  }

  // The active conserved_balance recipe still confirms the race_burst spec kind.
  const active = summarizeVerifiedReplaySpec(raceSpec('conserved_balance'))
  assert.equal(active.currency, 'floor_recipe')
  assert.equal(active.verificationTier, 'runtime')
  assert.equal(active.recipeId, 'conserved_balance')
})

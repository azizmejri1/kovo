/**
 * Live run entity factory recipe fallback: `verify_finding` builds its own factory that only learns from the wire
 * catalog + Plane-1 vault. When Phase-0 captured no create request, the session factory's static create recipes are the
 * only recipe source, so the live factory consults them as a fallback — while every mint still runs through the live
 * factory's own origin allowlist, canary binding and setup transport (out-of-scope fallback recipes send nothing).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { getRunCanaryRegistry, type RunEntityFactory } from '../src/server/engine/entity-factory.ts'
import { createLiveEntityFactory } from '../src/server/engine/live-adapters.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'

const ORIGIN = 'http://app.fixture.test'
const OTHER_ORIGIN = 'http://elsewhere.fixture.test'

interface SentSetup {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly body: string
  readonly principalId: string
}

let runSeq = 0
const nextRun = (): string => `live-recipe-fallback-${(runSeq += 1)}`

/** Echoing create endpoint stand-in: a 201 returning the sent body plus a fresh opaque id. */
function makeTransport() {
  const sent: SentSetup[] = []
  const transport = async (req: {
    origin: string
    method: string
    path: string
    body?: string
    principalId: string
  }) => {
    sent.push({
      origin: req.origin,
      method: req.method,
      path: req.path,
      body: req.body ?? '',
      principalId: req.principalId,
    })
    const body = req.body ? (JSON.parse(req.body) as Record<string, unknown>) : {}
    return {
      status: 201,
      exchangeId: `hx_${sent.length}`,
      headers: { 'content-type': 'application/json' },
      bodyText: JSON.stringify({ ...body, id: randomUUID() }),
    }
  }
  return { sent, transport }
}

function staticFallback(origin: string): RunEntityFactory {
  const fallback = getRunCanaryRegistry(nextRun()).createFactory({
    ledger: new PersonaObjectLedger(),
    allowedOrigins: [origin],
    transport: async () => {
      throw new Error('the fallback factory never sends')
    },
  })
  const learned = fallback.learnFromVault(null, [
    {
      origin,
      method: 'POST',
      path: '/api/docs',
      body: JSON.stringify({ title: 'Quarterly planning notes' }),
      contentType: 'application/json',
    },
  ])
  assert.equal(learned, 1, 'static create spec learned by the fallback factory')
  return fallback
}

function liveFactory(
  fallbackRecipes: Pick<RunEntityFactory, 'recipeFor'> | null,
  vault: CapturedWireVault | null = new CapturedWireVault(),
) {
  const { sent, transport } = makeTransport()
  let minted = 0
  const live = createLiveEntityFactory({
    runId: nextRun(),
    personaLedger: new PersonaObjectLedger(),
    wireCatalog: null,
    vault,
    fallbackRecipes,
    allowedOrigins: [ORIGIN],
    transport,
    mintCanary: () => `kovo_tc_${String((minted += 1)).padStart(32, '0')}`,
  })
  return { live, sent }
}

test('empty vault + static fallback recipe: one setup send carrying the canary, mint succeeds', async () => {
  const { live, sent } = liveFactory(staticFallback(ORIGIN))
  const out = await live.port.mintAndBind('org_a_owner', 'docs', 'victim_seed', 'plan_fallback_ok')
  assert.ok(out.ok, JSON.stringify(out))
  assert.equal(sent.length, 1, 'exactly one setup send')
  assert.equal(sent[0]!.origin, ORIGIN)
  assert.equal(sent[0]!.method, 'POST')
  assert.equal(sent[0]!.path, '/api/docs')
  assert.equal(sent[0]!.principalId, 'org_a_owner')
  assert.ok(sent[0]!.body.includes(out.handle.canary), 'canary rides the create body')
})

test('no fallback: empty vault fails closed with no_recipe and sends nothing', async () => {
  const { live, sent } = liveFactory(null)
  const out = await live.port.mintAndBind('org_a_owner', 'docs', 'victim_seed', 'plan_no_recipe')
  assert.ok(!out.ok && out.reasonCode === 'no_recipe', JSON.stringify(out))
  assert.equal(sent.length, 0)
})

test('fallback recipe on an out-of-scope origin is rejected by the live allowlist (0 sends)', async () => {
  const { live, sent } = liveFactory(staticFallback(OTHER_ORIGIN))
  const out = await live.port.mintAndBind('org_a_owner', 'docs', 'victim_seed', 'plan_out_of_scope')
  assert.ok(!out.ok && out.reasonCode === 'origin_out_of_scope', JSON.stringify(out))
  assert.equal(sent.length, 0)
})

test("the live factory's own learned recipe wins over the fallback", async () => {
  const vault = new CapturedWireVault()
  vault.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/v2/docs',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ title: 'Board meeting agenda' }),
    responseStatus: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ title: 'Board meeting agenda', id: randomUUID() }),
    personaLabel: 'org_a_owner',
  })
  const { live, sent } = liveFactory(staticFallback(ORIGIN), vault)
  const out = await live.port.mintAndBind('org_a_owner', 'docs', 'victim_seed', 'plan_own_wins')
  assert.ok(out.ok, JSON.stringify(out))
  assert.ok(sent.length >= 1)
  assert.ok(
    sent.every(s => s.path === '/api/v2/docs'),
    'every setup send uses the vault recipe, never the fallback',
  )
})

import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import type { CanaryDagNode, WorldSetupRequest, WorldSetupResponse } from '../src/server/engine/engine-types.ts'
import { getRunCanaryRegistry, MAX_ECHO_LEAVES, RunCanaryRegistry, WORLD_SEED_PLAN_ID } from '../src/server/engine/entity-factory.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'

const ORIGIN = 'http://app.test'
const VICTIM = 'org-a:owner'
const ATTACKER = 'org-b:owner'
/** Random field names: proves the factory has zero field-name heuristics (no `name|title|email|slug` dictionary). */
const rk = (): string => `k${randomBytes(4).toString('hex')}`
const rid = (p: string): string => `${p}${randomBytes(5).toString('hex')}1`

interface Row { readonly id: string; readonly owner: string; readonly fields: Record<string, unknown> }

/** In-memory app with randomized nested field names, an enum-validated leaf, and a parent FK ownership check. */
function makeApp() {
  const f = { pOuter: rk(), pLabel: rk(), pId: rk(), cOuter: rk(), cMode: rk(), cLabel: rk(), cParent: rk(), cId: rk(), cWrap: rk(), owner: rk() }
  const hangars = new Map<string, Row>(), gadgets = new Map<string, Row>(), notes = new Map<string, Row>()
  const sent: WorldSetupRequest[] = []
  let seq = 0
  const json = (status: number, body: unknown, extra: Partial<WorldSetupResponse> = {}): WorldSetupResponse =>
    ({ status, exchangeId: `ex-${++seq}`, bodyText: JSON.stringify(body), ...extra })
  const handle = (req: WorldSetupRequest): WorldSetupResponse => {
    const who = req.principalId, body = req.body ? JSON.parse(req.body) as Record<string, Record<string, unknown>> : {}
    const segs = req.path.split('?')[0]!.split('/').filter(Boolean)
    if (req.method === 'POST' && req.path === '/api/hangars') {
      const id = rid('h'), inner = body[f.pOuter] ?? {}
      hangars.set(id, { id, owner: who, fields: { ...inner } })
      return json(201, { [f.cWrap]: { [f.pId]: id, [f.pLabel]: inner[f.pLabel], [f.owner]: `u_${who.length}x9` } })
    }
    if (req.method === 'POST' && req.path === '/api/gadgets') {
      const inner = body[f.cOuter] ?? {}
      if (inner[f.cMode] !== 'alpha') return json(400, { error: 'invalid enum' })
      const parent = hangars.get(String(inner[f.cParent]))
      if (!parent || parent.owner !== who) return json(403, { error: 'forbidden' })
      const id = rid('g')
      gadgets.set(id, { id, owner: who, fields: { ...inner } })
      return json(201, { [f.cWrap]: { [f.cId]: id, [f.cParent]: parent.id, [f.cLabel]: inner[f.cLabel], [f.cMode]: 'alpha' } })
    }
    if (req.method === 'GET' && segs[0] === 'api' && segs[1] === 'gadgets' && segs.length === 2) {
      return json(200, [...gadgets.values()].filter(g => g.owner === who).map(g => ({ [f.cId]: g.id, [f.cParent]: g.fields[f.cParent] })))
    }
    if (req.method === 'GET' && segs[0] === 'api' && segs[1] === 'gadgets' && segs.length === 3) {
      const g = gadgets.get(decodeURIComponent(segs[2]!))
      return g && g.owner === who ? json(200, { [f.cId]: g.id, [f.cLabel]: g.fields[f.cLabel] }) : json(404, {})
    }
    // Redirect flow: POST /organizations/<org>/notes -> 303 Location /organizations/<org>/notes/<id> -> HTML readback.
    if (req.method === 'POST' && segs[0] === 'organizations' && segs[2] === 'notes' && segs.length === 3) {
      const id = rid('n'), inner = body[f.pOuter] ?? {}
      notes.set(id, { id, owner: who, fields: { ...inner } })
      return { status: 303, exchangeId: `ex-${++seq}`, headers: { Location: `/organizations/${segs[1]}/notes/${id}` } }
    }
    if (req.method === 'GET' && segs[0] === 'organizations' && segs[2] === 'notes' && segs.length === 4) {
      const n = notes.get(segs[3]!)
      return n && n.owner === who ? { status: 200, exchangeId: `ex-${++seq}`, bodyText: `<html><h1>${String(n.fields[f.pLabel])}</h1></html>` } : json(404, {})
    }
    // Redirect whose new id sits under a ledger-mapped parent segment (`/projects/<id>`).
    if (req.method === 'POST' && req.path === '/projects') {
      const id = rid('p'), inner = body[f.pOuter] ?? {}
      notes.set(id, { id, owner: who, fields: { ...inner } })
      return { status: 302, exchangeId: `ex-${++seq}`, headers: { location: `${ORIGIN}/projects/${id}` } }
    }
    if (req.method === 'GET' && segs[0] === 'projects' && segs.length === 2) {
      const n = notes.get(segs[1]!)
      return n && n.owner === who ? { status: 200, exchangeId: `ex-${++seq}`, bodyText: `<p>${String(n.fields[f.pLabel])}</p>` } : json(404, {})
    }
    // Opaque create: 2xx JSON with only an id (no echo) -> canary must be attested by readback.
    if (req.method === 'POST' && req.path === '/v2/badges') {
      const id = rid('b'), inner = body[f.pOuter] ?? {}
      notes.set(id, { id, owner: who, fields: { ...inner } })
      return json(200, { [f.pId]: id })
    }
    if (req.method === 'GET' && segs[0] === 'v2' && segs[1] === 'badges' && segs.length === 3) {
      const n = notes.get(segs[2]!)
      return n && n.owner === who ? json(200, { [f.pId]: n.id, [f.pLabel]: n.fields[f.pLabel] }) : json(404, {})
    }
    return json(404, {})
  }
  const transport = async (req: WorldSetupRequest): Promise<WorldSetupResponse> => { sent.push(req); return handle(req) }
  return { f, hangars, gadgets, notes, sent, transport, handle }
}

/** Seed the victim's browser-captured create exemplars into a catalog + ledger (as Stage 0 discovery would). */
function seedVictimWorld(app: ReturnType<typeof makeApp>) {
  const { f } = app
  const catalog = new WireTemplateCatalog()
  const ledger = new PersonaObjectLedger({ principals: [{ id: VICTIM, tenantId: 'org-a', role: 'owner' }, { id: ATTACKER, tenantId: 'org-b', role: 'owner' }] })
  const capture = (path: string, body: unknown): WorldSetupResponse => {
    const requestBody = JSON.stringify(body)
    const res = app.handle({ origin: ORIGIN, method: 'POST', path, headers: {}, body: requestBody, principalId: VICTIM, arm: 'setup' })
    catalog.record({ origin: ORIGIN, method: 'POST', path, requestHeaders: { 'content-type': 'application/json' }, requestBody, responseStatus: res.status, responseBody: res.bodyText ?? '', personaLabel: VICTIM })
    return res
  }
  capture('/api/hangars', { [f.pOuter]: { [f.pLabel]: 'Blue hangar seven' } })
  const victimHangar = [...app.hangars.keys()][0]!
  ledger.record({ resourceId: victimHangar, entityKind: 'hangar', ownerPersona: VICTIM, tenant: 'org-a', role: 'owner', fieldName: f.pId, mintSource: 'browser' })
  // Enum leaf FIRST in document order so the per-leaf fallback must skip a rejected slot.
  capture('/api/gadgets', { [f.cOuter]: { [f.cMode]: 'alpha', [f.cParent]: victimHangar, [f.cLabel]: 'Spare gadget' } })
  return { catalog, ledger, victimHangar }
}

test('C11 factory: randomized nested field names + parent FK recursion bind the reflection-probed canary slot', async () => {
  const app = makeApp(), { catalog, ledger, victimHangar } = seedVictimWorld(app)
  const registry = new RunCanaryRegistry('run-fk')
  const factory = registry.createFactory({ ledger, catalog, transport: app.transport, allowedOrigins: [ORIGIN] })
  assert.equal(factory.learnFromCatalog(), 2)
  assert.equal(factory.isAttested('gadget'), false)

  const out = await factory.mintAndBind(ATTACKER, 'gadgets', 'victim_seed', 'plan-1')
  assert.ok(out.ok, `mint failed: ${JSON.stringify(out)}`)
  const h = out.handle
  const gadget = app.gadgets.get(h.entityId)!
  assert.equal(gadget.owner, ATTACKER)
  // Slot = the randomly named label leaf (reflection equality), never the enum leaf or the parent FK leaf.
  assert.equal(gadget.fields[app.f.cLabel], h.canary)
  assert.match(h.canary, /^kovo_tc_[0-9a-f]{32}$/)
  // Parent FK rebound by value equality onto a freshly minted attacker-owned hangar (never the victim's).
  const parentId = String(gadget.fields[app.f.cParent])
  assert.notEqual(parentId, victimHangar)
  assert.equal(app.hangars.get(parentId)?.owner, ATTACKER)
  assert.equal(h.anchorExchangeId, h.createExchangeId)
  assert.equal(h.createHasEchoJson, true)
  assert.deepEqual([h.scope, h.planId, h.persona, h.tenant, h.purpose, h.entityKind], ['proof_plan', 'plan-1', ATTACKER, 'org-b', 'victim_seed', 'gadget'])
  assert.ok(Object.isFrozen(h))
  // Requests: hangar (1, single slot) + gadget multi-slot probe (400) + label leaf (201): value-shape ranking tries the
  // free-text label before the closed-set enum leaf, so the rejected enum slot costs no per-leaf send.
  assert.equal(out.requests, 3)
  assert.ok(out.requests <= MAX_ECHO_LEAVES)
  assert.ok(ledger.query({ ownerPersona: ATTACKER, entityKind: 'hangar' }).some(e => e.resourceId === parentId && e.scope === 'proof_plan'))
  assert.ok(ledger.query({ ownerPersona: ATTACKER, entityKind: 'gadget' }).some(e => e.canaryMarker === h.canary))

  // Attested slot + attacker-owned parent => exactly one send next time.
  assert.equal(factory.isAttested('gadget'), true)
  const again = await factory.mintAndBind(ATTACKER, 'gadget', 'control', 'plan-1')
  assert.ok(again.ok)
  assert.equal(again.requests, 1)
  assert.equal(app.gadgets.get(again.handle.entityId)?.fields[app.f.cParent], parentId)
  assert.equal(registry.scopedLedger('plan-1').handles.length, 3) // hangar parent + 2 gadgets
  assert.ok(app.sent.every(r => r.arm === 'setup' && r.origin === ORIGIN))
})

test('C11 factory: parent FK cycle guard and out-of-scope origins fail closed without traffic', async () => {
  const app = makeApp(), ledger = new PersonaObjectLedger()
  const factory = new RunCanaryRegistry('run-cycle').createFactory({ ledger, transport: app.transport, allowedOrigins: [ORIGIN] })
  ledger.record({ resourceId: 'wq1a2b3c4d', entityKind: 'widget', ownerPersona: VICTIM, tenant: 'org-a', role: 'owner', fieldName: rk(), mintSource: 'browser' })
  const selfRef = { entityKind: 'widget', origin: ORIGIN, method: 'POST', path: '/api/widgets', bodyTemplate: { [rk()]: 'wq1a2b3c4d', [rk()]: 'text' }, source: 'explicit' as const }
  factory.learnObservedCreate({ origin: ORIGIN, method: 'POST', path: '/api/widgets', status: 201, requestBody: JSON.stringify(selfRef.bodyTemplate) })
  const cyc = await factory.mintAndBind(ATTACKER, selfRef, 'victim_seed', 'p')
  assert.deepEqual([cyc.ok, !cyc.ok && cyc.reasonCode], [false, 'parent_fk_cycle'])
  const off = await factory.mintAndBind(ATTACKER, { ...selfRef, origin: 'http://evil.test' }, 'victim_seed', 'p')
  assert.deepEqual([off.ok, !off.ok && off.reasonCode], [false, 'origin_out_of_scope'])
  const none = await factory.mintAndBind(ATTACKER, 'unknownthing', 'victim_seed', 'p')
  assert.deepEqual([none.ok, !none.ok && none.reasonCode], [false, 'no_recipe'])
  assert.equal(app.sent.length, 0)
})

test('C11 factory: 303 Location + readback binding keeps anchor === create and a separate readback exchange', async () => {
  const app = makeApp(), ledger = new PersonaObjectLedger({ principals: [{ id: VICTIM, tenantId: 'org-a', role: 'owner' }] })
  const registry = new RunCanaryRegistry('run-303')
  const factory = registry.createFactory({ ledger, transport: app.transport, allowedOrigins: [ORIGIN] })
  const org = 'orgq7x2k9w'
  const out = await factory.mintAndBind(VICTIM, {
    entityKind: 'note', origin: ORIGIN, method: 'POST', path: `/organizations/${org}/notes`, bodyTemplate: { [app.f.pOuter]: { [app.f.pLabel]: 'draft' } }, source: 'explicit',
  }, 'victim_seed', 'plan-r')
  assert.ok(out.ok, JSON.stringify(out))
  const h = out.handle
  assert.equal(h.anchorExchangeId, h.createExchangeId)
  assert.ok(h.readbackExchangeId && h.readbackExchangeId !== h.createExchangeId)
  assert.equal(h.createHasEchoJson, false)
  assert.ok(app.notes.has(h.entityId), 'entity id is the new Location segment, not the org id from the request path')
  assert.equal(app.notes.get(h.entityId)?.fields[app.f.pLabel], h.canary)
  // `ingestRedirectOrPathIds` harvests the same-origin Location parent ids into the persona ledger.
  assert.ok(ledger.query({ ownerPersona: VICTIM, entityKind: 'organization' }).some(e => e.resourceId === org))
  assert.deepEqual(ledger.ingestRedirectOrPathIds({ origin: ORIGIN, urlOrPath: `http://evil.test/organizations/${org}/notes`, ownerPersona: VICTIM, status: 303 }), [])
  // 302 absolute same-origin Location whose new id is itself harvested into the ledger by the redirect ingest.
  const p = await factory.mintAndBind(VICTIM, { entityKind: 'project', origin: ORIGIN, method: 'POST', path: '/projects', bodyTemplate: { [app.f.pOuter]: { [app.f.pLabel]: 'p' } }, source: 'explicit' }, 'victim_seed', 'plan-r')
  assert.ok(p.ok, JSON.stringify(p))
  assert.ok(app.notes.has(p.handle.entityId))
  assert.equal(p.handle.anchorExchangeId, p.handle.createExchangeId)
  assert.ok(ledger.query({ ownerPersona: VICTIM, entityKind: 'project' }).some(e => e.resourceId === p.handle.entityId))
})

test('C11 factory: 2xx JSON without echo is attested by a separate readback exchange', async () => {
  const app = makeApp(), ledger = new PersonaObjectLedger()
  const factory = new RunCanaryRegistry('run-rb').createFactory({ ledger, transport: app.transport, allowedOrigins: [ORIGIN] })
  const out = await factory.mintAndBind(VICTIM, {
    entityKind: 'badge', origin: ORIGIN, method: 'POST', path: '/v2/badges', bodyTemplate: { [app.f.pOuter]: { [app.f.pLabel]: 'x', [rk()]: 'y' } }, source: 'explicit',
  }, 'victim_seed', 'plan-b')
  assert.ok(out.ok, JSON.stringify(out))
  assert.equal(out.handle.createHasEchoJson, false)
  assert.equal(out.handle.anchorExchangeId, out.handle.createExchangeId)
  assert.ok(out.handle.readbackExchangeId && out.handle.readbackExchangeId !== out.handle.createExchangeId)
  assert.equal(app.notes.get(out.handle.entityId)?.fields[app.f.pLabel], out.handle.canary)
})

test('C11 factory: harvestBaselinePair returns an isolated, frozen, plan-scoped BaselineHandle', async () => {
  const app = makeApp(), { catalog, ledger } = seedVictimWorld(app)
  const registry = new RunCanaryRegistry('run-bl')
  const factory = registry.createFactory({ ledger, catalog, transport: app.transport, allowedOrigins: [ORIGIN] })
  factory.learnFromCatalog()
  assert.ok((await factory.mintAndBind(ATTACKER, 'gadget', 'attacker_mutation', 'plan-x')).ok)
  const victimGadget = [...app.gadgets.values()].find(g => g.owner === VICTIM)!
  const listOp = { origin: ORIGIN, method: 'GET', path: '/api/gadgets' }
  const a = await factory.harvestBaselinePair(VICTIM, ATTACKER, listOp, 'plan-A')
  const b = await factory.harvestBaselinePair(VICTIM, ATTACKER, listOp, 'plan-B')
  assert.ok(a.ok && b.ok, JSON.stringify([a, b]))
  assert.equal(a.baseline.victimBaselineId, victimGadget.id)
  assert.equal(a.baseline.entityKind, 'gadget')
  assert.notEqual(a.baseline.victimListExchangeId, a.baseline.attackerListExchangeId)
  assert.notEqual(a.baseline, b.baseline)
  assert.ok(Object.isFrozen(a.baseline))
  assert.deepEqual(registry.scopedLedger('plan-A').baselines.map(x => x.victimListExchangeId), [a.baseline.victimListExchangeId])
  assert.deepEqual(registry.scopedLedger('plan-B').baselines.map(x => x.victimListExchangeId), [b.baseline.victimListExchangeId])
  assert.equal(registry.scopedLedger('plan-x').baselines.length, 0)
  const unscoped = await factory.harvestBaselinePair(VICTIM, ATTACKER, listOp)
  assert.ok(unscoped.ok)
  assert.equal(registry.scopedLedger(WORLD_SEED_PLAN_ID).baselines.length, 0)
  const denied = await factory.harvestBaselinePair(VICTIM, ATTACKER, { ...listOp, origin: 'http://evil.test' }, 'plan-A')
  assert.deepEqual(denied, { ok: false, reasonCode: 'origin_out_of_scope' })
})

test('C11 registry: Stage 0.5 world_seed handles never shadow a plan baseline read unless explicitly referenced', () => {
  const registry = new RunCanaryRegistry('run-ws')
  const shared = 'gq9f8e7d6c'
  const node: CanaryDagNode = {
    nodeId: 'wbn_org-a_gadget_1', entity: 'gadgets', parentNodeId: null, depth: 0, tenantId: 'org-a', ownerPrincipalId: VICTIM,
    resourceId: shared, canary: `seed kovo_tc_${'ab'.repeat(16)}`, tenancyCanary: `kovo_tc_${'ab'.repeat(16)}`,
    createdExchangeId: 'ex-c', attestExchangeId: 'ex-r', scope: 'world_seed',
  }
  assert.equal(registry.registerWorldSeeds([node]), 1)
  assert.equal(registry.registerWorldSeeds([node]), 0, 'canary re-bind fails closed')
  registry.registerBaseline('plan-1', { victimListExchangeId: 'ex-v', attackerListExchangeId: 'ex-a', victimBaselineId: shared, entityKind: 'gadget' })
  assert.equal(registry.lookup('plan-1', shared), undefined)
  assert.equal(registry.lookup('plan-1', node.tenancyCanary), undefined)
  assert.equal(registry.scopedLedger('plan-1').handles.length, 0)
  assert.equal(registry.scopedLedger('plan-1').baselines[0]?.victimBaselineId, shared)
  assert.equal(registry.referenceWorldSeed('plan-1', 'kovo_tc_unknown'), false)
  assert.equal(registry.referenceWorldSeed('plan-1', node.tenancyCanary), true)
  const seen = registry.lookup('plan-1', shared)
  assert.deepEqual([seen?.scope, seen?.planId, seen?.anchorExchangeId, seen?.createExchangeId, seen?.readbackExchangeId, seen?.entityKind], ['world_seed', WORLD_SEED_PLAN_ID, 'ex-c', 'ex-c', 'ex-r', 'gadget'])
  assert.equal(registry.lookup('plan-2', shared), undefined, 'references are per plan')
  // A proof_plan handle never resolves inside another plan.
  assert.ok(registry.register({ ...seen!, canary: 'kovo_tc_p1', scope: 'proof_plan', planId: 'plan-1', entityId: 'gq1x' }))
  assert.equal(registry.lookup('plan-2', 'gq1x'), undefined)
})

test('C11 registry: run-scoped via registerRunDisposer (no cross-run bleed)', () => {
  const r1 = getRunCanaryRegistry('run-dispose-1'), r2 = getRunCanaryRegistry('run-dispose-2')
  assert.equal(getRunCanaryRegistry('run-dispose-1'), r1)
  assert.notEqual(r1, r2)
  runAllRunDisposers('run-dispose-1')
  assert.equal(r1.disposed, true)
  assert.equal(r2.disposed, false)
  assert.notEqual(getRunCanaryRegistry('run-dispose-1'), r1)
  runAllRunDisposers('run-dispose-1'); runAllRunDisposers('run-dispose-2')
})

test('C11 factory: Flash mintSpec is an untrusted hint cached only after live attestation', async () => {
  const app = makeApp(), { ledger } = seedVictimWorld(app)
  const factory = new RunCanaryRegistry('run-flash').createFactory({ ledger, transport: app.transport, allowedOrigins: [ORIGIN] })
  const hangar = [...app.hangars.keys()][0]!
  const bad = { entityKind: 'gadget', origin: ORIGIN, method: 'POST', path: '/api/gadgets', body: JSON.stringify({ [app.f.cOuter]: { [app.f.cMode]: '{{canary}}', [app.f.cParent]: hangar } }) }
  const r1 = await factory.mintAndBind(VICTIM, 'gadget', 'victim_seed', 'p', { mintSpec: bad })
  assert.equal(r1.ok, false)
  assert.equal(factory.recipeFor('gadget'), undefined, 'failed hint never cached')
  const offScope = await factory.mintAndBind(VICTIM, 'gadget', 'victim_seed', 'p', { mintSpec: { ...bad, origin: 'http://evil.test' } })
  assert.deepEqual([offScope.ok, !offScope.ok && offScope.reasonCode], [false, 'origin_out_of_scope'])
  const good = { ...bad, body: JSON.stringify({ [app.f.cOuter]: { [app.f.cMode]: 'alpha', [app.f.cParent]: hangar, [app.f.cLabel]: 'Gadget {{canary}}' } }) }
  const r2 = await factory.mintAndBind(VICTIM, 'gadget', 'victim_seed', 'p', { mintSpec: good })
  assert.ok(r2.ok, JSON.stringify(r2))
  assert.equal(r2.requests, 1)
  assert.equal(app.gadgets.get(r2.handle.entityId)?.fields[app.f.cLabel], r2.handle.canary)
  assert.equal(factory.recipeFor('gadget')?.source, 'flash_mint_spec')
  assert.equal(factory.isAttested('gadget'), true)
})

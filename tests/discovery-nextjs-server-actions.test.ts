/**
 * C7-B: Phase-0 pairs live Next.js Server Action ids (`Next-Action` header values) with their
 * `"use server"` export names and host page so workers can match WB-1 action names to real ids.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import {
  extractNextServerActionRefs,
  MAX_NEXT_ACTIONS_PER_CHUNK,
  MAX_NEXT_ACTIONS_PER_ORIGIN,
  NextServerActionLedger,
} from '../src/server/discovery/nextjs-server-actions.ts'
import { makeLabGrant, makeStore, setupApprovedRun, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

const ID_CHECKOUT = 'a1'.repeat(20) // 40 hex
const ID_PROFILE = '7f' + 'b2'.repeat(20) // 42 hex (Next 15 type-prefixed)
const ID_ORDERS = 'c3'.repeat(20)

const NEXT15_CHUNK = [
  '"use strict";(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[931],{4821:(e,t,n)=>{n.d(t,{x:()=>r});',
  `var a=n(3001);let r=(0,a.createServerReference)("${ID_CHECKOUT}",a.callServer,void 0,a.findSourceMapURL,"postCheckoutAction");`,
  `let s=(0, a.createServerReference)( '${ID_PROFILE}' , a.callServer, void 0, a.findSourceMapURL, 'updateProfileAction' );`,
  '}}]);',
].join('')

describe('C7-B extractNextServerActionRefs', () => {
  it('extracts 40/42-hex ids with trailing export names from minified Next 15 client chunks', () => {
    assert.deepEqual(extractNextServerActionRefs(NEXT15_CHUNK), [
      { actionId: ID_CHECKOUT, exportName: 'postCheckoutAction' },
      { actionId: ID_PROFILE, exportName: 'updateProfileAction' },
    ])
  })

  it('falls back to a non-minified binding name and leaves minified bindings unnamed', () => {
    const named = `export var listOrdersAction = createServerReference("${ID_ORDERS}", callServer);`
    assert.deepEqual(extractNextServerActionRefs(named), [{ actionId: ID_ORDERS, exportName: 'listOrdersAction' }])
    const minified = `let q=(0,a.createServerReference)("${ID_ORDERS}",a.callServer);`
    assert.deepEqual(extractNextServerActionRefs(minified), [{ actionId: ID_ORDERS }])
  })

  it('ignores non-hex / wrong-length ids, non-call mentions, unterminated calls, and dedupes', () => {
    const noise = [
      'createServerReference;',
      'createServerReference("not-a-hash", a.callServer, void 0, a.f, "x1")',
      `createServerReference("${'ab'.repeat(10)}", a.callServer)`,
      `createServerReference(\`${ID_CHECKOUT}\`, a.callServer)`,
      `createServerReference("${ID_CHECKOUT}", a.callServer, void 0, a.f, "postCheckoutAction")`,
      `createServerReference("${ID_CHECKOUT.toUpperCase()}", a.callServer)`,
      `createServerReference("${ID_PROFILE}", a.callServer, {`,
    ].join(';')
    assert.deepEqual(extractNextServerActionRefs(noise), [{ actionId: ID_CHECKOUT, exportName: 'postCheckoutAction' }])
    assert.deepEqual(extractNextServerActionRefs(''), [])
  })

  it('stays bounded on large bundles', () => {
    const ref = (i: number): string => `createServerReference("${i.toString(16).padStart(40, '0')}",a.callServer,void 0,a.f,"act${i}")`
    const many = Array.from({ length: MAX_NEXT_ACTIONS_PER_CHUNK + 20 }, (_, i) => ref(i)).join(';')
    const started = Date.now()
    assert.equal(extractNextServerActionRefs(many).length, MAX_NEXT_ACTIONS_PER_CHUNK)
    assert.equal(extractNextServerActionRefs(`createServerReference(${'('.repeat(50_000)}`).length, 0)
    assert.ok(Date.now() - started < 500)
  })
})

describe('C7-B NextServerActionLedger', () => {
  it('merges harvester ids, keeps page routes, and persists one structured fact per origin', () => {
    const ledger = new NextServerActionLedger()
    const origin = 'https://shop.example.test'
    const first = ledger.add({ origin, pageRoute: '/checkout', code: NEXT15_CHUNK, harvestedIds: [ID_ORDERS, 'masked-****', undefined] })
    assert.deepEqual(first.map(h => [h.actionId, h.exportName ?? null, h.pageRoute ?? null]), [
      [ID_CHECKOUT, 'postCheckoutAction', '/checkout'],
      [ID_PROFILE, 'updateProfileAction', '/checkout'],
      [ID_ORDERS, null, '/checkout'],
    ])
    // A later chunk that names the harvested-only id enriches the existing record (no duplicate).
    ledger.add({ origin, code: `export const listOrdersAction = createServerReference("${ID_ORDERS}", callServer)` })
    assert.equal(ledger.hints().length, 3)
    assert.equal(ledger.hints().find(h => h.actionId === ID_ORDERS)?.exportName, 'listOrdersAction')

    const facts: Array<{ origin: string; summary: string; data?: Record<string, unknown> }> = []
    const events: string[] = []
    const storage = {
      run: () => ({ id: 'run_1' }),
      worker: () => ({ id: 'asg_1', sourceOrigins: [origin] }),
      addFact: (_r: unknown, _a: unknown, input: { origin: string; summary: string; data?: Record<string, unknown> }) => { facts.push(input); return input },
      event: (_runId: string, kind: string) => { events.push(kind) },
    }
    const written = ledger.flush(storage as never, 'run_1', 'asg_1')
    assert.equal(written, 1)
    assert.deepEqual(events, ['phase0.next_server_actions'])
    assert.equal(facts[0]!.data?.subkind, 'next_server_actions')
    assert.ok(facts[0]!.summary.includes(`POST /checkout Next-Action: ${ID_CHECKOUT} -> postCheckoutAction`), facts[0]!.summary)
  })

  it('caps actions per origin and is a no-op without actions', () => {
    const ledger = new NextServerActionLedger()
    const storage = { run: () => undefined, worker: () => undefined, addFact: () => { throw new Error('unexpected') }, event: () => { throw new Error('unexpected') } }
    assert.equal(ledger.flush(storage as never, 'run_1', undefined), 0)
    for (let c = 0; c <= Math.ceil(MAX_NEXT_ACTIONS_PER_ORIGIN / MAX_NEXT_ACTIONS_PER_CHUNK); c += 1) {
      const n = MAX_NEXT_ACTIONS_PER_CHUNK
      const id = (i: number): string => (c * n + i).toString(16).padStart(40, '0')
      const code = Array.from({ length: n }, (_, i) => `createServerReference("${id(i)}",a.callServer)`).join(';')
      ledger.add({ origin: 'https://o.example.test', code })
    }
    assert.equal(ledger.hints().length, MAX_NEXT_ACTIONS_PER_ORIGIN)
  })
})

describe('C7-B Phase-0 wiring', () => {
  it('records POST <page> + Next-Action metadata and a next_server_actions fact from a served client chunk', async t => {
    const chunkPath = '/_next/static/chunks/app/page-c7b.js'
    const fx = await startHttpFixture(t, (req, _body, res) => {
      const url = (req.url ?? '/').split('?')[0]
      if (url === chunkPath) { res.setHeader('Content-Type', 'application/javascript'); res.end(NEXT15_CHUNK); return }
      if (url === '/') { res.setHeader('Content-Type', 'text/html'); res.end(`<!doctype html><html><head><script src="${chunkPath}" async></script></head><body>shop</body></html>`); return }
      res.statusCode = 404; res.setHeader('Content-Type', 'text/plain'); res.end('not found')
    })
    const { storage } = makeStore(t, 'kovo-c7b-next-actions-')
    const setup = await setupApprovedRun(storage, { seeds: [fx.origin], budgetRequests: 300 })
    const run = storage.run(setup.runId)
    const asset = run.candidates.find(c => c.origin === fx.origin) ?? run.candidates[0]!
    const worker = storage.makeWorker(run, 'threat_model', asset, 'Phase-0', 'C7-B Next actions', { sourceOrigins: [fx.origin] })

    const result = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => runPhase0Recon({
      storage, runId: setup.runId, scopeRevision: setup.run.scopeRevision, tier: 3, origins: [fx.origin], budgetRequests: 300,
      broker: new RequestBroker({ rejectUnauthorized: false }), grant: makeLabGrant(fx.origin, { tier: 3 }),
      signal: AbortSignal.timeout(30_000), assignmentId: worker.id,
    }))

    assert.ok(fx.requests.some(r => r.url?.startsWith(chunkPath)), 'client chunk was fetched')
    const actions = result.runtimeServerActions ?? []
    assert.deepEqual(actions.map(a => [a.actionId, a.exportName, a.pageRoute]).sort(), [
      [ID_PROFILE, 'updateProfileAction', '/'],
      [ID_CHECKOUT, 'postCheckoutAction', '/'],
    ].sort())

    const pageEp = storage.listEndpoints(setup.runId, { origin: fx.origin }).find(e => e.method === 'POST' && e.pathTemplate === '/')
    assert.ok(pageEp, 'host page recorded as a POST endpoint')
    assert.ok(storage.listEndpointParams(setup.runId).some(p => p.endpointId === pageEp.id && p.name === 'Next-Action' && p.location === 'header'))

    const fact = storage.listFacts(setup.runId, { kind: 'note' }).find(f => (f.data as { subkind?: string } | undefined)?.subkind === 'next_server_actions')
    assert.ok(fact, 'structured next_server_actions fact persisted for worker briefs')
    assert.ok(fact.summary.includes(`Next-Action: ${ID_CHECKOUT} -> postCheckoutAction`), fact.summary)
  })
})

/**
 * C24 W0-A Plane-1 `CapturedWireVault` + thin Plane-2 `WireTemplateCatalog` projection.
 *
 * Locks: lossless typed capture (tRPC SuperJSON numbers / booleans / `meta`, tenant-context headers), Next.js Flight
 * (`text/x-component`) response decoding, credential-header stripping with CSRF header-name custody, `M -> R` causal
 * readback links, byte-guard eviction accounting, and `composeRun` binding the run's vault onto `RunGraph`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { CapturedWireVault, routeFamilyOf } from '../src/server/engine/captured-wire-vault.ts'
import { hydrateWireCatalogFromStoredExchanges } from '../src/server/engine/run-world-state.ts'
import {
  getRunWireCatalog,
  WireTemplateCatalog,
} from '../src/server/engine/wire-template-catalog.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://app.example.test'
const ENTITY = '3f2b8c1e-9d4a-4e6b-8f1c-2a7d5e9b0c41'
const SESSION_VALUE = 'sess-value-0123456789abcdef'
const SUPERJSON = {
  json: {
    page: 1,
    active: true,
    archived: false,
    ratio: 0.5,
    tags: ['a', 'b', 'c', 'd', 'e', 'f'],
  },
  meta: { values: { since: ['Date'] } },
}

function manualClock(start = 1_000): { now: () => number; advance: (ms: number) => void } {
  let t = start
  return {
    now: () => t,
    advance: ms => {
      t += ms
    },
  }
}
const runtimeAt = (clock: { now: () => number }) => ({ env: {}, now: clock.now, random: () => 0.5 })

test('tRPC SuperJSON capture keeps exact JSON types and tenant headers in Plane 1 and Plane 2', () => {
  const catalog = new WireTemplateCatalog()
  const body = JSON.stringify(SUPERJSON)
  const ex = catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/trpc/invoice.list',
    requestHeaders: {
      'Content-Type': 'application/json',
      'x-trpc-source': 'react',
      'X-Team-Id': '42',
      cookie: `sid=${SESSION_VALUE}`,
    },
    requestBody: body,
    responseStatus: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ result: { data: { json: [{ id: ENTITY, total: 12 }] } } }),
    personaLabel: 'alice',
  })
  assert.ok(ex)
  const frame = catalog.vault.getById(ex.captureId!)
  assert.ok(frame, 'exemplar points at its Plane-1 frame')
  assert.equal(frame.rawRequestBody, body, 'Plane-1 body is verbatim')
  assert.equal(frame.transport, 'trpc')
  assert.equal(frame.requestHeaders['x-team-id'], '42')
  assert.equal(frame.requestHeaders.cookie, undefined)

  assert.equal(ex.redactedBodySkeleton?.kind, 'trpc')
  assert.deepEqual(
    ex.redactedBodySkeleton?.jsonShape,
    SUPERJSON,
    'Plane-2 template keeps numbers, booleans, full arrays and meta',
  )
  const serialized = JSON.stringify(ex)
  assert.ok(
    !serialized.includes('<number>') && !serialized.includes('<boolean>'),
    'zero type-erasure placeholders',
  )
  assert.ok(!serialized.includes(SESSION_VALUE), 'cookie never reaches Plane 2')
  assert.deepEqual(ex.tenantHeaders, { 'x-team-id': '42' })
  assert.equal(ex.requestHeaders?.['x-team-id'], '42')
  assert.equal(ex.requestHeaders?.['x-trpc-source'], 'react')
  assert.ok(ex.extractedEntityIds.some(id => id.resourceId === ENTITY))
})

test('Next-Action + text/x-component Flight responses are captured and their entity IDs extracted', () => {
  const catalog = new WireTemplateCatalog()
  const flight = `0:{"a":"$@1","f":"","b":"dev"}\n1:{"id":"${ENTITY}","name":"Q3 report","pinned":true}\n`
  const ex = catalog.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/projects',
    requestHeaders: {
      'next-action': 'a1b2c3d4e5f6',
      rsc: '1',
      'next-router-state-tree': '%5B%22%22%5D',
      'content-type': 'text/plain;charset=UTF-8',
      'x-org-id': 'org-7',
    },
    requestBody: JSON.stringify([{ projectId: ENTITY, limit: 25 }]),
    responseStatus: 200,
    responseHeaders: { 'content-type': 'text/x-component' },
    responseBody: flight,
    personaLabel: 'alice',
  })
  assert.ok(ex)
  const frame = catalog.vault.getById(ex.captureId!)!
  assert.equal(frame.transport, 'next-action')
  assert.equal(frame.responseMediaType, 'text/x-component')
  assert.equal(frame.rawResponseBody, flight, 'Flight body retained verbatim')
  assert.ok(frame.entityIds.includes(ENTITY))
  assert.equal(ex.redactedBodySkeleton?.kind, 'next_action')
  assert.deepEqual(ex.redactedBodySkeleton?.jsonShape, [{ projectId: ENTITY, limit: 25 }])
  assert.equal(ex.protocolHeaders.nextAction, 'a1b2c3d4e5f6')
  assert.equal(ex.protocolHeaders.rsc, '1')
  assert.equal(ex.protocolHeaders.nextRouterStateTree, '%5B%22%22%5D')
  assert.deepEqual(ex.tenantHeaders, { 'x-org-id': 'org-7' })
  assert.ok(
    ex.extractedEntityIds.some(id => id.resourceId === ENTITY),
    'Flight response entity ID reaches Plane 2',
  )
})

test('credential headers, CSRF values, secret fields and registered secrets are stripped; tenant headers survive', () => {
  const vault = new CapturedWireVault()
  const registered = 'reg-secret-value-9f8e7d6c'
  const frame = vault.record({
    origin: ORIGIN,
    method: 'POST',
    path: `/api/notes?page=2&X-Amz-Signature=abcdef0123456789&q=${registered}`,
    requestHeaders: {
      Cookie: `sid=${SESSION_VALUE}`,
      Authorization: 'Bearer abc.def.ghi',
      'Proxy-Authorization': 'Basic Zm9vOmJhcg==',
      'X-Api-Key': 'key-0123456789',
      'X-CSRF-Token': 'csrf-value-0123456789',
      'x-workspace-id': 'ws-9',
      'x-environment-id': 'env-prod',
      'x-project-id': 'p-1',
      'x-account-id': 'acct-5',
      'x-tenant-id': 't-3',
      'content-type': 'application/json',
    },
    requestBody: JSON.stringify({
      title: 'hi',
      count: 3,
      password: 'hunter22',
      nested: { apiKey: 'k1', note: registered },
    }),
    responseStatus: 201,
    responseHeaders: { 'set-cookie': `sid=${SESSION_VALUE}`, 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: ENTITY, accessToken: 'tok-123456' }),
    personaLabel: 'bob',
    secrets: [{ placeholder: '[reg]', value: registered }],
  })
  assert.ok(frame)
  const blob = JSON.stringify(frame)
  for (const leaked of [
    SESSION_VALUE,
    'abc.def.ghi',
    'Zm9vOmJhcg==',
    'key-0123456789',
    'csrf-value-0123456789',
    'hunter22',
    'tok-123456',
    registered,
    'abcdef0123456789',
  ])
    assert.ok(!blob.includes(leaked), `frame never carries ${leaked.slice(0, 6)}…`)
  assert.equal(frame.csrfHeaderName, 'x-csrf-token', 'CSRF header NAME kept for replay re-minting')
  for (const h of [
    'x-workspace-id',
    'x-environment-id',
    'x-project-id',
    'x-account-id',
    'x-tenant-id',
    'content-type',
  ])
    assert.ok(frame.requestHeaders[h], `${h} preserved`)
  assert.equal(frame.responseHeaders['set-cookie'], undefined)
  const body = JSON.parse(frame.rawRequestBody!) as Record<string, unknown>
  assert.equal(body.count, 3, 'non-secret numbers keep their type')
  assert.equal(body.password, '[redacted]')
  assert.ok(frame.pathAndQuery.includes('page=2'))

  const form = vault.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/login',
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: 'username=alice&password=hunter22&csrf_token=zzz999&remember=1',
    responseStatus: 302,
  })!
  assert.equal(form.transport, 'form')
  assert.ok(
    form.rawRequestBody!.includes('username=alice') && form.rawRequestBody!.includes('remember=1'),
  )
  assert.ok(!form.rawRequestBody!.includes('hunter22') && !form.rawRequestBody!.includes('zzz999'))
})

test('M -> R causal readback links by shared entity id and by route family', () => {
  const clock = manualClock()
  const vault = new CapturedWireVault({ runtime: runtimeAt(clock) })
  const json = { 'content-type': 'application/json' }
  const create = vault.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/invoices',
    requestHeaders: json,
    requestBody: JSON.stringify({ amount: 10 }),
    responseStatus: 201,
    responseHeaders: json,
    responseBody: JSON.stringify({ id: ENTITY }),
  })!
  assert.equal(create.isMutation, true)
  clock.advance(1_000)
  const readOne = vault.record({
    origin: ORIGIN,
    method: 'GET',
    path: `/api/invoices/${ENTITY}`,
    responseStatus: 200,
    responseHeaders: json,
    responseBody: JSON.stringify({ id: ENTITY, amount: 10 }),
  })!
  const readList = vault.record({
    origin: ORIGIN,
    method: 'GET',
    path: '/api/invoices',
    responseStatus: 200,
    responseHeaders: json,
    responseBody: '[]',
  })!
  const unrelated = vault.record({
    origin: ORIGIN,
    method: 'GET',
    path: '/api/profile',
    responseStatus: 200,
    responseHeaders: json,
    responseBody: '{}',
  })!
  const links = vault.causalReadbacks(create.captureId)
  const byReadback = new Map(links.map(l => [l.readbackId, l]))
  assert.equal(byReadback.get(readOne.captureId)?.via, 'entity_id')
  assert.deepEqual(byReadback.get(readOne.captureId)?.sharedEntityIds, [ENTITY])
  assert.equal(byReadback.get(readList.captureId)?.via, 'route_family')
  assert.equal(byReadback.has(unrelated.captureId), false)
  assert.equal(vault.snapshotCounters()['autorize.vault.causal_links'], 2)

  clock.advance(60 * 60_000)
  const stale = vault.record({
    origin: ORIGIN,
    method: 'GET',
    path: `/api/invoices/${ENTITY}`,
    responseStatus: 200,
    responseHeaders: json,
    responseBody: '{}',
  })!
  assert.ok(
    !vault.causalReadbacks(create.captureId).some(l => l.readbackId === stale.captureId),
    'readbacks outside the window are not linked',
  )
  assert.equal(routeFamilyOf('/api/trpc/invoice.byId'), '/api/trpc/invoice')
})

test('listReplayable / listTemplates / counters; byte guard evicts oldest frames and counts them', () => {
  const vault = new CapturedWireVault()
  vault.sealPhase0() // live probe churn (Tier 1): Phase-0 pins are covered by the multiplexed seeding suite
  const big = 'x'.repeat(60 * 1024)
  for (let i = 0; i < 400; i += 1)
    vault.record({
      origin: ORIGIN,
      method: 'GET',
      path: `/api/items?page=${i}`,
      responseStatus: 200,
      responseHeaders: { 'content-type': 'text/plain' },
      responseBody: big,
      personaLabel: 'alice',
    })
  vault.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/huge',
    requestHeaders: { 'content-type': 'text/plain' },
    requestBody: 'y'.repeat(40 * 1024),
    responseStatus: 200,
  })
  assert.equal(
    vault.record({ origin: 'ftp://nope', method: 'GET', path: '/', responseStatus: 200 }),
    null,
  )
  const c = vault.snapshotCounters()
  assert.equal(c['autorize.harvest.wire_frames_captured'], 401)
  assert.ok(c['autorize.vault.frames_evicted'] > 0, 'eviction is counted, never silent')
  assert.equal(c['autorize.vault.frames_retained'] + c['autorize.vault.frames_evicted'], 401)
  assert.ok(c['autorize.vault.bytes_retained'] <= 16 * 1024 * 1024)
  assert.equal(c['autorize.vault.frames_rejected'], 1)
  assert.equal(c['autorize.vault.bound'], 0)
  assert.equal(
    vault.listReplayable({ pathTemplate: '/api/huge' }).length,
    0,
    'a truncated request body is not replayable',
  )
  assert.equal(
    vault.listTemplates({ persona: 'alice' }).length,
    1,
    'one template per persona + operation',
  )
  assert.equal(vault.listReplayable({ persona: 'alice', limit: 3 }).length, 3)
  vault.bindRun('run-a')
  assert.throws(() => vault.bindRun('run-b'), /already bound/)
  vault.dispose()
  assert.equal(
    vault.record({ origin: ORIGIN, method: 'GET', path: '/', responseStatus: 200 }),
    null,
  )
})

test('stored-exchange backfill keeps Flight previews and host exchange ids', () => {
  const catalog = new WireTemplateCatalog()
  const flight = `0:{"a":"$@1","f":"","b":"dev"}\n1:{"id":"${ENTITY}"}\n`
  const row = {
    id: 'ex-1',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/projects',
    reqHeaders: { 'next-action': 'abc123' },
    respHeaders: {},
    status: 200,
    mediaType: 'text/x-component',
    bodyPreview: flight,
    personaHandle: 'alice',
  }
  const storage = { searchExchanges: () => [row] } as unknown as Parameters<
    typeof hydrateWireCatalogFromStoredExchanges
  >[1]
  assert.equal(hydrateWireCatalogFromStoredExchanges(catalog, storage, 'run-x', [], []), 1)
  const [ex] = catalog.snapshot()
  assert.equal(ex?.hostExchangeId, 'ex-1')
  assert.ok(ex?.extractedEntityIds.some(id => id.resourceId === ENTITY))
  assert.equal(catalog.vault.getById(ex!.captureId!)?.hostExchangeId, 'ex-1')
})

test('composeRun binds the run catalog vault onto RunGraph.capturedWireVault', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wire-vault-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
  })
  const deps = {
    storage,
    broker: new RequestBroker(),
    personaAuth: new PersonaAuthManager(),
    canaryBroker: new CanaryBroker({ storage }),
    profiles: [],
    signal: new AbortController().signal,
    maxDurationMs: 60_000,
    permitted: () => true,
  }
  const graph = composeRun(deps, run)
  t.after(() => disposeRunScope(run.id))
  assert.ok(graph.capturedWireVault, 'capturedWireVault composed')
  assert.equal(graph.capturedWireVault.boundRunId, run.id)
  assert.equal(graph.capturedWireVault.snapshotCounters()['autorize.vault.bound'], 1)
  const catalog = getRunWireCatalog(run.id)
  assert.ok(catalog)
  assert.equal(
    graph.capturedWireVault,
    catalog.vault,
    'RunGraph vault IS the run catalog vault (one Plane-1 store)',
  )
  catalog.record({ origin: ORIGIN, method: 'GET', path: '/api/me', responseStatus: 200 })
  assert.equal(
    graph.capturedWireVault.snapshotCounters()['autorize.harvest.wire_frames_captured'],
    1,
    'catalog captures land in the graph vault',
  )
  assert.equal(
    composeRun(deps, run).capturedWireVault,
    graph.capturedWireVault,
    'one vault per run',
  )
})

/**
 * tRPC batched / single SuperJSON slot decoding for Autorize confirmation and witness planning.
 *
 * Covers GET `?batch=1&input=<url-encoded { "0": { json } }>` decode + entity rebind (batch flag kept even when
 * the entity ID is `1`), POST batched SuperJSON mutable-leaf mutation with `meta` preserved, type-preserving
 * rebinds that keep `bigint` / `Date` annotations, mixed null-input batches, and plain-JSON round-trips.
 * Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { CapturedWireFrame } from '../src/server/core/ports/run-graph.ts'
import {
  compileMutatedFrame,
  rebindFrameEntityId,
} from '../src/server/engine/autorize-confirm-helpers.ts'
import {
  encodeProtocolQueryInput,
  extractProtocolInputScope,
  restoreSuperJsonMeta,
} from '../src/server/verify/compiler/protocol-input-scope.ts'

const JSON_HDR = { 'content-type': 'application/json' }
const q = (v: unknown): string => encodeURIComponent(JSON.stringify(v))

function frame(over: Partial<CapturedWireFrame>): CapturedWireFrame {
  return {
    captureId: 'cap-1',
    persona: 'attacker',
    origin: 'http://app.test',
    method: 'GET',
    pathAndQuery: '/api/trpc/document.get',
    pathTemplate: '/api/trpc/document.get',
    pathTruncated: false,
    requestHeaders: {},
    csrfHeaderName: null,
    rawRequestBody: null,
    requestBodyTruncated: false,
    status: 200,
    responseHeaders: {},
    responseMediaType: 'application/json',
    rawResponseBody: null,
    responseBodyTruncated: false,
    hostExchangeId: null,
    transport: 'trpc',
    operationKey: 'GET /api/trpc/document.get',
    isMutation: false,
    entityIds: ['42'],
    capturedAtMs: 0,
    ...over,
  }
}

const queryInput = (pathAndQuery: string): unknown => {
  const raw = new URLSearchParams(pathAndQuery.split('?')[1] ?? '').get('input')
  return raw === null ? undefined : JSON.parse(raw)
}

test('GET batched SuperJSON query input decodes to the member DTO and re-encodes verbatim', () => {
  const path = `/api/trpc/document.get?batch=1&input=${q({ 0: { json: { id: 42, teamId: 9 } } })}`
  const scope = extractProtocolInputScope(JSON.stringify(queryInput(path)))
  assert.ok(scope)
  assert.equal(scope.kind, 'trpc')
  assert.deepEqual(scope.frame, ['0', 'json'])
  const dto = (scope.root['0'] as { json: Record<string, unknown> }).json
  dto.id = 77
  const out = encodeProtocolQueryInput(path, scope.root)
  assert.ok(out?.startsWith('/api/trpc/document.get?batch=1&input=') && out)
  assert.deepEqual(queryInput(out), { 0: { json: { id: 77, teamId: 9 } } })
  const single = `/api/trpc/document.get?input=${q({ json: { id: 5 } })}&x=1#frag`
  assert.deepEqual(extractProtocolInputScope(JSON.stringify(queryInput(single)))?.frame, ['json'])
  const reSingle = encodeProtocolQueryInput(single, { json: { id: 6 } })
  assert.equal(reSingle, `/api/trpc/document.get?input=${q({ json: { id: 6 } })}&x=1`)
  assert.equal(encodeProtocolQueryInput('/api/items?page=2', {}), null)
  assert.equal(encodeProtocolQueryInput('/api/items?input=%E0%A4%A', {}), null)
})

test('GET batch rebind binds the entity ID inside input and never rewrites the batch flag', () => {
  const f = frame({
    entityIds: ['1'],
    pathAndQuery: `/api/trpc/document.get?batch=1&input=${q({ 0: { json: { id: 1, teamId: 9 } } })}`,
  })
  const r = rebindFrameEntityId(f, {}, '777')
  assert.ok(r)
  assert.match(r.pathAndQuery, /\?batch=1&input=/)
  assert.deepEqual(queryInput(r.pathAndQuery), { 0: { json: { id: 777, teamId: 9 } } })
})

test('GET batch rebind keeps SuperJSON meta for a type-preserving bigint ID rebind', () => {
  const input = { 0: { json: { id: '42' }, meta: { values: { id: ['bigint'] } } } }
  const f = frame({ pathAndQuery: `/api/trpc/document.get?batch=1&input=${q(input)}` })
  const r = rebindFrameEntityId(f, {}, '777')
  assert.ok(r)
  assert.deepEqual(queryInput(r.pathAndQuery), {
    0: { json: { id: '777' }, meta: { values: { id: ['bigint'] } } },
  })
})

test('POST batched SuperJSON: mutable-leaf mutation and ID rebind keep meta and the batch frame', () => {
  const body = {
    0: {
      json: { name: 'orig', folderId: '42', due: '2024-01-01T00:00:00.000Z' },
      meta: { values: { folderId: ['bigint'], due: ['Date'] } },
    },
  }
  const f = frame({
    method: 'POST',
    isMutation: true,
    pathAndQuery: '/api/trpc/folder.update?batch=1',
    pathTemplate: '/api/trpc/folder.update',
    operationKey: 'POST /api/trpc/folder.update',
    rawRequestBody: JSON.stringify(body),
  })
  const mut = compileMutatedFrame(f, JSON_HDR, undefined, 'kovo_canary_leaf')
  assert.ok(mut)
  assert.equal(mut.field, 'name')
  assert.equal(mut.pathAndQuery, '/api/trpc/folder.update?batch=1')
  const mutBody = JSON.parse(mut.body ?? '{}')
  assert.equal(mutBody['0'].json.name, 'kovo_canary_leaf')
  assert.equal(mutBody['0'].json.folderId, '42')
  assert.deepEqual(mutBody['0'].meta, body['0'].meta)

  const rebound = rebindFrameEntityId(f, JSON_HDR, '777')
  assert.ok(rebound)
  assert.equal(rebound.pathAndQuery, '/api/trpc/folder.update?batch=1')
  const rb = JSON.parse(rebound.body ?? '{}')
  assert.equal(rb['0'].json.folderId, '777')
  assert.deepEqual(rb['0'].meta, body['0'].meta)
})

test('single SuperJSON POST mutation targets a writable leaf inside json', () => {
  const f = frame({
    method: 'POST',
    isMutation: true,
    pathAndQuery: '/api/trpc/document.update',
    rawRequestBody: JSON.stringify({ json: { id: 42, title: 'orig' } }),
  })
  const mut = compileMutatedFrame(f, JSON_HDR, undefined, 'kovo_canary_leaf')
  assert.ok(mut)
  assert.deepEqual(JSON.parse(mut.body ?? '{}'), { json: { id: 42, title: 'kovo_canary_leaf' } })
})

test('mixed batches with null-input members scope to the richest object DTO', () => {
  const scope = extractProtocolInputScope(
    JSON.stringify({
      0: { json: null, meta: { values: ['undefined'] } },
      1: { json: { id: 42, t: 'x' } },
    }),
  )
  assert.equal(scope?.kind, 'trpc')
  assert.deepEqual(scope?.frame, ['1', 'json'])
  assert.equal(extractProtocolInputScope(JSON.stringify({ 0: { json: 42 } }))?.kind, 'object')
})

test('restoreSuperJsonMeta only restores when json leaf kinds are unchanged; plain JSON round-trips', () => {
  const orig = JSON.stringify({ json: { id: '42' }, meta: { values: { id: ['bigint'] } } })
  const kindChange = JSON.stringify({ json: { id: 42 }, meta: {} })
  assert.equal(restoreSuperJsonMeta(orig, kindChange), kindChange)
  const plain = JSON.stringify({ id: 42, name: 'x' })
  assert.equal(restoreSuperJsonMeta(plain, plain), plain)
  const rest = frame({
    transport: 'rest',
    method: 'PUT',
    pathAndQuery: '/api/folders/42',
    pathTemplate: '/api/folders/:id',
    rawRequestBody: plain,
  })
  const r = rebindFrameEntityId(rest, JSON_HDR, '777')
  assert.equal(r?.pathAndQuery, '/api/folders/777')
  assert.deepEqual(JSON.parse(r?.body ?? '{}'), { id: 777, name: 'x' })
  assert.deepEqual(extractProtocolInputScope(plain), {
    kind: 'object',
    root: { id: 42, name: 'x' },
    scope: null,
    frame: [],
  })
})

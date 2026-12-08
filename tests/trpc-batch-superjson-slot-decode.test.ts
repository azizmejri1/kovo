/**
 * tRPC batched / single SuperJSON slot decoding for Autorize confirmation and witness planning.
 *
 * Covers GET `?batch=1&input=<url-encoded { "0": { json } }>` decode + re-encode, mixed null-input batches,
 * SuperJSON meta restoration, and plain-JSON round-trips.
 * Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  encodeProtocolQueryInput,
  extractProtocolInputScope,
  restoreSuperJsonMeta,
} from '../src/server/verify/compiler/protocol-input-scope.ts'

const q = (v: unknown): string => encodeURIComponent(JSON.stringify(v))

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
  assert.deepEqual(extractProtocolInputScope(plain), {
    kind: 'object',
    root: { id: 42, name: 'x' },
    scope: null,
    frame: [],
  })
})

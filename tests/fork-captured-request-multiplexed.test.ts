/**
 * Universal captured-request fork (`forkCapturedRequest`) across multiplexed wire framings.
 *
 * Round-trips REST path `:id` / App Router `[id]` segments, query params (patch / append / remove), optional JSON key
 * addition (parent-qualified) with a bare-typo fail-closed guard, SuperJSON `meta.values` sync (type-preserving
 * restore + `unset` pruning), batched tRPC `?input=` rebinds, GraphQL `variables.input`, Next.js Server Action Flight
 * positional tuples, form / multipart bodies, `swapEntityId`, fail-closed credential / CSRF / hop-by-hop header
 * stripping, the REPL `ctx.fork` alias, and the structured fork live-trace counters. Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { CapturedWireFrame } from '../src/server/core/ports/run-graph.ts'
import { rebindFrameEntityId } from '../src/server/engine/autorize-confirm-helpers.ts'
import { buildReplScript } from '../src/server/engine/sandbox-repl.ts'
import {
  FORK_AUTORIZE_ENTITY_REBOUND,
  FORK_CAPTURED_FRAME_RESOLVED,
  forkTelemetryCounters,
} from '../src/server/protocol/fork-captured-request.ts'
import {
  buildCapturedReplay,
  type ExploreCapturedFrame,
  forkCapturedFrame,
} from '../src/server/verify/rpc/explore-rpc-captured.ts'

const JSON_HDR = { 'content-type': 'application/json' }
const q = (v: unknown): string => encodeURIComponent(JSON.stringify(v))
const queryInput = (pq: string): unknown =>
  JSON.parse(new URLSearchParams(pq.split('?')[1] ?? '').get('input') ?? 'null')

test('path :id and App Router [id] segments fork by template param name or index', () => {
  const rest = forkCapturedFrame(
    {
      method: 'GET',
      pathAndQuery: '/orgs/11/items/42?view=full',
      pathTemplate: '/orgs/:orgId/items/:id',
      headers: {},
    },
    { pathPatch: { id: '77' }, patch: { orgId: 12 } },
  )
  assert.equal(rest.pathAndQuery, '/orgs/12/items/77?view=full')
  assert.deepEqual(rest.patched, ['path.3', 'path.1'])
  const appRouter = forkCapturedFrame(
    {
      method: 'GET',
      pathAndQuery: '/projects/p-1/settings',
      pathTemplate: '/projects/[projectId]/settings',
      headers: {},
    },
    { pathPatch: { projectId: 'p-2' } },
  )
  assert.equal(appRouter.pathAndQuery, '/projects/p-2/settings')
  const byIndex = forkCapturedFrame(
    { method: 'GET', pathAndQuery: '/a/b/c', headers: {} },
    { pathPatch: { 1: 'z' } },
  )
  assert.equal(byIndex.pathAndQuery, '/a/z/c')
  const dot = forkCapturedFrame(
    { method: 'GET', pathAndQuery: '/a/b', headers: {} },
    { pathPatch: { 1: '..' } },
  )
  assert.equal(dot.pathAndQuery, '/a/%2E%2E', 'dot-segments can never escape the route')
  assert.throws(
    () =>
      forkCapturedFrame(
        { method: 'GET', pathAndQuery: '/a/b', headers: {} },
        { pathPatch: { missing: 'x' } },
      ),
    /pathPatch "missing" matches no captured slot/,
  )
})

test('query params patch in place, append when absent, and drop on null', () => {
  const out = forkCapturedFrame(
    { method: 'GET', pathAndQuery: '/items?page=1&size=10', headers: {} },
    { queryPatch: { page: 2, owner: 'u b', size: null } },
  )
  assert.equal(out.pathAndQuery, '/items?page=2&owner=u%20b')
  assert.deepEqual(out.patched, ['query.page', 'query.owner', 'query.size'])
})

test('JSON body: optional parent-qualified keys are upserted; a bare unknown key fails closed', () => {
  const frame = {
    method: 'POST',
    pathAndQuery: '/api/items',
    headers: JSON_HDR,
    body: '{"name":"n","meta":{"a":1}}',
  }
  const out = forkCapturedFrame(frame, { patch: { name: 'm', 'body.isAdmin': true, 'meta.b': 2 } })
  assert.deepEqual(JSON.parse(out.body!), { name: 'm', meta: { a: 1, b: 2 }, isAdmin: true })
  assert.throws(
    () => forkCapturedFrame(frame, { patch: { typoKey: 1 } }),
    /patch "typoKey" matches no captured slot/,
  )
  const method = forkCapturedFrame(frame, { method: 'put', pathOverride: '/api/items/9' })
  assert.equal(method.method, 'PUT')
  assert.equal(method.pathAndQuery, '/api/items/9')
  assert.equal(method.body, frame.body, 'unpatched body is replayed verbatim (GetPut)')
})

test('SuperJSON meta.values: type-preserving edits keep annotations, unset prunes them', () => {
  const body = JSON.stringify({
    json: { id: 7, big: '12', when: '2024-01-01T00:00:00.000Z', note: 'x' },
    meta: { values: { big: ['bigint'], when: ['Date'] } },
  })
  const frame = { method: 'POST', pathAndQuery: '/api/trpc/item.update', headers: JSON_HDR, body }
  const kept = JSON.parse(forkCapturedFrame(frame, { patch: { big: '99' } }).body!)
  assert.deepEqual(kept.meta.values, { big: ['bigint'], when: ['Date'] })
  assert.equal(kept.json.big, '99')
  const pruned = JSON.parse(forkCapturedFrame(frame, { unset: ['when'] }).body!)
  assert.equal('when' in pruned.json, false)
  assert.deepEqual(pruned.meta.values, { big: ['bigint'] })
  const added = JSON.parse(forkCapturedFrame(frame, { patch: { 'json.flag': true } }).body!)
  assert.equal(added.json.flag, true)
  assert.deepEqual(added.meta.values, { big: ['bigint'], when: ['Date'] })
})

test('batched tRPC ?input= rebinds the entity and keeps the batch flag even when the id is 1', () => {
  const out = forkCapturedFrame(
    {
      method: 'GET',
      pathAndQuery: `/api/trpc/doc.get?batch=1&input=${q({ 0: { json: { id: 1, teamId: 9 } } })}`,
      headers: {},
      entityIds: ['1'],
    },
    { swapEntityId: { to: '555' } },
  )
  assert.ok(out.pathAndQuery.includes('batch=1&'))
  assert.deepEqual(queryInput(out.pathAndQuery), { 0: { json: { id: 555, teamId: 9 } } })
  assert.deepEqual(out.rebound, ['query.input.0.json.id'])
  const unset = forkCapturedFrame(
    {
      method: 'GET',
      pathAndQuery: `/api/trpc/doc.get?input=${q({ json: { id: 3, extra: 'e' } })}`,
      headers: {},
    },
    { unset: ['extra'] },
  )
  assert.deepEqual(queryInput(unset.pathAndQuery), { json: { id: 3 } })
})

test('GraphQL variables.input patch and optional key addition', () => {
  const out = forkCapturedFrame(
    {
      method: 'POST',
      pathAndQuery: '/graphql',
      headers: { ...JSON_HDR, 'apollo-require-preflight': 'true' },
      body: JSON.stringify({
        query: 'mutation U($input: In!) { u(input: $input) { id } }',
        variables: { input: { id: '7' } },
      }),
    },
    { patch: { id: '8', 'input.role': 'viewer' } },
  )
  const body = JSON.parse(out.body!)
  assert.deepEqual(body.variables, { input: { id: '8', role: 'viewer' } })
  assert.equal(out.format, 'graphql-json')
  assert.equal(out.headers['apollo-require-preflight'], 'true')
})

test('Next.js Server Action Flight positional tuple keeps $undefined and accepts new keys', () => {
  const frame = {
    method: 'POST',
    pathAndQuery: '/items/7',
    headers: {
      'content-type': 'text/plain;charset=UTF-8',
      'next-action': 'a1b2',
      'next-router-state-tree': '%5B%5D',
    },
    body: JSON.stringify(['$undefined', { id: '7', name: 'n' }]),
    entityIds: ['7'],
  }
  const out = forkCapturedFrame(frame, { patch: { '1.extra': true }, swapEntityId: { to: '8' } })
  assert.deepEqual(JSON.parse(out.body!), ['$undefined', { id: '8', name: 'n', extra: true }])
  assert.equal(out.pathAndQuery, '/items/8')
  assert.deepEqual(out.rebound, ['path.1', 'body.1.id'])
  assert.equal(out.headers['next-action'], 'a1b2')
  assert.equal(out.headers['next-router-state-tree'], '%5B%5D')
})

test('swapEntityId with an explicit from rebinds path, query, and JSON slots (numeric kinds preserved)', () => {
  const out = forkCapturedFrame(
    {
      method: 'PATCH',
      pathAndQuery: '/teams/42?ref=42&x=1',
      headers: JSON_HDR,
      body: '{"teamId":42,"other":43}',
    },
    { swapEntityId: { from: '42', to: '99' } },
  )
  assert.equal(out.pathAndQuery, '/teams/99?ref=99&x=1')
  assert.deepEqual(JSON.parse(out.body!), { teamId: 99, other: 43 })
  const none = forkCapturedFrame(
    { method: 'GET', pathAndQuery: '/teams', headers: {} },
    { swapEntityId: { to: '1' } },
  )
  assert.deepEqual(none.rebound, [])
})

test('form and multipart bodies fork without breaking framing', () => {
  const form = forkCapturedFrame(
    {
      method: 'POST',
      pathAndQuery: '/f',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'id=7&n=a',
    },
    { patch: { id: '9', 'body.z': '1' } },
  )
  assert.equal(form.body, 'id=9&n=a&z=1')
  const boundary = 'BOUNDARY01'
  const mp = [
    '--' + boundary,
    'Content-Disposition: form-data; name="docId"',
    '',
    'd-1',
    '--' + boundary + '--',
    '',
  ].join('\r\n')
  const multipart = forkCapturedFrame(
    {
      method: 'POST',
      pathAndQuery: '/upload',
      headers: { 'content-type': `multipart/form-data; boundary=${boundary}` },
      body: mp,
    },
    { swapEntityId: { from: 'd-1', to: 'd-2' } },
  )
  assert.ok(multipart.body!.includes('\r\n\r\nd-2\r\n'))
  assert.ok(multipart.body!.startsWith(`--${boundary}`))
})

test('credential, CSRF, hop-by-hop and persona credential headers are stripped fail-closed; protocol headers survive', () => {
  const out = forkCapturedFrame(
    {
      method: 'POST',
      pathAndQuery: '/api/trpc/x.y',
      headers: {
        Cookie: 'sid=fake-session',
        Authorization: 'Bearer fake-token',
        'X-CSRF-Token': 'fake-csrf',
        'x-custom-csrf-binding': 'fake-csrf-2',
        'X-User': 'fake-persona-credential',
        'content-length': '12',
        host: 'app.test',
        'Content-Type': 'application/json',
        accept: 'application/json',
        'x-trpc-source': 'react',
        rsc: '1',
        'x-tenant-id': 't-1',
      },
      body: '{"json":{"a":1}}',
    },
    {
      credentialHeaders: new Set(['x-user']),
      headerPatch: { 'X-Tenant-Id': 't-2' },
      asPersona: 'member_b',
    },
  )
  assert.deepEqual(out.headers, {
    'content-type': 'application/json',
    accept: 'application/json',
    'x-trpc-source': 'react',
    rsc: '1',
    'x-tenant-id': 't-2',
  })
  assert.equal(out.persona, 'member_b')
  assert.ok(
    !JSON.stringify(out).includes('fake-'),
    'no captured credential value survives the fork',
  )
})

test('REPL ctx.fork aliases the capture fork RPC and buildCapturedReplay forks path params + entity ids', () => {
  assert.ok(
    buildReplScript('return 1').includes("fork: (captureId, opts) => __kovoRpc('ctx.replay'"),
  )
  const frame: ExploreCapturedFrame = {
    captureId: 'cap-fork-1',
    operationKey: 'GET /docs/:id',
    origin: 'http://app.test',
    method: 'GET',
    pathAndQuery: '/docs/41?team=5',
    replayHeaders: { accept: 'application/json', cookie: 'sid=fake' },
    persona: 'owner_a',
    exchangeIds: [],
  }
  const ctx = {
    persona: 'owner_b',
    tenantHeaders: { 'x-team': 'b' },
    credentialHeaders: new Set<string>(),
  }
  const { request, patched, rebound } = buildCapturedReplay(
    frame,
    {
      swapEntityId: { from: '41', to: '42' },
      queryPatch: { team: 6 },
      headerPatch: { 'x-trace': 't' },
    },
    ctx,
  )
  assert.equal(request.path, '/docs/42?team=6')
  assert.deepEqual(request.headers, { accept: 'application/json', 'x-team': 'b', 'x-trace': 't' })
  assert.deepEqual(patched, ['query.team'])
  assert.deepEqual(rebound, ['path.1'])
  assert.throws(
    () => buildCapturedReplay(frame, { swapEntityId: { from: '999', to: '1' } }, ctx),
    /no matching entity id/,
  )
})

test('fork live-trace counters: every fork resolves a frame; Autorize rebinds count separately', () => {
  const before = forkTelemetryCounters()
  forkCapturedFrame({ method: 'GET', pathAndQuery: '/a', headers: {} }, {})
  const frame = {
    captureId: 'cap-2',
    persona: 'attacker',
    origin: 'http://app.test',
    method: 'GET',
    pathAndQuery: '/docs/42',
    pathTemplate: '/docs/:id',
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
    transport: 'rest',
    operationKey: 'GET /docs/:id',
    isMutation: false,
    entityIds: ['42'],
    capturedAtMs: 0,
  } as CapturedWireFrame
  assert.deepEqual(rebindFrameEntityId(frame, {}, '43'), { pathAndQuery: '/docs/43' })
  assert.equal(rebindFrameEntityId({ ...frame, entityIds: ['nope'] }, {}, '43'), undefined)
  const after = forkTelemetryCounters()
  assert.equal(
    (after[FORK_CAPTURED_FRAME_RESOLVED] ?? 0) - (before[FORK_CAPTURED_FRAME_RESOLVED] ?? 0),
    3,
  )
  assert.equal(
    (after[FORK_AUTORIZE_ENTITY_REBOUND] ?? 0) - (before[FORK_AUTORIZE_ENTITY_REBOUND] ?? 0),
    1,
  )
})

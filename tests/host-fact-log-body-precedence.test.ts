import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { TranscriptStore, evaluateClaims } from '../src/server/verify-claims.ts'
import { correlateCapturedRequestBodies } from '../src/server/verify/script/agent-script-proof-transcript.ts'

const ORIGIN = 'http://app.local'
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')

function recordExchange(
  store: TranscriptStore,
  method: string,
  pathAndQuery: string,
  requestBody?: string,
  response: { status: number; body: string } = { status: 200, body: '{}' },
  wireBody: string | undefined = requestBody,
) {
  return store.record({
    op: 'http',
    startedAt: store.size + 1,
    durationMs: 5,
    request: {
      origin: ORIGIN,
      method,
      pathAndQuery,
      headers: { 'content-type': 'application/json' },
      bodyBytes: Buffer.byteLength(wireBody ?? ''),
      bodySha256: sha256(wireBody ?? ''),
      personaHandle: 'alice',
      actorRoleLabel: null,
      nonce: 'n-body-precedence',
    },
    response: {
      status: response.status,
      headers: { 'content-type': 'application/json' },
      bodyBytes: Buffer.byteLength(response.body),
      bodySha256: sha256(response.body),
      mediaType: 'application/json',
    },
    body: response.body,
    ...(requestBody !== undefined ? { rawRequestBody: requestBody } : {}),
  })
}

test('host fact log: store request body (or its absence) beats ordinal capture correlation on a shared key', () => {
  const store = new TranscriptStore()
  // ex1: empty body (store records nothing); ex2: same (method, origin, path) with a body.
  const ex1 = recordExchange(store, 'POST', '/api/items/7/publish')
  const ex2 = recordExchange(store, 'POST', '/api/items/7/publish', '{"force":true}')
  // ex3: a key where the store recorded no request body at all (capture-only gap); the request digest still
  // binds the body that went on the wire, exactly as `requestMeta.bodySha256` does in production.
  const ex3 = recordExchange(
    store,
    'PUT',
    '/api/items/7',
    undefined,
    undefined,
    '{"title":"renamed"}',
  )
  assert.equal(store.requestBody(ex1.exchangeId), undefined)
  assert.equal(store.requestBody(ex2.exchangeId), '{"force":true}')
  assert.equal(store.requestBody(ex3.exchangeId), undefined)

  // Broker captures skip empty bodies, so ordinal correlation pins ex2's body onto ex1.
  const rawRequestBodies = correlateCapturedRequestBodies(store, [
    {
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: '/api/items/7/publish',
      body: '{"force":true}',
    },
    { method: 'PUT', origin: ORIGIN, pathAndQuery: '/api/items/7', body: '{"title":"renamed"}' },
  ])
  assert.equal(
    rawRequestBodies.get(ex1.exchangeId),
    '{"force":true}',
    'precondition: capture map mis-attributes ex2 body to ex1',
  )

  const log = HostFactLog.fromTranscriptStore(store, { rawRequestBodies })
  assert.equal(
    log.getExchange(ex1.exchangeId)?.rawRequestBody,
    null,
    'ex1 must not inherit ex2 body',
  )
  assert.equal(log.getExchange(ex2.exchangeId)?.rawRequestBody, '{"force":true}')
  assert.equal(
    log.getExchange(ex3.exchangeId)?.rawRequestBody,
    '{"title":"renamed"}',
    'capture fills keys with no store body',
  )
})

test('host fact log: per-exchange store body wins over a conflicting capture entry for the same exchange', () => {
  const store = new TranscriptStore()
  const ex = recordExchange(store, 'PATCH', '/api/items/9', '{"name":"store"}')
  const log = HostFactLog.fromTranscriptStore(store, {
    rawRequestBodies: new Map([[ex.exchangeId, '{"name":"captured"}']]),
  })
  assert.equal(log.getExchange(ex.exchangeId)?.rawRequestBody, '{"name":"store"}')
})

test('host fact log: a same-key sibling overpost body never makes a body-less probe confirm mass assignment', () => {
  const store = new TranscriptStore()
  const invoice = (owner: string) => ({
    status: 200,
    body: JSON.stringify({ id: '42', owner_id: owner, status: 'open', amount: 1500 }),
  })
  const before = recordExchange(store, 'GET', '/api/invoices/42', undefined, invoice('u1'))
  const prb = recordExchange(store, 'PATCH', '/api/invoices/42', undefined, {
    status: 200,
    body: '{"ok":true}',
  })
  const sibBody = JSON.stringify({ owner_id: 'u2' })
  // The only owner_id write on this key is a sibling overpost the server denied.
  recordExchange(store, 'PATCH', '/api/invoices/42', sibBody, {
    status: 403,
    body: '{"error":"forbidden"}',
  })
  const after = recordExchange(store, 'GET', '/api/invoices/42', undefined, invoice('u2'))
  const rawRequestBodies = correlateCapturedRequestBodies(store, [
    { method: 'PATCH', origin: ORIGIN, pathAndQuery: '/api/invoices/42', body: sibBody },
  ])
  assert.equal(
    rawRequestBodies.get(prb.exchangeId),
    sibBody,
    'precondition: ordinal correlation pins the sibling body on the probe',
  )
  const factLog = HostFactLog.fromTranscriptStore(store, { rawRequestBodies })
  assert.equal(factLog.getExchange(prb.exchangeId)?.rawRequestBody, null)
  const res = evaluateClaims(
    store,
    [
      {
        kind: 'impact',
        impactClass: 'mass_assignment',
        beforeExchangeId: before.exchangeId,
        probeExchangeId: prb.exchangeId,
        afterExchangeId: after.exchangeId,
      },
    ],
    {
      factLog,
      allowedExchangeIds: new Set(store.list().map(r => r.exchangeId)),
      claimedImpact: 'mass_assignment',
      claimedBoundary: 'other',
      cwe: 'CWE-915',
      category: 'mass-assignment',
      title: 'Mass assignment overwrites invoice owner_id',
      description: null,
    },
  )
  assert.equal(res.passed, false)
})

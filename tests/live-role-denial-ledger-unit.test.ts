/**
 * `LiveRoleDenialLedger` unit contract: same-tenant owner-control vs member-variant denial pairing, fail-closed for
 * anonymous / cross-tenant / header-parity mismatches, typed-denied 2xx envelopes, page denials, member-alive
 * readbacks, and truncation telemetry at the pair ceiling.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  LIVE_DENIAL_LEDGER_PAIRS_RECORDED,
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'

const ORIGIN = 'http://app.local'
const JSON_HDR = { 'content-type': 'application/json' }
let n = 0
const ex = (over: Partial<LiveRoleDenialExchange>): LiveRoleDenialExchange => ({
  exchangeId: `ex_${(n += 1)}`,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/admin/reports',
  status: 200,
  credKey: 'owner',
  tenant: 'acme',
  requestHeaders: { accept: 'application/json', authorization: 'Bearer owner-token' },
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify({ reports: [{ id: 1, title: 'q1' }] }),
  ...over,
})
const member = (over: Partial<LiveRoleDenialExchange> = {}): LiveRoleDenialExchange =>
  ex({
    credKey: 'member',
    status: 403,
    requestHeaders: { accept: 'application/json', authorization: 'Bearer member-token' },
    responseBody: JSON.stringify({ error: 'forbidden' }),
    ...over,
  })
const withCounter = (maxPairs?: number) => {
  const counts = new Map<string, number>()
  const ledger = new LiveRoleDenialLedger({
    count: c => counts.set(c, (counts.get(c) ?? 0) + 1),
    ...(maxPairs !== undefined ? { maxPairs } : {}),
  })
  return { ledger, counts }
}

test('same-tenant owner 200 vs member 403 pairs and fires the counter (credential headers ignored)', () => {
  const { ledger, counts } = withCounter()
  const o = ex({
    requestHeaders: { Accept: 'application/json', Cookie: 'sid=a', 'X-CSRF-Token': 'a' },
  })
  ledger.recordExchange(o)
  const m = member({
    requestHeaders: { accept: 'application/json', cookie: 'sid=b', 'x-csrf-token': 'b' },
  })
  ledger.recordExchange(m)
  assert.equal(ledger.pairsRecorded, 1)
  const [p] = ledger.pairs()
  assert.equal(p!.ownerExchangeId, o.exchangeId)
  assert.equal(p!.memberExchangeId, m.exchangeId)
  assert.equal(p!.memberStatus, 403)
  assert.equal(p!.tenant, 'acme')
  assert.equal(p!.memberAliveExchangeId, null)
  assert.equal(counts.get(LIVE_DENIAL_LEDGER_PAIRS_RECORDED), 1)
  // Re-feeding the same differential never duplicates the pair.
  ledger.recordExchange(member())
  assert.equal(ledger.pairsRecorded, 1)
})

test('non-GET 403 records an operation_denial', () => {
  const { ledger } = withCounter()
  const body = JSON.stringify({ name: 'x' })
  ledger.recordExchange(ex({ method: 'POST', requestBody: body }))
  ledger.recordExchange(member({ method: 'POST', requestBody: body }))
  assert.equal(ledger.pairs()[0]?.kind, 'operation_denial')
})

test('anonymous exchanges never pair', () => {
  const { ledger } = withCounter()
  ledger.recordExchange(ex({}))
  ledger.recordExchange(member({ credKey: null }))
  ledger.recordExchange(member({ credKey: 'anon' }))
  assert.equal(ledger.recordPair(ex({}), member({ credKey: null })), false)
  assert.equal(ledger.pairsRecorded, 0)
})

test('cross-tenant or tenantless exchanges never pair', () => {
  const { ledger } = withCounter()
  ledger.recordExchange(ex({}))
  ledger.recordExchange(member({ tenant: 'globex' }))
  ledger.recordExchange(member({ credKey: 'm2', tenant: '' }))
  ledger.recordExchange(member({ credKey: 'm3', tenant: null }))
  assert.equal(
    ledger.recordPair(ex({ tenant: null }), member({ credKey: 'm4', tenant: null })),
    false,
  )
  assert.equal(ledger.pairsRecorded, 0)
})

test('non-credential request-header mismatch never pairs', () => {
  const { ledger } = withCounter()
  ledger.recordExchange(ex({ requestHeaders: { accept: 'application/json', 'x-tenant-id': 't1' } }))
  ledger.recordExchange(
    member({ requestHeaders: { accept: 'application/json', 'x-tenant-id': 't2' } }),
  )
  assert.equal(ledger.pairsRecorded, 0)
})

test('different canonical request bodies never pair; key-order-only differences do', () => {
  const { ledger } = withCounter()
  ledger.recordExchange(ex({ method: 'POST', requestBody: '{"a":1,"b":2}' }))
  ledger.recordExchange(member({ method: 'POST', requestBody: '{"a":1,"b":3}' }))
  assert.equal(ledger.pairsRecorded, 0)
  ledger.recordExchange(member({ method: 'POST', requestBody: '{"b":2,"a":1}' }))
  assert.equal(ledger.pairsRecorded, 1)
})

test('typed-denied 2xx GraphQL envelope pairs as an operation_denial via recordPair', () => {
  const { ledger, counts } = withCounter()
  const reqBody = JSON.stringify({ query: 'query { adminStats { total } }' })
  const base = { method: 'POST', pathAndQuery: '/graphql', requestBody: reqBody }
  const owner = ex({
    ...base,
    requestHeaders: JSON_HDR,
    responseBody: JSON.stringify({ data: { adminStats: { total: 3 } } }),
  })
  const denied = member({
    ...base,
    status: 200,
    requestHeaders: JSON_HDR,
    responseBody: JSON.stringify({
      data: null,
      errors: [{ message: 'no', extensions: { code: 'FORBIDDEN' } }],
    }),
  })
  assert.equal(ledger.recordPair(owner, denied), true)
  assert.equal(ledger.pairs()[0]?.kind, 'operation_denial')
  assert.equal(ledger.pairs()[0]?.memberStatus, 200)
  assert.equal(counts.get(LIVE_DENIAL_LEDGER_PAIRS_RECORDED), 1)
  // An owner whose own envelope is denied is never an owner control.
  assert.equal(ledger.recordPair(denied, member({ ...base, credKey: 'm2', status: 403 })), false)
})

test('page denial: GET owner 200 vs member 302 to a different path; self-redirect never pairs', () => {
  const { ledger } = withCounter()
  const page = { pathAndQuery: '/admin/settings', responseHeaders: { 'content-type': 'text/html' } }
  ledger.recordExchange(ex({ ...page, responseBody: '<html><body>settings</body></html>' }))
  ledger.recordExchange(
    member({
      ...page,
      credKey: 'self',
      status: 302,
      responseHeaders: { location: '/admin/settings?tab=1' },
    }),
  )
  assert.equal(ledger.pairsRecorded, 0)
  ledger.recordExchange(
    member({ ...page, status: 302, responseHeaders: { Location: '/dashboard' } }),
  )
  assert.equal(ledger.pairsRecorded, 1)
  assert.equal(ledger.pairs()[0]?.kind, 'page_denial')
  assert.equal(ledger.pairs()[0]?.memberStatus, 302)
})

test('memberAlive: the first principal-shaped GET 2xx by the member after its denial back-fills its pairs', () => {
  const { ledger } = withCounter()
  ledger.recordExchange(ex({}))
  ledger.recordExchange(member())
  assert.equal(ledger.pairs()[0]?.memberAliveExchangeId, null)
  // Not principal-shaped (no identity field pair): ignored.
  ledger.recordExchange(
    ex({ credKey: 'member', pathAndQuery: '/api/me', responseBody: JSON.stringify({ id: 7 }) }),
  )
  assert.equal(ledger.pairs()[0]?.memberAliveExchangeId, null)
  const alive = ex({
    credKey: 'member',
    pathAndQuery: '/api/me',
    responseBody: JSON.stringify({ user: { id: 7, email: 'm@x.test' } }),
  })
  ledger.recordExchange(alive)
  assert.equal(ledger.pairs()[0]?.memberAliveExchangeId, alive.exchangeId)
  // A later principal-shaped read never overwrites the first one.
  ledger.recordExchange(
    ex({
      credKey: 'member',
      pathAndQuery: '/api/me',
      responseBody: JSON.stringify({ userId: 'u7', username: 'm' }),
    }),
  )
  assert.equal(ledger.pairs()[0]?.memberAliveExchangeId, alive.exchangeId)
})

test('pair ceiling drops further pairs and emits truncation telemetry; dispose clears state', () => {
  const { ledger, counts } = withCounter(1)
  ledger.recordExchange(ex({}))
  ledger.recordExchange(member())
  ledger.recordExchange(member({ credKey: 'member2' }))
  assert.equal(ledger.pairsRecorded, 1)
  assert.equal(counts.get('rbac.live_denial_ledger.truncated'), 1)
  ledger.dispose()
  assert.equal(ledger.pairsRecorded, 0)
  assert.equal(ledger.pairs().length, 0)
})

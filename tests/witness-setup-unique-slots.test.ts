/**
 * Unique-sibling salting for replayed victim setup writes: retry-eligible rejection classification, format-preserving
 * salt grammar, and structural sibling-slot eligibility / ranking (zero word lists).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import {
  isRetryableSetupConflict,
  saltNonce,
  saltSlotValue,
  selectSiblingSaltSlots,
} from '../src/server/verify/compiler/trace-witness-unique-slots.ts'

const ORIGIN = 'http://127.0.0.1:1'
const JSON_HDRS = { 'content-type': 'application/json' }
const FLIGHT_HDRS = { 'content-type': 'text/x-component' }
const ROOT = '0:{"a":"$@1","f":"","b":"dev"}\n'
const NONCE = 'a1b2c3d4'
let seq = 0

function record(log: HostFactLog, path: string, reqBody: string | null, resBody: string) {
  return log.recordExchange({
    exchangeId: `ex_${(seq += 1)}`,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: path,
    status: 200,
    requestHeaders: { ...JSON_HDRS },
    rawRequestBody: reqBody,
    responseHeaders: { ...JSON_HDRS },
    rawResponseBody: resBody,
    actor: 'victim',
  })
}

function setupStep(log: HostFactLog, body: unknown, path = '/api/items'): TraceStep {
  const raw = JSON.stringify(body)
  const fact = record(log, path, raw, '{"ok":true}')
  return {
    fact,
    persona: 'victim',
    tpl: decodeTemplate({
      origin: ORIGIN,
      method: 'POST',
      path,
      headers: { ...JSON_HDRS },
      body: raw,
    }),
  }
}

const tplOf = (headers: Record<string, string>, body: string, path = '/api/items') => ({
  tpl: decodeTemplate({ origin: ORIGIN, method: 'POST', path, headers, body }),
})
const restStep = tplOf(JSON_HDRS, '{"title":"some title"}')
const actionStep = tplOf(
  { 'next-action': '7fdfcc14aa11bb22cc33', 'content-type': 'text/plain;charset=UTF-8' },
  JSON.stringify([{ title: 'some title' }]),
  '/items',
)
const gqlStep = tplOf(
  JSON_HDRS,
  JSON.stringify({
    query: 'mutation M($t: String!) { create(title: $t) { id } }',
    variables: { t: 'x' },
  }),
  '/graphql',
)
const res = (
  status: number | null,
  body: string | null,
  headers: Record<string, string> = JSON_HDRS,
) => ({
  status,
  responseHeaders: headers,
  rawResponseBody: body,
})

const select = (
  step: TraceStep,
  log: HostFactLog | undefined,
  over: Partial<Parameters<typeof selectSiblingSaltSlots>[0]> = {},
) =>
  selectSiblingSaltSlots({
    step,
    excludePaths: new Set(),
    carried: new Set(),
    log,
    personaEmails: new Set(),
    errorBody: '',
    maxSlots: 8,
    ...over,
  })

test('saltSlotValue preserves each slot grammar', () => {
  const email = saltSlotValue('invitee@example.test', NONCE)
  assert.equal(email, `invitee_k${NONCE}@example.test`)
  assert.equal(email, email.toLowerCase())
  assert.match(email, /@example\.test$/)

  const snake = saltSlotValue('attr_one', NONCE)
  assert.equal(snake, `attr_one_k${NONCE}`)
  assert.match(snake, /^[a-z][a-z0-9_]*$/)

  assert.equal(saltSlotValue('Attr-One', NONCE), `Attr-One-k${NONCE}`)
  assert.equal(saltSlotValue('item-one-2', NONCE), `item-one-2-k${NONCE}`)

  const url = new URL(saltSlotValue('https://hooks.example.test:8443/a/b?x=1', NONCE))
  assert.equal(url.origin, 'https://hooks.example.test:8443')
  assert.equal(url.pathname, '/a/b')
  assert.equal(url.searchParams.get('x'), '1')
  assert.equal(url.searchParams.get('kovo_u'), `k${NONCE}`)

  assert.equal(saltSlotValue('some title', NONCE), `some title k${NONCE}`)
  assert.equal(saltSlotValue('http://[bad', NONCE), `http://[bad k${NONCE}`)

  const long = 'a'.repeat(80)
  assert.equal(saltSlotValue(long, NONCE), `${'a'.repeat(48)}_k${NONCE}`)
})

test('saltNonce returns 8 lower-case hex chars', () => {
  assert.match(saltNonce(), /^[0-9a-f]{8}$/)
  assert.notEqual(saltNonce(), saltNonce())
})

test('isRetryableSetupConflict: conflict / validation statuses only', () => {
  for (const s of [409, 400, 422])
    assert.equal(isRetryableSetupConflict(restStep, res(s, '{}')), true, `status ${s}`)
  for (const s of [401, 403, 404, 405, 500, 501, 502, 302])
    assert.equal(isRetryableSetupConflict(restStep, res(s, '{}')), false, `status ${s}`)
  assert.equal(isRetryableSetupConflict(restStep, res(null, null)), false)
  assert.equal(isRetryableSetupConflict(restStep, res(200, '{"id":"x1"}')), false)
  assert.equal(isRetryableSetupConflict(restStep, res(201, null)), false)
})

test('isRetryableSetupConflict: 2xx in-band protocol errors, never denials', () => {
  const flightErr = `${ROOT}1:{"serverError":"Slug already taken"}\n`
  const flightDenied = `${ROOT}1:{"serverError":"Not authorized"}\n`
  assert.equal(isRetryableSetupConflict(actionStep, res(200, flightErr, FLIGHT_HDRS)), true)
  assert.equal(isRetryableSetupConflict(actionStep, res(200, flightDenied, FLIGHT_HDRS)), false)
  assert.equal(
    isRetryableSetupConflict(actionStep, res(200, `${ROOT}1:{"id":"p_1"}\n`, FLIGHT_HDRS)),
    false,
  )

  const gqlErr = JSON.stringify({ errors: [{ message: 'duplicate value' }], data: null })
  const gqlDenied = JSON.stringify({
    errors: [{ message: 'no', extensions: { code: 'FORBIDDEN' } }],
    data: null,
  })
  assert.equal(isRetryableSetupConflict(gqlStep, res(200, gqlErr)), true)
  assert.equal(isRetryableSetupConflict(gqlStep, res(200, gqlDenied)), false)
  assert.equal(
    isRetryableSetupConflict(gqlStep, res(200, JSON.stringify({ data: { create: { id: '1' } } }))),
    false,
  )
})

test('selectSiblingSaltSlots excludes refs, minted, carried, persona, typed literals and bare enums', () => {
  const log = new HostFactLog()
  record(log, '/api/seed', null, '{"handle":"srv-minted-77"}')
  const step = setupStep(log, {
    title: 'some title',
    code: 'attr_one',
    carriedSlug: 'shared-slug-1',
    scope: { scopeId: 'scope-a-1' },
    ref: '0b0e8f9a-1c2d-4e5f-8a9b-0c1d2e3f4a5b',
    handle: 'srv-minted-77',
    owner: 'Victim@Example.test',
    count: '42',
    on: 'true',
    at: '2026-12-01T10:00:00Z',
    level: 'HIGH',
    mode: 'inProgress',
    kind: 'text',
    email: 'invitee@example.test',
  })
  const sel = select(step, log, {
    excludePaths: new Set(['body.title']),
    carried: new Set(['shared-slug-1']),
    personaEmails: new Set(['victim@example.test']),
  })
  assert.deepEqual(sel.slotPaths, ['body.email', 'body.code'])
  assert.equal(sel.capped, false)

  const cited = select(step, log, {
    excludePaths: new Set(['body.title']),
    carried: new Set(['shared-slug-1']),
    personaEmails: new Set(['victim@example.test']),
    errorBody: '{"error":"kind must be unique"}',
  })
  assert.deepEqual(cited.slotPaths, ['body.kind', 'body.email', 'body.code'])
})

test('selectSiblingSaltSlots ranks error-cited > email > slug > free text > URL', () => {
  const log = new HostFactLog()
  const step = setupStep(log, {
    site: 'https://site.example.test/a',
    title: 'some title',
    code: 'attr_one',
    email: 'invitee@example.test',
    label: 'attr-two-9',
  })
  const plain = select(step, log)
  assert.deepEqual(plain.slotPaths, [
    'body.email',
    'body.code',
    'body.label',
    'body.title',
    'body.site',
  ])
  const byValue = select(step, log, { errorBody: 'value attr-two-9 already exists' })
  assert.equal(byValue.slotPaths[0], 'body.label')
  const byKey = select(step, log, { errorBody: '{"errors":{"title":["taken"]}}' })
  assert.equal(byKey.slotPaths[0], 'body.title')
})

test('selectSiblingSaltSlots respects maxSlots and reports capped', () => {
  const step = setupStep(new HostFactLog(), {
    title: 'some title',
    code: 'attr_one',
    email: 'invitee@example.test',
  })
  const sel = select(step, undefined, { maxSlots: 2 })
  assert.deepEqual(sel.slotPaths, ['body.email', 'body.code'])
  assert.equal(sel.capped, true)
  const exact = select(step, undefined, { maxSlots: 3 })
  assert.equal(exact.capped, false)
  assert.equal(exact.slotPaths.length, 3)
})

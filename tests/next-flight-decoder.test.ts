/**
 * `decodeNextFlightPayload` / Next-Action codec `dataPayload` pins (R3-05 post-review of c21-w0b-flight-payload-decoder).
 * Each bypass shape has a vulnerable-shape pin plus a clean twin: the action result is the row the root envelope names
 * (never an earlier decoy row), duplicate value-row ids are ambiguous, shared-ref DAGs never amplify, and non-Flight /
 * error / denial / redirect / truncated streams never yield a payload. Pure, synchronous.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  classifyNextActionResponse,
  decodeNextFlightPayload,
  extractNextActionFlightData,
} from '../src/server/core/http/next-flight.ts'
import { decodeNextActionResponse } from '../src/server/protocol/codecs/next-action.ts'
import type {
  ProtocolRequestView,
  ProtocolResponseView,
} from '../src/server/protocol/operation-ir.ts'

const FLIGHT = 'text/x-component'
const ENV = '0:{"a":"$@1","f":"","b":"build"}\n'
const ARR_ENV = '0:["$@1",["dev",null]]\n'
const ORIGIN = 'https://app.acme.test'

/** Row `i` = `["$@i+1","$@i+1"]`: a tiny body whose naive expansion is 2^levels leaves. */
function refDagBody(levels: number): string {
  let body = ENV
  for (let i = 1; i < levels; i++)
    body += `${i.toString(16)}:["$@${(i + 1).toString(16)}","$@${(i + 1).toString(16)}"]\n`
  return `${body}${levels.toString(16)}:"leaf"\n`
}

test('flight decoder: the envelope-named row wins over an earlier decoy row (object and array envelopes)', () => {
  const decoy = '2:{"email":"victim@acme.test","seats":40}\n'
  assert.deepEqual(
    decodeNextFlightPayload(`${ENV}${decoy}1:{"jobId":"job_7f","status":"queued"}\n`, FLIGHT),
    {
      jobId: 'job_7f',
      status: 'queued',
    },
  )
  assert.deepEqual(decodeNextFlightPayload(`${ARR_ENV}${decoy}1:{"ok":true}\n`, FLIGHT), {
    ok: true,
  })
  // Clean twin: the canonical in-order stream still decodes, with outlined refs resolved.
  assert.deepEqual(
    decodeNextFlightPayload(`${ENV}1:{"plan":"pro","owner":"$2"}\n2:{"id":"u_1"}\n`, FLIGHT),
    {
      plan: 'pro',
      owner: { id: 'u_1' },
    },
  )
  // Envelope-less streams keep the first-data-row behaviour.
  assert.deepEqual(decodeNextFlightPayload('1:{"x":1}\n2:{"y":2}\n', FLIGHT), { x: 1 })
})

test('flight decoder: an envelope naming a missing row, or a self-referencing envelope, yields no payload', () => {
  assert.equal(decodeNextFlightPayload(`${ENV}2:{"email":"victim@acme.test"}\n`, FLIGHT), undefined)
  assert.equal(
    decodeNextFlightPayload('0:{"a":"$@0","f":"","b":"x"}\n1:{"x":1}\n', FLIGHT),
    undefined,
  )
})

test('flight decoder: duplicate value-row ids are ambiguous and never decode', () => {
  assert.equal(
    decodeNextFlightPayload(`${ENV}1:{"ok":true}\n1:{"email":"victim@acme.test"}\n`, FLIGHT),
    undefined,
  )
  assert.equal(
    decodeNextFlightPayload(
      `${ENV}1:{"note":"$2"}\n2:T3,abc2:{"email":"victim@acme.test"}\n`,
      FLIGHT,
    ),
    undefined,
  )
  // Classification is unchanged (still a success); only the decoded payload is withheld.
  const body = `${ENV}1:{"ok":true}\n1:{"email":"victim@acme.test"}\n`
  assert.equal(
    classifyNextActionResponse({ status: 200, headers: { 'content-type': FLIGHT }, body }),
    'success',
  )
})

test('flight decoder: a shared-ref DAG cannot amplify past the body ceiling (fails closed), small shared refs still resolve', () => {
  const amplified = refDagBody(31)
  assert.ok(amplified.length < 1024)
  assert.equal(decodeNextFlightPayload(amplified, FLIGHT), undefined)
  assert.equal(
    classifyNextActionResponse({
      status: 200,
      headers: { 'content-type': FLIGHT },
      body: amplified,
    }),
    'rsc_error',
  )
  const wide = refDagBody(20)
  assert.equal(decodeNextFlightPayload(wide, FLIGHT), undefined)
  // Clean twin: a modest shared DAG (2^6 leaves) resolves.
  const small = decodeNextFlightPayload(refDagBody(6), FLIGHT)
  assert.equal(JSON.stringify(small).match(/leaf/g)?.length, 32)
  const shared = decodeNextFlightPayload(`${ENV}1:{"a":"$2","b":"$2"}\n2:{"id":"u_1"}\n`, FLIGHT)
  assert.deepEqual(shared, { a: { id: 'u_1' }, b: { id: 'u_1' } })
})

test('flight decoder: cycles and prototype keys fail safe', () => {
  assert.equal(decodeNextFlightPayload(`${ENV}1:{"x":"$@2"}\n2:{"y":"$@1"}\n`, FLIGHT), undefined)
  const v = decodeNextFlightPayload(
    `${ENV}1:{"__proto__":{"polluted":1},"constructor":{"prototype":{"p":1}}}\n`,
    FLIGHT,
  ) as Record<string, unknown>
  assert.equal(Object.getPrototypeOf(v), Object.prototype)
  assert.deepEqual(Object.keys(v), ['__proto__', 'constructor'])
  assert.equal(({} as Record<string, unknown>).polluted, undefined)
})

test('flight decoder: non-Flight content types never decode; content-type confusion fails closed', () => {
  const body = `${ENV}1:{"email":"victim@acme.test"}\n`
  for (const ct of [
    'application/json',
    'text/html',
    '',
    'text/x-componentx',
    'application/x-component',
  ]) {
    assert.equal(decodeNextFlightPayload(body, ct), undefined, ct)
  }
  assert.deepEqual(decodeNextFlightPayload(body, 'Text/X-Component; charset=utf-8'), {
    email: 'victim@acme.test',
  })
  assert.equal(extractNextActionFlightData({ 'content-type': 'application/json' }, body), undefined)
  assert.equal(extractNextActionFlightData(null, body), undefined)
  assert.equal(extractNextActionFlightData({ 'content-type': FLIGHT }, null), undefined)
})

test('flight decoder: error / denial / redirect / truncated streams never smuggle a payload', () => {
  const data = '1:{"email":"victim@acme.test"}\n'
  const streams = [
    `${ENV}${data}2:E{"digest":"boom"}\n`,
    `${ENV}${data}2:"Unauthorized"\n`,
    `${ENV}${data}2:{"error":"Forbidden"}\n`,
    `${ENV}${data}2:E{"digest":"NEXT_REDIRECT;replace;/login;307;"}\n`,
    `${ENV}${data}2:T40,short`,
  ]
  for (const s of streams)
    assert.equal(decodeNextFlightPayload(s, FLIGHT, ORIGIN), undefined, JSON.stringify(s))
  // A denial-shaped object inside a length-prefixed text chunk is chunk text, not a row.
  const chunk = 'note\n3:{"error":"Unauthorized"}'
  const clean = `${ENV}1:{"note":"$2"}\n2:T${Buffer.byteLength(chunk).toString(16)},${chunk}`
  assert.deepEqual(decodeNextFlightPayload(clean, FLIGHT), { note: chunk })
})

test('next-action codec: dataPayload is the envelope-named row; amplified streams are never ok', () => {
  const req: ProtocolRequestView = {
    method: 'POST',
    pathTemplate: '/billing',
    query: {},
    headers: { 'next-action': 'a1b2c3' },
    origin: ORIGIN,
  }
  const res = (bodyText: string): ProtocolResponseView => ({
    status: 200,
    headers: { 'content-type': FLIGHT },
    bodyText,
  })
  const ok = decodeNextActionResponse(
    req,
    res(`${ENV}2:{"email":"victim@acme.test"}\n1:{"ok":true}\n`),
  )
  assert.equal(ok.outcome, 'ok')
  assert.deepEqual(ok.dataPayload, { ok: true })
  const missing = decodeNextActionResponse(req, res(`${ENV}2:{"email":"victim@acme.test"}\n`))
  assert.equal(missing.outcome, 'ok')
  assert.equal('dataPayload' in missing, false)
  assert.equal(decodeNextActionResponse(req, res(refDagBody(31))).outcome, 'error')
})

/**
 * `projectRscFlightProps` pins: `text/x-component` RSC page Flight streams flatten deep React element props into a
 * shallow `rscProps` array; non-Flight media types, Flight `E` error rows, `NEXT_REDIRECT;` /
 * `NEXT_HTTP_ERROR_FALLBACK;` digests, truncated streams, and Server Action root envelopes (owned by the authoritative
 * `classifyNextActionResponse`) never project; prop key names are never interpreted; budget overruns fail closed and
 * report the truncation counter exactly once.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { classifyNextActionResponse } from '../src/server/core/http/next-flight.ts'
import { RSC_FLIGHT_PROJECTION_BUDGETS } from '../src/server/run-safety-budgets.ts'
import { projectRscFlightProps } from '../src/server/verify/inline/rsc-flight-projection.ts'

const FLIGHT = { 'Content-Type': 'text/x-component; charset=utf-8' }
const COUNTER = 'verify.witness_replay.rsc_flight_projection_truncated'

function nest(depth: number, leaf: unknown): unknown {
  let node = leaf
  for (let i = 0; i < depth; i++)
    node = ['$', i === depth - 1 ? 'html' : 'div', null, { children: node }]
  return node
}

const ITEMS = { items: [{ id: 'row_1', label: 'Row one', rels: [{ scopeId: 'scope_a1' }] }] }
const LEAF = ['$', '$L2', null, ITEMS]
const PAGE = [
  '0:{"P":null,"b":"build","c":["",""],"f":[["$","$L1",null,{}]]}\n',
  `1:${JSON.stringify(nest(14, '$3'))}\n`,
  '2:I["chunk",[],"List"]\n',
  `3:${JSON.stringify(LEAF)}\n`,
].join('')

function spy(): { calls: string[]; fn: (c: string) => void } {
  const calls: string[] = []
  return { calls, fn: c => calls.push(c) }
}

test('rsc projection: depth-14 page tree with a $<hex> reference row yields shallow item props', () => {
  const t = spy()
  const out = projectRscFlightProps(FLIGHT, PAGE, t.fn)
  assert.ok(out)
  assert.deepEqual(t.calls, [])
  const hit = out.rscProps.find(p => 'items' in p)
  assert.deepEqual(hit, ITEMS)
  assert.equal((hit as typeof ITEMS).items[0]!.rels[0]!.scopeId, 'scope_a1')
  // Pure children-only wrappers are structure, never emitted.
  assert.ok(out.rscProps.every(p => Object.keys(p).length > 0))
})

test('rsc projection: nested element tuples inside props are collected and omitted from the parent copy', () => {
  const inner = ['$', 'span', null, { recordId: 'row_2' }]
  const outer = [
    '$',
    'section',
    null,
    { title: 'scope_a1', children: [inner, 'text'], fallback: inner },
  ]
  const out = projectRscFlightProps(FLIGHT, `0:${JSON.stringify(outer)}\n`)
  assert.ok(out)
  assert.deepEqual(out.rscProps[0], { recordId: 'row_2' })
  assert.ok(
    out.rscProps.some(
      p => p.title === 'scope_a1' && Array.isArray(p.children) && p.children[0] === 'text',
    ),
  )
})

test('rsc projection: $$ unescapes, $undefined drops, other sentinels stay verbatim', () => {
  const el = ['$', 'p', null, { price: '$$12', gone: '$undefined', lazy: '$L9', dangling: '$7' }]
  const out = projectRscFlightProps(FLIGHT, `0:${JSON.stringify(el)}\n`)
  assert.deepEqual(out?.rscProps, [{ price: '$12', lazy: '$L9', dangling: '$7' }])
})

test('rsc projection: a valid length-prefixed T text row parses and resolves by reference', () => {
  const text = 'label é row_1'
  const len = Buffer.byteLength(text, 'utf8').toString(16)
  const body = `0:["$","p",null,{"label":"$1","id":"row_1"}]\n1:T${len},${text}2:"tail"\n`
  assert.deepEqual(projectRscFlightProps(FLIGHT, body)?.rscProps, [{ label: text, id: 'row_1' }])
})

test('rsc projection: non text/x-component media types never project', () => {
  for (const ct of ['text/html', 'application/xhtml+xml', 'text/plain', 'application/json']) {
    assert.equal(projectRscFlightProps({ 'content-type': ct }, PAGE), undefined)
  }
  assert.equal(projectRscFlightProps({}, PAGE), undefined)
  assert.equal(projectRscFlightProps(null, PAGE), undefined)
  assert.equal(projectRscFlightProps(FLIGHT, null), undefined)
})

test('rsc projection: Flight E error rows and NEXT_REDIRECT / NEXT_HTTP_ERROR_FALLBACK digests fail closed silently', () => {
  const t = spy()
  const bodies = [
    `${PAGE}4:E{"digest":"123","message":"boom"}\n`,
    `${PAGE}4:E\n`,
    `4:E{"digest":"123"}\n${PAGE}`,
    `${PAGE}4:{"digest":"NEXT_REDIRECT;replace;/elsewhere;307;"}\n`,
    `${PAGE}4:E{"digest":"NEXT_REDIRECT;push;/login;303;"}\n`,
    `${PAGE}4:{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}\n`,
    `${PAGE}4:["$","div",null,{"digest":"NEXT_HTTP_ERROR_FALLBACK;404"}]\n`,
  ]
  for (const body of bodies) assert.equal(projectRscFlightProps(FLIGHT, body, t.fn), undefined)
  assert.deepEqual(t.calls, [])
})

test('rsc projection: prop key names are record data, never a denial vocabulary (wire framing only)', () => {
  const props = [
    { result: { ok: false }, success: false },
    { serverError: 'nope', validationErrors: { field: ['bad'] } },
    { unauthorized: true, forbidden: true },
  ]
  for (const p of props) {
    const body = `0:${JSON.stringify(['$', 'section', null, p])}\n`
    assert.deepEqual(projectRscFlightProps(FLIGHT, body)?.rscProps, [p])
  }
})

test('rsc projection: Server Action responses are deferred to classifyNextActionResponse', () => {
  const action = '0:{"a":"$@1","f":"","b":"build"}\n1:{"serverError":"invalid scope"}\n'
  const okAction = '0:{"a":"$@1","f":"","b":"build"}\n1:{"data":{"id":"row_1"}}\n'
  for (const body of [action, okAction])
    assert.equal(projectRscFlightProps(FLIGHT, body), undefined)
  const classify = (body: string) =>
    classifyNextActionResponse({
      status: 200,
      headers: FLIGHT,
      body,
      requestHeaders: { 'next-action': 'a'.repeat(40) },
    })
  assert.notEqual(classify(action), 'success')
  assert.equal(classify(okAction), 'success')
})

test('rsc projection: malformed framing fails closed silently', () => {
  const t = spy()
  const bodies = [
    `0:["$","p",null,{"label":"$1"}]\n1:T40,short`,
    `${PAGE}not-a-row\n`,
    `${PAGE}\n\n`,
    `${PAGE}4:{"broken":\n`,
    `${PAGE}3:"duplicate"\n`,
    `0:["$","p",null,{"a":"$1"}]\n1:["$2"]\n2:["$1"]\n`,
  ]
  for (const body of bodies) assert.equal(projectRscFlightProps(FLIGHT, body, t.fn), undefined)
  assert.deepEqual(t.calls, [])
})

test('rsc projection: Server Action root envelopes are left to the flat-JSON path', () => {
  assert.equal(
    projectRscFlightProps(FLIGHT, '0:{"a":"$@1","f":"","b":"build"}\n1:{"id":"row_1"}\n'),
    undefined,
  )
  assert.equal(
    projectRscFlightProps(FLIGHT, '0:["$@1",["build",null]]\n1:{"id":"row_1"}\n'),
    undefined,
  )
})

test('rsc projection: oversized body fails closed and reports the counter once', () => {
  const t = spy()
  const pad = 'x'.repeat(RSC_FLIGHT_PROJECTION_BUDGETS.maxBodyBytes)
  assert.equal(projectRscFlightProps(FLIGHT, `${PAGE}4:"${pad}"\n`, t.fn), undefined)
  assert.deepEqual(t.calls, [COUNTER])
})

test('rsc projection: too many rows fails closed and reports the counter once', () => {
  const t = spy()
  let body = PAGE
  for (let i = 0; i <= RSC_FLIGHT_PROJECTION_BUDGETS.maxRows; i++)
    body += `${(i + 16).toString(16)}:1\n`
  assert.equal(projectRscFlightProps(FLIGHT, body, t.fn), undefined)
  assert.deepEqual(t.calls, [COUNTER])
})

test('rsc projection: element depth over maxPropsDepth fails closed and reports the counter once', () => {
  const t = spy()
  const deep = nest(RSC_FLIGHT_PROJECTION_BUDGETS.maxPropsDepth + 1, [
    '$',
    'p',
    null,
    { id: 'row_1' },
  ])
  assert.equal(projectRscFlightProps(FLIGHT, `0:${JSON.stringify(deep)}\n`, t.fn), undefined)
  assert.deepEqual(t.calls, [COUNTER])
  const ok = nest(RSC_FLIGHT_PROJECTION_BUDGETS.maxPropsDepth - 1, [
    '$',
    'p',
    null,
    { id: 'row_1' },
  ])
  assert.deepEqual(projectRscFlightProps(FLIGHT, `0:${JSON.stringify(ok)}\n`)?.rscProps, [
    { id: 'row_1' },
  ])
})

test('rsc projection: more collected props than maxCollectedProps fails closed with the counter', () => {
  const t = spy()
  const kids = Array.from(
    { length: RSC_FLIGHT_PROJECTION_BUDGETS.maxCollectedProps + 1 },
    (_, i) => ['$', 'li', `k${i}`, { id: `row_${i}` }],
  )
  assert.equal(
    projectRscFlightProps(
      FLIGHT,
      `0:${JSON.stringify(['$', 'ul', null, { children: kids }])}\n`,
      t.fn,
    ),
    undefined,
  )
  assert.deepEqual(t.calls, [COUNTER])
})

test('rsc projection: a shared reference DAG is expanded once (no amplification)', () => {
  let body = '0:["$","p",null,{"v":"$1"}]\n'
  const levels = 40
  for (let i = 1; i < levels; i++)
    body += `${i.toString(16)}:["$${(i + 1).toString(16)}","$${(i + 1).toString(16)}"]\n`
  body += `${levels.toString(16)}:"leaf"\n`
  const t = spy()
  const out = projectRscFlightProps(FLIGHT, body, t.fn)
  assert.ok(out)
  assert.deepEqual(t.calls, [])
})

test('rsc projection: id-less :H preload-hint and :N timing rows are skipped (parity with readFlightRows)', () => {
  const hints = [
    ':HL["/_next/static/css/app/layout.css","style"]\n',
    ':HL["/_next/static/media/font.woff2","font",{"crossOrigin":"","type":"font/woff2"}]\n',
    ':N1733.25\n',
  ]
  const [a, b, c] = PAGE.split(/(?<=\n)/)
  const rest = PAGE.split(/(?<=\n)/)
    .slice(3)
    .join('')
  const bodies = [
    `${hints.join('')}${PAGE}`,
    `${a}${hints[0]}${b}${hints[2]}${c}${hints[1]}${rest}`,
    `${PAGE}${hints.join('')}`.slice(0, -1),
  ]
  for (const body of bodies) {
    const t = spy()
    const out = projectRscFlightProps(FLIGHT, body, t.fn)
    assert.ok(out, body)
    assert.deepEqual(t.calls, [])
    assert.deepEqual(
      out.rscProps.find(p => 'items' in p),
      ITEMS,
    )
  }
})

test('rsc projection: malformed id-less rows and non-Flight bodies still fail closed', () => {
  const t = spy()
  const bodies = [
    `${PAGE}:{"id":"row_9"}\n`,
    `${PAGE}:"text"\n`,
    `${PAGE}:E{"digest":"123"}\n`,
    `${PAGE}:T5,hello\n`,
    `${PAGE}:\n`,
    `${PAGE}:hl["/x"]\n`,
    `:HL["/a.css","style"]\n<!DOCTYPE html><html></html>\n`,
    `:N12\n{"id":"row_1"}\n`,
    `${PAGE}123456789:HL["/a.css"]\n`,
  ]
  for (const body of bodies)
    assert.equal(projectRscFlightProps(FLIGHT, body, t.fn), undefined, body)
  assert.deepEqual(t.calls, [])
})

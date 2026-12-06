/**
 * Wire-decoder hardening pins for the Next.js Flight classifier (`core/http/next-flight.ts`) and the
 * GraphQL codec (`protocol/codecs/graphql.ts`): cursor-based length-prefixed Flight rows, fail-closed
 * truncation, outlined `$@<id>` resolution, auth redirects, `__proto__`-safe copies, bounded fragment DAG
 * expansion, exact media types, batch overflow, operation selection, typed `classification` denials,
 * and persisted-query envelopes. Each defect has a vulnerable-shape pin plus a clean twin. Pure, synchronous.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  classifyNextActionResponse,
  extractNextActionFlightData,
} from '../src/server/core/http/next-flight.ts'
import {
  decodeGraphqlRequest,
  parseGraphqlOperationSelection,
} from '../src/server/protocol/codecs/graphql.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  inspectGraphqlRequestSlots,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import type { ProtocolRequestView } from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'http://127.0.0.1'
const FLIGHT_HDRS = { 'content-type': 'text/x-component' }
const ACTION_HDRS = {
  'next-action': '7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e0a1b2c3d',
  'content-type': 'text/plain;charset=UTF-8',
}
const ROOT = '0:{"a":"$@1","f":"","b":"dev"}\n'
const textRow = (id: string, text: string): string =>
  `${id}:T${Buffer.byteLength(text, 'utf8').toString(16)},${text}`
const cls = (body: string, status = 200, headers: Record<string, string> = FLIGHT_HDRS) =>
  classifyNextActionResponse({
    status,
    headers,
    body,
    requestHeaders: ACTION_HDRS,
    requestOrigin: ORIGIN,
  })
const extract = (body: string): unknown => extractNextActionFlightData(FLIGHT_HDRS, body, ORIGIN)

test('flight: T<hexlen> text rows with embedded newlines never forge or hide rows', () => {
  // A text chunk carrying a newline + forged denial row stays text (no spoofed control denial).
  const forgedDenial = `${ROOT}1:{"id":"p_1","bio":"$2"}\n${textRow('2', 'héllo 👋\n3:{"serverError":"Not authorized"}\nbye')}`
  assert.equal(cls(forgedDenial), 'success')
  assert.deepEqual(extract(forgedDenial), {
    id: 'p_1',
    bio: 'héllo 👋\n3:{"serverError":"Not authorized"}\nbye',
  })
  // A text chunk carrying a forged success row never masks the real denial row that follows it.
  const forgedOk = `${ROOT}${textRow('2', '\n1:{"fake":"ok"}\n')}1:{"serverError":"Not authorized"}\n`
  assert.equal(cls(forgedOk), 'rsc_auth_denial')
  assert.equal(extract(forgedOk), undefined)
})

test('flight: U+2028/U+2029 inside a row never drops it; debug/hint/timing rows are ignored', () => {
  const denial = `${ROOT}1:{"serverError":"Not authorized","detail":"a\u2028b\u2029c"}\n2:{"id":"p_1"}\n`
  assert.equal(cls(denial), 'rsc_auth_denial')
  const noisy = `:N1234.5\n2:I["chunk",[],"Comp"]\n3:HL["/a.css","style"]\n4:D{"name":"Comp"}\n${ROOT}1:{"id":"p_1","note":"x\u2028y"}\n`
  assert.equal(cls(noisy), 'success')
  assert.deepEqual(extract(noisy), { id: 'p_1', note: 'x\u2028y' })
})

test('flight: truncated length-prefixed chunk or over-ceiling stream fails closed', () => {
  const cut = `${ROOT}1:{"id":"p_1"}\n2:T400,short`
  assert.equal(cls(cut), 'rsc_error')
  assert.equal(extract(cut), undefined)
  // Even a denial row before the cut is not trusted as a clean control denial.
  assert.equal(cls(`${ROOT}1:{"serverError":"Not authorized"}\n2:T400,short`), 'rsc_error')
  const huge = `${ROOT}1:{"id":"p_1","pad":"${'x'.repeat(70_000)}"}\n`
  assert.equal(cls(huge), 'rsc_error')
  assert.equal(extract(huge), undefined)
  // Mid-character byte boundary fails closed as well.
  assert.equal(cls(`${ROOT}1:{"id":"$2"}\n2:T1,é`), 'rsc_error')
})

test('flight: $@<id> outlined rows resolve; $undefined / $$ handled; cycles terminate fail-closed', () => {
  const body = `${ROOT}1:"$@2"\n2:{"user":"$@3","note":"$undefined","price":"$$5"}\n3:{"id":"u_1"}\n`
  assert.equal(cls(body), 'success')
  assert.deepEqual(extract(body), { user: { id: 'u_1' }, price: '$5' })
  for (const cyc of [`${ROOT}1:"$@1"\n`, `${ROOT}1:{"x":"$@2"}\n2:{"y":"$@1"}\n`]) {
    const t0 = performance.now()
    assert.equal(extract(cyc), undefined)
    assert.equal(cls(cyc), 'rsc_error')
    assert.ok(performance.now() - t0 < 50)
  }
  // Diamond ref DAG: memoized resolution stays linear, and the EXPANDED size is capped at the body ceiling, so a
  // 30 refs x 8 levels diamond (~6.6e11 leaves for any consumer walk) fails closed fast while a modest one resolves.
  const diamond = (width: number, levels: number): string =>
    Array.from(
      { length: levels },
      (_, i) => `${i + 1}:[${Array.from({ length: width }, () => `"$${i + 2}"`).join(',')}]\n`,
    ).join('') + `${levels + 1}:{"leaf":true}\n`
  const t0 = performance.now()
  assert.equal(extract(`${ROOT}${diamond(30, 8)}`), undefined)
  assert.equal(cls(`${ROOT}${diamond(30, 8)}`), 'rsc_error')
  assert.ok(performance.now() - t0 < 50)
  const dag = extract(`${ROOT}${diamond(3, 4)}`) as unknown[]
  assert.equal(dag.length, 3)
  assert.equal(JSON.stringify(dag).match(/leaf/g)?.length, 81)
  // Shared extractor: unknown ref ids stay raw tokens (never invented data; stub detectors read them as tokens).
  // The next-action codec decodes strictly and drops a dangling-ref payload instead (BH9, pinned below).
  assert.deepEqual(extract(`${ROOT}1:{"el":"$L7"}\n`), { el: '$L7' })
})

test('flight: __proto__ keys never mutate prototypes in resolved data', () => {
  const val = extract(`${ROOT}1:{"__proto__":{"polluted":true},"id":"$@2"}\n2:"p_1"\n`) as Record<
    string,
    unknown
  >
  assert.equal(Object.getPrototypeOf(val), Object.prototype)
  assert.equal(val.polluted, undefined)
  assert.equal(({} as Record<string, unknown>).polluted, undefined)
  assert.equal(Object.hasOwn(val, '__proto__'), true)
  assert.equal(val.id, 'p_1')
})

test('flight: 3xx Location / x-action-redirect / E-row redirects classify as denials, never success', () => {
  assert.equal(cls('', 303, { location: '/login?next=%2Fbilling' }), 'auth_redirect')
  assert.equal(cls('', 303, { location: `${ORIGIN}/auth/signin` }), 'auth_redirect')
  assert.equal(cls('', 303, { location: 'https://evil.test/login' }), 'rsc_error')
  assert.equal(cls('', 303, { location: '/dashboard' }), 'rsc_error')
  assert.equal(cls('', 303, { 'x-action-redirect': '/sign-in;replace' }), 'auth_redirect')
  assert.equal(cls(`${ROOT}1:E{"digest":"NEXT_REDIRECT;replace;/login;307;"}\n`), 'auth_redirect')
  assert.equal(cls(`${ROOT}1:E{"digest":"NEXT_NOT_FOUND"}\n`), 'rsc_error')
  assert.equal(cls(`${ROOT}1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}\n`), 'rsc_auth_denial')
  // C20 in-band next-safe-action envelopes keep their HTTP 200 denial / error classes.
  assert.equal(cls(`${ROOT}1:{"serverError":"Not authorized"}\n`), 'rsc_auth_denial')
  assert.equal(
    cls(`${ROOT}1:{"validationErrors":{"name":{"_errors":["Required"]}}}\n`),
    'rsc_error',
  )
  assert.equal(cls(`${ROOT}1:{"fieldErrors":{"email":["bad"]}}\n`), 'rsc_error')
  assert.equal(cls(`${ROOT}1:{"formErrors":["bad"]}\n`), 'rsc_error')
  assert.equal(cls(`${ROOT}1:{"data":{"id":"p_1"},"validationErrors":{}}\n`), 'success')
})

test('flight: void / silent `return null` Server Action successes stay ok but are never substantive', () => {
  const actionReq = decodeProtocolRequest({
    origin: ORIGIN,
    method: 'POST',
    path: '/settings',
    headers: ACTION_HDRS,
    body: [],
  })
  assert.equal(actionReq.transport, 'next-action')
  const decode = (body: string) =>
    decodeProtocolResponse(actionReq, { status: 200, headers: FLIGHT_HDRS, body })
  const silent = [
    '0:["$@1",["dev",null]]\n1:"$undefined"\n',
    `${ROOT}1:null\n`,
    `${ROOT}1:"$@2"\n2:null\n`,
    `${ROOT}1:"$@2"\n2:"$undefined"\n`,
    `${ROOT}1:[]\n`,
    `${ROOT}1:{}\n`,
    `${ROOT}1:{"data":null}\n`,
  ]
  for (const body of silent) {
    assert.equal(cls(body), 'success', body)
    const d = decode(body)
    assert.equal(d.outcome, 'ok', body)
    assert.equal(d.hasSubstantiveData, false, body)
  }
  // Clean twins: decoded payloads with real field values remain substantive.
  for (const body of [
    `${ROOT}1:{"id":"p_1","email":"a@b.test"}\n`,
    `${ROOT}1:"$@2"\n2:{"plan":"enterprise"}\n`,
    `${ROOT}1:{"ok":true}\n`,
    `${ROOT}1:"saved"\n`,
  ]) {
    const d = decode(body)
    assert.equal(d.outcome, 'ok', body)
    assert.equal(d.hasSubstantiveData, true, body)
  }
})

test('flight: dangling row refs / unresolved sentinels are never substantive Server Action data', () => {
  const actionReq = decodeProtocolRequest({
    origin: ORIGIN,
    method: 'POST',
    path: '/settings',
    headers: ACTION_HDRS,
    body: [],
  })
  const decode = (body: string) =>
    decodeProtocolResponse(actionReq, { status: 200, headers: FLIGHT_HDRS, body })
  const dangling = [
    '0:{"a":"$@1"}\n1:"$@2"\n',
    `${ROOT}1:{"x":"$@7"}\n`,
    `${ROOT}1:{"name":"alice","x":"$@7"}\n`,
    `${ROOT}1:["$7"]\n`,
    `${ROOT}1:"$Q2"\n`,
    `${ROOT}1:"$W2"\n`,
    `${ROOT}1:"$K2"\n`,
    `${ROOT}1:"$F2"\n`,
    `${ROOT}1:"$L2"\n`,
    `${ROOT}1:"$Tsome-temp-ref"\n`,
    `${ROOT}1:{"k":"$Kform"}\n`,
    `${ROOT}1:"$Sreact.suspense"\n`,
  ]
  for (const body of dangling) {
    assert.equal(cls(body), 'success', body)
    const d = decode(body)
    assert.equal(d.outcome, 'ok', body)
    assert.equal(d.hasSubstantiveData, false, body)
  }
  assert.equal(decode(`${ROOT}1:{"name":"alice","x":"$@7"}\n`).dataPayload, undefined)
  // R3-05 review: the shared extractor (composite stub detection, kernel oracles) keeps unresolved tokens raw, so a
  // GET Flight readback whose root is a dangling ref still reads as a bare token stub, never an undefined payload.
  assert.equal(extract(`${ROOT}1:"$@9"\n`), '$@9')
  assert.deepEqual(extract(`${ROOT}1:{"name":"alice","x":"$@7"}\n`), { name: 'alice', x: '$@7' })
  assert.equal(extract(`${ROOT}1:"$Sreact.suspense"\n`), '$Sreact.suspense')
  // Clean twins: resolvable typed refs, escaped `$$`, and Flight data scalars stay substantive.
  for (const body of [
    `${ROOT}1:"$Q2"\n2:[["k","v"]]\n`,
    `${ROOT}1:{"x":"$@2"}\n2:{"plan":"enterprise"}\n`,
    `${ROOT}1:"$$100"\n`,
    `${ROOT}1:{"at":"$D2026-12-05T00:00:00.000Z"}\n`,
    `${ROOT}1:{"n":"$n42"}\n`,
  ]) {
    const d = decode(body)
    assert.equal(d.outcome, 'ok', body)
    assert.equal(d.hasSubstantiveData, true, body)
  }
  assert.deepEqual(extract(`${ROOT}1:"$$100"\n`), '$100')
})

const gql = (body: unknown, extra: Partial<ProtocolRequestInput> = {}): ProtocolRequestInput => ({
  origin: ORIGIN,
  method: 'POST',
  path: '/graphql',
  headers: { 'content-type': 'application/json' },
  body,
  ...extra,
})
const diamondDoc = (levels: number, fanout: number): string => {
  const frags = Array.from(
    { length: levels },
    (_, i) =>
      `fragment F${i} on Query { ${i < levels - 1 ? Array.from({ length: fanout }, () => `...F${i + 1}`).join(' ') : 'secretReport { id }'} }`,
  )
  return `${frags.join(' ')} query Q { ...F0 }`
}

test('graphql: diamond fragment DAG expansion is visit-bounded and fails closed fast', () => {
  for (const levels of [8, 9]) {
    const query = diamondDoc(levels, 30)
    const t0 = performance.now()
    const slots = inspectGraphqlRequestSlots(gql({ query }))
    const sel = parseGraphqlOperationSelection(query, 'Q', {})
    assert.ok(performance.now() - t0 < 50, `levels=${levels} must not expand exponentially`)
    assert.equal(slots?.[0]?.truncated, true)
    assert.equal(sel, null)
  }
  // Clean twin: modest fragment reuse still resolves exactly.
  const ok =
    'fragment A on Query { me { id } } fragment B on Query { ...A ...A feed { id } } query Q { ...B ...A }'
  const slot = inspectGraphqlRequestSlots(gql({ query: ok }))![0]!
  assert.equal(slot.truncated, false)
  assert.equal(decodeProtocolRequest(gql({ query: ok })).opId, 'gql:query:feed,me')
  assert.ok(parseGraphqlOperationSelection(ok, 'Q', {}))
})

test('graphql: only exact application/graphql bodies are raw documents', () => {
  const env = JSON.stringify({ query: 'mutation { deleteRecord(id: "1") { id } }' })
  for (const ct of ['application/graphql+json', 'application/graphql-response+json']) {
    const d = decodeProtocolRequest(gql(env, { headers: { 'content-type': ct } }))
    assert.equal(d.opId, 'gql:mutation:deleteRecord', ct)
    assert.equal(d.isReadOperation, false, ct)
  }
  const raw = decodeProtocolRequest(
    gql('{ me { id } }', { headers: { 'content-type': 'Application/GraphQL; charset=utf-8' } }),
  )
  assert.equal(raw.opId, 'gql:query:me')
  // R3-05: a non-JSON raw document body under a non-exact graphql media type still wins over URL `?query=`
  // (the URL read must never relabel the executed body mutation as a read).
  const urlRead = `/graphql?query=${encodeURIComponent('{ me { id } }')}`
  for (const ct of ['application/graphql+json', 'application/graphql, application/graphql']) {
    const d = decodeProtocolRequest(
      gql('mutation { deleteRecord(id: "1") { id } }', {
        path: urlRead,
        headers: { 'content-type': ct },
      }),
    )
    assert.equal(d.opId, 'gql:mutation:deleteRecord', ct)
    assert.equal(d.isReadOperation, false, ct)
  }
})

test('graphql: oversized batches fail closed on request slots and response outcome', () => {
  const item = { query: '{ me { id } }' }
  const over = decodeProtocolRequest(gql(Array.from({ length: 33 }, () => item)))
  assert.ok(over.opId.endsWith(':overflow'), over.opId)
  assert.equal(over.isReadOperation, false)
  // GQL-OVF-01: a write hidden past MAX_BATCH must not let the batch read as a pure readback.
  const tailWrite = decodeProtocolRequest(
    gql([
      ...Array.from({ length: 32 }, () => item),
      { query: 'mutation { deleteRecord(id: "r_1") { id } }' },
    ]),
  )
  assert.ok(tailWrite.opId.endsWith(':overflow'), tailWrite.opId)
  assert.equal(tailWrite.isReadOperation, false)
  assert.ok(
    inspectGraphqlRequestSlots(gql(Array.from({ length: 33 }, () => item)))!.every(
      s => s.truncated,
    ),
  )
  const okItem = { data: { me: { id: 'u_1' } } }
  assert.equal(
    decodeProtocolResponse(over, { status: 200, json: Array.from({ length: 33 }, () => okItem) })
      .outcome,
    'error',
  )
  const denied = [
    { data: { me: null }, errors: [{ message: 'no', extensions: { code: 'FORBIDDEN' } }] },
    ...Array.from({ length: 32 }, () => okItem),
  ]
  assert.equal(decodeProtocolResponse(over, { status: 200, json: denied }).outcome, 'denied')
  // Clean twin: an at-limit batch stays complete.
  const full = decodeProtocolRequest(gql(Array.from({ length: 32 }, () => item)))
  assert.ok(!full.opId.endsWith(':overflow'))
  assert.equal(full.isReadOperation, true)
  assert.equal(
    decodeProtocolResponse(full, { status: 200, json: Array.from({ length: 32 }, () => okItem) })
      .outcome,
    'ok',
  )
})

test('graphql: operation selection honors operationName; comments/strings never read as mutations', () => {
  const doc = 'mutation Wipe { wipe { id } } query Read { me { id } }'
  const named = decodeProtocolRequest(gql({ query: doc, operationName: 'Read' }))
  assert.equal(named.opId, 'gql:query:me')
  assert.equal(named.isReadOperation, true)
  assert.equal(
    decodeProtocolRequest(gql({ query: doc, operationName: 'Wipe' })).isReadOperation,
    false,
  )
  for (const body of [{ query: doc }, { query: doc, operationName: 'Missing' }]) {
    const d = decodeProtocolRequest(gql(body))
    assert.equal(d.isReadOperation, false)
    assert.equal(d.opId, 'gql:truncated')
    assert.equal(inspectGraphqlRequestSlots(gql(body))![0]!.truncated, true)
  }
  for (const query of [
    '# mutation\n{ me { id } }',
    '{ search(q: "mutation { x }") { id } }',
    '{ search(q: """\nmutation\n""") { id } }',
  ]) {
    const d = decodeProtocolRequest(gql({ query }))
    assert.equal(d.isReadOperation, true, query)
    assert.ok(d.opId.startsWith('gql:query:'), d.opId)
  }
})

test('graphql: extensions.classification and partial-error empty data are never ok', () => {
  const req = decodeProtocolRequest(gql({ query: '{ secretReport { id } }' }))
  for (const c of ['FORBIDDEN', 'UNAUTHORIZED']) {
    const res = decodeProtocolResponse(req, {
      status: 200,
      json: {
        data: { secretReport: null },
        errors: [{ message: 'boom', extensions: { classification: c } }],
      },
    })
    assert.equal(res.outcome, 'denied', c)
    assert.equal(res.denialReason, c)
  }
  for (const data of [null, {}]) {
    const res = decodeProtocolResponse(req, {
      status: 200,
      json: { data, errors: [{ message: 'Something failed' }] },
    })
    assert.notEqual(res.outcome, 'ok')
  }
  // Clean twin: an unclassified INTERNAL_ERROR beside substantive data stays ok.
  const partial = {
    data: { secretReport: { id: 'r1' } },
    errors: [{ message: 'x', path: ['other'], extensions: { classification: 'INTERNAL_ERROR' } }],
  }
  assert.equal(decodeProtocolResponse(req, { status: 200, json: partial }).outcome, 'ok')
})

test('graphql: GET + decoding, __proto__-safe variables/args, persisted-query envelopes', () => {
  const get = decodeProtocolRequest({
    origin: ORIGIN,
    method: 'GET',
    path: '/graphql?query=query+GetMe+%7B+me+%7B+id+%7D+%7D&operationName=GetMe',
  })
  assert.equal(get.opId, 'gql:query:me')
  assert.equal(get.isReadOperation, true)

  const vars = JSON.parse('{"__proto__":{"isAdmin":true},"id":"1"}') as Record<string, unknown>
  const view: ProtocolRequestView = {
    origin: ORIGIN,
    method: 'POST',
    pathTemplate: '/graphql',
    query: {},
    headers: { 'content-type': 'application/json' },
    bodyJson: { query: 'query($id: ID) { rec(id: $id) { id } }', variables: vars },
  }
  const m = decodeGraphqlRequest(view)!
  assert.equal(Object.getPrototypeOf(m.args), Object.prototype)
  assert.equal(m.args.isAdmin, undefined)
  assert.equal(Object.hasOwn(m.args, '__proto__'), true)
  const sel = parseGraphqlOperationSelection(
    'query Q($__proto__: In) { rec(input: { __proto__: { isAdmin: true } }, v: $__proto__) { id } }',
    'Q',
    vars,
  )!
  assert.equal(Object.getPrototypeOf(sel.inlineArgs), Object.prototype)
  assert.equal((sel.inlineArgs as Record<string, unknown>).isAdmin, undefined)

  const hash = 'c'.repeat(64)
  const apq = (h: unknown, method = 'GET') =>
    method === 'GET'
      ? {
          origin: ORIGIN,
          method,
          path: `/graphql?extensions=${encodeURIComponent(JSON.stringify({ persistedQuery: { version: 1, ...(h ? { sha256Hash: h } : {}) } }))}`,
        }
      : gql({ extensions: { persistedQuery: { version: 1, sha256Hash: h } } })
  assert.equal(decodeProtocolRequest(apq(hash)).isReadOperation, true)
  assert.equal(decodeProtocolRequest(apq(hash, 'POST')).isReadOperation, false)
  assert.equal(decodeProtocolRequest(apq('abc')).isReadOperation, false)
  const noHash = decodeProtocolRequest(apq(undefined))
  assert.equal(noHash.transport, 'graphql')
  assert.equal(noHash.isReadOperation, false)
})

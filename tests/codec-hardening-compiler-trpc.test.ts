/**
 * Wire-codec hardening regressions for the shared slot / request compiler core and the tRPC codec.
 *
 * One concrete regression per audited defect class: tRPC SuperJSON `meta` hygiene, own-property JSON writes,
 * the single shared tRPC route rule, void batch projection, batch overflow + v10 streaming responses, batch
 * inference, primitive inputs, Flight `$` escaping + outlined refs, RFC 2046 multipart delimiters, repeated-key
 * slot paths, EntitySlot ranking, numeric control hygiene + post-encode canary scan, lossless unsafe integers,
 * truncated deep subtrees, tenant-selector ranking, path fidelity, `+`-as-space queries, transport hints,
 * bodiless readbacks, ID-key boundaries, linear-time segment checks, single-pass batch patching, and
 * case-insensitive header slots. Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { decodeTrpcResponse, trpcProceduresOf } from '../src/server/protocol/codecs/trpc.ts'
import { extractEnvelopeEntityIds, resolveEntitySlots } from '../src/server/protocol/entity-slot.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  compileControlEnvelope,
  compileReadbackEnvelope,
  compileVariant,
  decodeTemplate,
} from '../src/server/protocol/request-compiler.ts'
import { setJsonAtPath } from '../src/server/protocol/slot-codec-framings.ts'
import {
  decodeWireEnvelope,
  encodeWireEnvelope,
  patchWireSlot,
  patchWireSlots,
  projectBatchIndex,
  type WireEnvelopeInput,
} from '../src/server/protocol/slot-codec.ts'

const JSON_CT = { 'content-type': 'application/json' }

function patchJsonBody(
  req: WireEnvelopeInput,
  slotPath: string,
  value: string | number,
): Record<string, unknown> {
  const out = encodeWireEnvelope(patchWireSlot(decodeWireEnvelope(req), slotPath, value))
  return JSON.parse(out.body ?? 'null') as Record<string, unknown>
}

function multipartBody(parts: readonly [string, string][], boundary: string, pad = ''): string {
  const chunks = parts.map(
    ([name, v]) =>
      `--${boundary}${pad}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${v}\r\n`,
  )
  return `${chunks.join('')}--${boundary}--\r\n`
}

test('TRPC-01: patching a SuperJSON leaf prunes its conflicting meta.values / referentialEqualities entries', () => {
  const env = {
    json: {
      id: 'doc_1',
      due: '2024-01-01T00:00:00.000Z',
      count: '5',
      arr: [null],
      nested: { when: 'x' },
      a: { k: 'v' },
      b: { k: 'v' },
    },
    meta: {
      values: {
        due: ['Date'],
        count: ['bigint'],
        'arr.0': ['undefined'],
        nested: { when: ['Date'] },
      },
      referentialEqualities: { a: ['b'] },
      v: 1,
    },
  }
  const req: WireEnvelopeInput = {
    method: 'POST',
    path: '/api/trpc/doc.update',
    headers: JSON_CT,
    body: JSON.stringify(env),
  }
  assert.equal(decodeWireEnvelope(req).format, 'trpc-superjson')

  const due = patchJsonBody(req, 'body.json.due', 'not-a-date') as {
    json: Record<string, unknown>
    meta: Record<string, unknown>
  }
  assert.equal(due.json.due, 'not-a-date')
  assert.deepEqual(due.meta.values, {
    count: ['bigint'],
    'arr.0': ['undefined'],
    nested: { when: ['Date'] },
  })
  assert.deepEqual(due.meta.referentialEqualities, { a: ['b'] }, 'untouched ref groups survive')
  assert.equal(due.meta.v, 1)

  const arr = patchJsonBody(req, 'body.json.arr.0', 'filled') as {
    meta: { values: Record<string, unknown> }
  }
  assert.equal('arr.0' in arr.meta.values, false)
  const nested = patchJsonBody(req, 'body.json.nested.when', 'y') as {
    meta: { values: Record<string, unknown> }
  }
  assert.equal(
    'nested' in nested.meta.values,
    false,
    'nested tree annotation pruned (and emptied parent dropped)',
  )

  // `b` is restored from `a` on deserialize: patching inside `b` must drop that identity group.
  const ref = patchJsonBody(req, 'body.json.b.k', 'victim') as {
    json: { b: { k: string } }
    meta: Record<string, unknown>
  }
  assert.equal(ref.json.b.k, 'victim')
  assert.equal('referentialEqualities' in ref.meta, false)

  // Unrelated leaves keep meta byte-for-byte.
  const plain = patchJsonBody(req, 'body.json.id', 'doc_2') as { meta: unknown }
  assert.deepEqual(plain.meta, env.meta)
})

test('TRPC-02 / CC-07: sibling __proto__ keys survive patches and are never prototype mutations', () => {
  const body = '{"__proto__":{"isAdmin":true},"id":"doc_1"}'
  const out = encodeWireEnvelope(
    patchWireSlot(
      decodeWireEnvelope({ method: 'POST', path: '/api/docs', headers: JSON_CT, body }),
      'body.id',
      'doc_2',
    ),
  )
  assert.equal(out.body, '{"__proto__":{"isAdmin":true},"id":"doc_2"}')
  const direct = setJsonAtPath(JSON.parse(body), ['id'], 'x') as Record<string, unknown>
  assert.equal(Object.getPrototypeOf(direct), Object.prototype)
  assert.ok(Object.prototype.hasOwnProperty.call(direct, '__proto__'))

  const decoded = decodeProtocolRequest({
    method: 'POST',
    path: '/api/trpc/doc.update',
    headers: JSON_CT,
    body,
  })
  assert.equal(decoded.transport, 'trpc')
  assert.equal(Object.getPrototypeOf(decoded.args), Object.prototype)
  assert.ok(Object.prototype.hasOwnProperty.call(decoded.args, '__proto__'))
  assert.equal((decoded.args as { isAdmin?: unknown }).isAdmin, undefined)
})

test('TRPC-03: one shared tRPC route rule for the codec and the slot codec', () => {
  assert.deepEqual(trpcProceduresOf('/api/v1/trpc/doc.get'), ['doc.get'])
  assert.deepEqual(trpcProceduresOf('/app/trpc/a.b,c.d'), ['a.b', 'c.d'])
  assert.equal(trpcProceduresOf('/api/trpc/a/b'), null)
  for (const [path, trpc] of [
    ['/api/v1/trpc/doc.get', true],
    ['/app/trpc/doc.get', true],
    ['/api/trpc/a/b', false],
  ] as const) {
    const tree = decodeWireEnvelope({ method: 'POST', path, headers: JSON_CT, body: '{"id":"x"}' })
    assert.equal(tree.format.startsWith('trpc-'), trpc, `slot codec: ${path}`)
    assert.equal(
      decodeProtocolRequest({ method: 'POST', path, headers: JSON_CT, body: '{"id":"x"}' })
        .transport === 'trpc',
      trpc,
      `codec: ${path}`,
    )
  }
})

test('TRPC-04: void batch inputs project cleanly with no input / body', () => {
  const input = encodeURIComponent('{"1":{"id":"doc_9"}}')
  const get = decodeWireEnvelope({
    method: 'GET',
    path: `/api/trpc/user.me,doc.get?batch=1&input=${input}`,
  })
  const p0 = encodeWireEnvelope(projectBatchIndex(get, 0))
  assert.equal(p0.path, '/api/trpc/user.me')
  const p1 = encodeWireEnvelope(projectBatchIndex(get, 1))
  assert.equal(p1.path, `/api/trpc/doc.get?input=${encodeURIComponent('{"id":"doc_9"}')}`)
  assert.throws(() => projectBatchIndex(get, 2), /batch_index_out_of_bounds/)

  const post = decodeWireEnvelope({
    method: 'POST',
    path: '/api/trpc/user.me,user.ping?batch=1',
    headers: { ...JSON_CT, 'content-length': '2' },
    body: '{}',
  })
  const v = encodeWireEnvelope(projectBatchIndex(post, 1))
  assert.equal(v.body, undefined)
  assert.equal(
    Object.keys(v.headers).some(k => k.toLowerCase() === 'content-length'),
    false,
  )
})

test('TRPC-05: batch overflow fails closed; v10 numeric-keyed streaming responses are expanded', () => {
  const ok = { result: { data: { id: 1 } } }
  assert.equal(
    decodeTrpcResponse(
      { status: 200, headers: {}, json: Array.from({ length: 33 }, () => ok) },
      true,
    ).outcome,
    'error',
  )
  const streamed = decodeTrpcResponse(
    {
      status: 200,
      headers: {},
      json: { 0: ok, 1: { error: { json: { data: { code: 'UNAUTHORIZED' } } } } },
    },
    true,
  )
  assert.equal(streamed.outcome, 'denied')
  assert.ok(Array.isArray(streamed.dataPayload))
  const gap = decodeTrpcResponse({ status: 200, headers: {}, json: { 0: ok, 2: ok } }, true)
  assert.notEqual(gap.outcome, 'ok', 'a missing batch index is never read as success')

  const procs = Array.from({ length: 40 }, (_, i) => `p${i}.get`)
  const big = decodeProtocolRequest({
    method: 'GET',
    path: `/api/trpc/${procs.join(',')}?batch=1&input=${encodeURIComponent('{"39":{"id":"x"}}')}`,
  })
  assert.equal(big.opId, `trpc:batch:${procs.join(',')}`, 'identity is never truncated')
  assert.equal(big.argSlots.length, 0)
})

test('TRPC-05 (R3-05): non-canonical or mixed digit keys in a streaming batch object fail closed', () => {
  const ok = { result: { data: { id: 'usr_b', email: 'b@tenant-b.example' } } }
  const deny = { error: { json: { data: { code: 'FORBIDDEN', httpStatus: 403 } } } }
  for (const json of [
    { 0: ok, '00': deny },
    { 0: ok, '01': deny },
    { 0: deny, result: ok.result },
  ]) {
    const decoded = decodeTrpcResponse({ status: 200, headers: {}, json }, true)
    assert.equal(
      decoded.outcome,
      'error',
      `${Object.keys(json).join(',')}: a batch element is never dropped`,
    )
    assert.equal(decoded.hasSubstantiveData, false)
  }
})

test('TRPC-06: a single procedure with array / numeric-key input is never a batch', () => {
  for (const body of ['[1,2]', '{"0":"a","1":"b"}']) {
    const tree = decodeWireEnvelope({
      method: 'POST',
      path: '/api/trpc/doc.list',
      headers: JSON_CT,
      body,
    })
    assert.equal(tree.format, 'trpc-json', body)
  }
  assert.equal(
    decodeWireEnvelope({
      method: 'POST',
      path: '/api/trpc/doc.list?batch=1',
      headers: JSON_CT,
      body: '{"0":{}}',
    }).format,
    'trpc-batch',
  )
})

test('TRPC-07: plain primitive JSON inputs decode as the procedure input', () => {
  for (const [raw, want] of [
    ['42', 42],
    ['true', true],
    ['null', null],
  ] as const) {
    const d = decodeProtocolRequest({ method: 'GET', path: `/api/trpc/doc.get?input=${raw}` })
    assert.ok(Object.prototype.hasOwnProperty.call(d.args, 'input'), raw)
    assert.equal(d.args.input, want)
  }
  assert.equal(
    decodeProtocolRequest({ method: 'POST', path: '/api/trpc/doc.get', body: '7' }).args.input,
    7,
  )
})

test('NF-06/07: Flight `$$` escapes decode / re-encode and outlined `$<hex>` refs are immutable', () => {
  const req: WireEnvelopeInput = {
    method: 'POST',
    path: '/settings',
    headers: { 'next-action': 'abc123', 'content-type': 'text/plain' },
    body: '["$$literal","$1","$a0","$K2","plain"]',
  }
  const tree = decodeWireEnvelope(req)
  assert.equal(tree.format, 'next-flight-array')
  assert.equal(tree.nodes.get('body.0')?.value, '$literal')
  assert.equal(tree.nodes.get('body.1')?.meta?.flightSentinel, true)
  assert.equal(tree.nodes.get('body.2')?.meta?.flightSentinel, true)
  const out = encodeWireEnvelope(patchWireSlot(tree, 'body.4', '$probe'))
  assert.equal(out.body, '["$$literal","$1","$a0","$K2","$$probe"]')
  const tpl = decodeTemplate({
    method: 'POST',
    path: '/settings',
    headers: req.headers,
    body: req.body,
  })
  const r = compileVariant(tpl, { slotPath: 'body.1', value: 'x' })
  assert.equal(r.ok, false)
  assert.equal(!r.ok && r.reasonCode, 'immutable_control_slot')

  const mp = decodeWireEnvelope({
    method: 'POST',
    path: '/settings',
    headers: { 'next-action': 'abc123', 'content-type': 'multipart/form-data; boundary=fb' },
    body: multipartBody(
      [
        ['1_$ACTION_ID_abc', ''],
        ['1', '["$$x","$2"]'],
      ],
      'fb',
    ),
  })
  assert.equal(mp.nodes.get('body.1.0')?.value, '$x')
  assert.match(
    encodeWireEnvelope(patchWireSlot(mp, 'body.1.0', '$y')).body ?? '',
    /\["\$\$y","\$2"\]/,
  )
})

test('WD-21: RFC 2046 LWSP after a delimiter is accepted; a non-delimiter marker line is body text', () => {
  const padded = multipartBody(
    [
      ['a', 'v1'],
      ['b', 'v2'],
    ],
    'bnd',
    ' \t',
  )
  const tree = decodeWireEnvelope({
    method: 'POST',
    path: '/upload',
    headers: { 'content-type': 'multipart/form-data; boundary=bnd' },
    body: padded,
  })
  assert.equal(tree.nodes.get('body.a')?.value, 'v1')
  assert.equal(tree.nodes.get('body.b')?.value, 'v2')

  const inner = 'line\r\n--bndX not a delimiter'
  const body = multipartBody(
    [
      ['a', inner],
      ['b', 'v2'],
    ],
    'bnd',
  )
  const t2 = decodeWireEnvelope({
    method: 'POST',
    path: '/upload',
    headers: { 'content-type': 'multipart/form-data; boundary=bnd' },
    body,
  })
  assert.equal(t2.nodes.get('body.a')?.value, inner)
  assert.equal(
    t2.nodes.get('body.b')?.value,
    'v2',
    'parts after a look-alike line are never truncated',
  )

  const junk = decodeWireEnvelope({
    method: 'POST',
    path: '/upload',
    headers: { 'content-type': 'multipart/form-data; boundary=bnd' },
    body: '--bndJUNK\r\nx\r\n--bnd--',
  })
  assert.equal(
    junk.nodes.get('body'),
    undefined,
    'malformed framing fails closed (no partial parts)',
  )
  assert.equal(encodeWireEnvelope(junk).body, '--bndJUNK\r\nx\r\n--bnd--')
})

test('WD-20: repeated keys and literal `a[1]` keys never collide on a slot path', () => {
  const t1 = decodeWireEnvelope({ method: 'GET', path: '/s?a=1&a=2&a[1]=3' })
  const q1 = t1.leaves.filter(l => l.location === 'query').map(l => [l.path, l.value])
  assert.equal(new Set(q1.map(([p]) => p)).size, 3)
  const t2 = decodeWireEnvelope({ method: 'GET', path: '/s?a[1]=3&a=1&a=2' })
  assert.deepEqual(
    t2.leaves.map(l => [l.path, l.value]),
    [
      ['path.0', 's'],
      ['query.a[1]', '3'],
      ['query.a', '1'],
      ['query.a[2]', '2'],
    ],
  )
  assert.equal(encodeWireEnvelope(patchWireSlot(t2, 'query.a[2]', '9')).path, '/s?a[1]=3&a=1&a=9')
})

test('CC-01: dynamic REST path segments (priority 3) rank before priority-5 query keys', () => {
  const slots = resolveEntitySlots(
    decodeWireEnvelope({ method: 'GET', path: '/api/docs/123?id=abc' }),
  )
  assert.equal(slots[0]?.slotPath, 'path.2')
  assert.equal(slots[0]?.priority, 3)
  for (let i = 1; i < slots.length; i += 1) assert.ok(slots[i]!.priority >= slots[i - 1]!.priority)
})

test('CC-05 / WD-12: numeric leaves are rewritten / stripped; surviving canaries fail closed post-encode', () => {
  const tpl = decodeTemplate({
    method: 'POST',
    path: '/api/notes',
    headers: JSON_CT,
    body: '{"orgId":42,"ref":"x-canary-77","n":990077}',
  })
  const r = compileControlEnvelope(tpl, {
    tenantRewrite: { from: '42', to: '77' },
    stripCanaries: ['0077'],
  })
  assert.equal(r.ok, true)
  const body = JSON.parse((r.ok && r.request.body) || '{}') as Record<string, unknown>
  assert.equal(body.orgId, 77, 'numeric tenant leaf rewritten and kept numeric')
  assert.equal(String(body.n).includes('0077'), false, 'numeric canary leaf stripped')

  const cookie = decodeTemplate({
    method: 'POST',
    path: '/api/notes',
    headers: { ...JSON_CT, cookie: 'sid=canary-zz' },
    body: '{"a":"canary-zz"}',
  })
  const c = compileControlEnvelope(cookie, { stripCanaries: ['canary-zz'] })
  assert.equal(c.ok, false)
  assert.equal(!c.ok && c.reasonCode, 'immutable_control_slot')
})

test('CC-06: unsafe 64-bit integers round-trip losslessly and patch as numbers', () => {
  const req: WireEnvelopeInput = {
    method: 'POST',
    path: '/api/msgs',
    headers: JSON_CT,
    body: '{"id":12345678901234567890,"name":"a"}',
  }
  const tree = decodeWireEnvelope(req)
  assert.equal(tree.nodes.get('body.id')?.value, '12345678901234567890')
  assert.equal(
    encodeWireEnvelope(patchWireSlot(tree, 'body.name', 'b')).body,
    '{"id":12345678901234567890,"name":"b"}',
  )
  assert.equal(
    encodeWireEnvelope(patchWireSlot(tree, 'body.id', '12345678901234567891')).body,
    '{"id":12345678901234567891,"name":"a"}',
  )
  assert.deepEqual(extractEnvelopeEntityIds(req), ['12345678901234567890'])
})

test('CC-08: over-deep subtrees are immutable `truncated` markers and compilation fails closed', () => {
  let deep: unknown = { leaf: 'canary-deep' }
  for (let i = 0; i < 20; i += 1) deep = { n: deep }
  const body = JSON.stringify({ top: 'x', d: deep })
  const tree = decodeWireEnvelope({ method: 'POST', path: '/api/x', headers: JSON_CT, body })
  const truncated = [...tree.nodes.values()].filter(n => n.meta?.truncated === true)
  assert.equal(truncated.length, 1)
  assert.equal(truncated[0]!.mutable, false)
  assert.equal(
    tree.leaves.some(l => l.value === '[object Object]'),
    false,
  )
  const tpl = decodeTemplate({ method: 'POST', path: '/api/x', headers: JSON_CT, body })
  const ctl = compileControlEnvelope(tpl, { stripCanaries: ['canary-deep'] })
  assert.equal(!ctl.ok && ctl.reasonCode, 'immutable_control_slot')
  const below = compileVariant(tpl, { slotPath: `${truncated[0]!.path}.n`, value: 'x' })
  assert.equal(!below.ok && below.reasonCode, 'immutable_control_slot')
})

test('CC-09: caller-declared tenant selectors rank below entity IDs and are excluded from patchAllMatches unless requested', () => {
  const tpl = decodeTemplate({
    method: 'POST',
    path: '/api/docs/share',
    headers: JSON_CT,
    body: '{"orgId":"o-1","documentId":"d-1"}',
  })
  // Tenant selectors come from the caller's program / schema model, never a hardcoded name vocabulary.
  assert.equal(
    resolveEntitySlots(tpl.tree).find(s => s.slotPath === 'body.orgId')?.tenantSelector,
    undefined,
  )
  const tenantSelectorKeys = ['orgId']
  const slots = resolveEntitySlots(tpl.tree, { tenantSelectorKeys })
  assert.equal(slots[0]?.slotPath, 'body.documentId')
  assert.equal(slots.find(s => s.slotPath === 'body.orgId')?.tenantSelector, true)

  const same = decodeTemplate({
    method: 'POST',
    path: '/api/docs/share',
    headers: JSON_CT,
    body: '{"orgId":"7","documentId":"7"}',
  })
  const all = compileVariant(same, {
    value: '8',
    patchAllMatches: true,
    resolve: { ledgerValues: ['7'], tenantSelectorKeys },
  })
  assert.ok(all.ok)
  assert.deepEqual(all.ok && all.patchedSlotPaths, ['body.documentId'])
  const asked = compileVariant(same, {
    value: '8',
    patchAllMatches: true,
    resolve: { ledgerValues: ['7'], fieldName: 'orgId', tenantSelectorKeys },
  })
  assert.ok(asked.ok && asked.patchedSlotPaths.includes('body.orgId'))
})

test('CC-10 / WD-11: path patches keep empty segments + trailing slash, strip origins, encode dot-segments', () => {
  const tree = decodeWireEnvelope({ method: 'GET', path: '/api/docs//123/' })
  assert.equal(encodeWireEnvelope(patchWireSlot(tree, 'path.2', '456')).path, '/api/docs//456/')
  assert.equal(encodeWireEnvelope(patchWireSlot(tree, 'path.2', '..')).path, '/api/docs//%2E%2E/')
  assert.equal(encodeWireEnvelope(patchWireSlot(tree, 'path.2', '.')).path, '/api/docs//%2E/')
  const abs = decodeWireEnvelope({ method: 'GET', path: 'https://app.example.test/api/docs/1?x=1' })
  assert.equal(abs.path, '/api/docs/1?x=1')
  assert.deepEqual(abs.framing.pathSegments, ['api', 'docs', '1'])
})

test('WD-10: query values decode `+` as space while untouched raw entries stay verbatim', () => {
  const tree = decodeWireEnvelope({ method: 'GET', path: '/search?q=a+b&page=1' })
  assert.equal(tree.nodes.get('query.q')?.value, 'a b')
  assert.equal(encodeWireEnvelope(tree).path, '/search?q=a+b&page=1')
  assert.equal(
    encodeWireEnvelope(patchWireSlot(tree, 'query.page', '2')).path,
    '/search?q=a+b&page=2',
  )
})

test('CC-11: the transport hint survives attested-header re-decodes', () => {
  const tpl = decodeTemplate({
    method: 'POST',
    path: '/rpc/doc.get',
    transport: 'trpc',
    headers: { ...JSON_CT, 'x-doc-ref': 'd-777' },
    body: '{"note":"n"}',
  })
  assert.equal(tpl.tree.format, 'trpc-json')
  const r = compileVariant(tpl, { value: 'd-888', resolve: { attestedValues: ['d-777'] } })
  assert.ok(r.ok, !r.ok ? r.detail : '')
  assert.equal(r.ok && r.tree.framing.transport, 'trpc')
  assert.equal(r.ok && r.tree.format, 'trpc-json')
  assert.equal(r.ok && r.request.headers['x-doc-ref'], 'd-888')
})

test('CC-12: bodiless readbacks drop body framing headers; JSON normalization recomputes Content-Length; null body is absent', () => {
  const target = decodeTemplate({
    method: 'POST',
    path: '/api/docs/1',
    body: '{"t":1}',
    headers: {
      'content-type': 'application/json',
      'Content-Length': '7',
      'transfer-encoding': 'chunked',
      'x-trace': 't',
    },
  })
  const rb = compileReadbackEnvelope(target, undefined, '')
  assert.ok(rb.ok)
  const names = Object.keys(rb.ok ? rb.request.headers : {}).map(k => k.toLowerCase())
  assert.deepEqual(names, ['x-trace'])
  assert.equal(rb.ok && rb.request.body, undefined)

  const obj = decodeTemplate({
    method: 'POST',
    path: '/api/docs',
    headers: { 'content-length': '999' },
    body: { title: 'é' },
  })
  assert.equal(
    obj.tree.headers['content-length'],
    String(new TextEncoder().encode('{"title":"é"}').byteLength),
  )
  const nul = decodeTemplate({ method: 'POST', path: '/api/docs', body: null })
  assert.equal(encodeWireEnvelope(nul.tree).body, undefined)
})

test('CC-13 / WD-23: ID keys need a word boundary; entity segment checks are length-bounded and linear', () => {
  const ids = extractEnvelopeEntityIds({
    method: 'POST',
    path: '/api/orders',
    headers: JSON_CT,
    body: '{"paid":"p1","android":"a1","grid":"g1","valid":"v1","bid":"b1","userId":"u-1","order_id":"o-2","ORDER_ID":"o-3"}',
  })
  assert.deepEqual(ids.sort(), ['o-2', 'o-3', 'u-1'])
  const hostile = `${'a1'.repeat(20_000)}!`
  const t0 = performance.now()
  const segIds = extractEnvelopeEntityIds({ method: 'GET', path: `/api/${hostile}/x9` })
  assert.ok(performance.now() - t0 < 200)
  assert.deepEqual(segIds, ['x9'])
})

test('CC-14: batch bindings apply in one pass; leaf and byte budgets are finite', () => {
  const rows = Array.from({ length: 4000 }, (_, i) => ({ id: `r${i}`, note: `canary-qq-${i}` }))
  const tpl = decodeTemplate({
    method: 'POST',
    path: '/api/bulk',
    headers: JSON_CT,
    body: JSON.stringify(rows),
  })
  const t0 = performance.now()
  const r = compileControlEnvelope(tpl, { stripCanaries: ['canary-qq'] })
  assert.ok(performance.now() - t0 < 1500)
  assert.ok(r.ok)
  assert.equal((r.ok && r.request.body?.includes('canary-qq')) ?? true, false)

  const req: WireEnvelopeInput = {
    method: 'POST',
    path: '/a?q=1',
    headers: { ...JSON_CT, 'x-k': 'v' },
    body: '{"a":"1","b":["2","3"]}',
    allowHeaderNames: new Set(['x-k']),
  }
  const tree = decodeWireEnvelope(req)
  const patches = [
    { slotPath: 'body.a', value: 'A' },
    { slotPath: 'header.x-k', value: 'V' },
    { slotPath: 'body.b.1', value: 'B' },
    { slotPath: 'query.q', value: 'Q' },
  ]
  const sequential = patches.reduce((t, p) => patchWireSlot(t, p.slotPath, p.value), tree)
  assert.deepEqual(
    encodeWireEnvelope(patchWireSlots(tree, patches)),
    encodeWireEnvelope(sequential),
  )
  assert.equal(
    tree.framing.jsonRoot !== undefined && JSON.stringify(tree.framing.jsonRoot),
    '{"a":"1","b":["2","3"]}',
    'input tree never mutated',
  )

  const wide = decodeWireEnvelope({
    method: 'POST',
    path: '/w',
    headers: JSON_CT,
    body: JSON.stringify(Array.from({ length: 20_050 }, (_, i) => i)),
  })
  assert.equal(wide.leaves.length, 20_000)
  assert.equal(wide.nodes.get('body.20049')?.meta?.truncated, true)
  const huge = `{"pad":"${'x'.repeat(1_100_000)}"}`
  const opaque = decodeWireEnvelope({ method: 'POST', path: '/h', headers: JSON_CT, body: huge })
  assert.equal(opaque.nodes.get('body'), undefined)
  assert.equal(encodeWireEnvelope(opaque).body, huge)
})

test('CC-15: header slot paths are case-insensitive for lookup and the control check', () => {
  const tpl = decodeTemplate({
    method: 'POST',
    path: '/api/x',
    headers: { ...JSON_CT, 'X-Team-Id': 't-1', Authorization: 'Bearer z' },
    body: '{}',
    allowHeaderNames: new Set(['x-team-id']),
  })
  const ok = compileVariant(tpl, { slotPath: 'header.X-Team-Id', value: 't-2' })
  assert.ok(ok.ok, !ok.ok ? ok.detail : '')
  assert.equal(ok.ok && ok.request.headers['X-Team-Id'], 't-2')
  const auth = compileVariant(tpl, { slotPath: 'header.Authorization', value: 'x' })
  assert.equal(!auth.ok && auth.reasonCode, 'immutable_control_slot')
})

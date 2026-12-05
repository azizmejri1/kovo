/**
 * Protocol-Agnostic `EntitySlot` & `RequestCompiler` Property & Invariant Tests (defensive QA).
 *
 * Verifies GetPut/PutGet/PutPut lens laws, strict 5-tier `EntitySlot` priority, Formal Zero-FP
 * Invariants I1–I5 across REST, GraphQL (POST vars + inline args + GET + raw + batch), tRPC
 * (GET SuperJSON + POST SuperJSON + batch), JSON-RPC 2.0 (single + batch), Next-Action Flight
 * (array + multipart), form-urlencoded, multipart, and allowlisted non-credential headers — plus
 * live production wiring into `sanitizer.ts`, `matrix-sweep-protocol-slots.ts`, and
 * `prove-hypothesis-compiler.ts`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { extractRequestEntityIds } from '../src/server/boundary/egress/sanitizer.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import {
  inferIdSlotFromRequest,
  substituteVictimIdInRequest,
} from '../src/server/engine/matrix-sweep-protocol-slots.ts'
import { extractEnvelopeEntityIds, resolveEntitySlots } from '../src/server/protocol/entity-slot.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  compileControlEnvelope,
  compileReadbackEnvelope,
  compileVariant,
  decodeTemplate,
} from '../src/server/protocol/request-compiler.ts'
import {
  decodeWireEnvelope,
  encodeWireEnvelope,
  patchWireSlot,
  projectBatchIndex,
  type SlotValue,
  type WireEnvelopeInput,
} from '../src/server/protocol/slot-codec.ts'
import { mintHostTenancyCanary } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import {
  executeProofPlan,
  type EntityFactoryLike,
  type ProofCompilerTransport,
} from '../src/server/verify/inline/prove-hypothesis-compiler.ts'
import type {
  BoundEntityHandle,
  ProveHypothesisSpec,
} from '../src/server/verify/inline/prove-hypothesis-types.ts'

function assertLensLaws(
  req: WireEnvelopeInput,
  slotPath: string,
  nextValue: SlotValue,
): ReturnType<typeof encodeWireEnvelope> {
  const before = decodeWireEnvelope(req)
  const round = encodeWireEnvelope(before)
  assert.equal(round.path, req.path, `GetPut path mismatch (${before.format})`)
  assert.equal(round.body, req.body, `GetPut body mismatch (${before.format})`)

  const beforeSnap = new Map(before.leaves.map(l => [l.path, l.value]))
  assert.ok(before.nodes.has(slotPath), `missing slot "${slotPath}" in ${before.format}`)

  const patched = patchWireSlot(before, slotPath, nextValue)
  const enc = encodeWireEnvelope(patched)
  const redecoded = decodeWireEnvelope({
    ...req,
    path: enc.path,
    headers: enc.headers,
    ...(enc.body !== undefined ? { body: enc.body } : {}),
  })
  assert.equal(redecoded.format, before.format, `PutGet format drift (${before.format})`)
  assert.equal(
    redecoded.nodes.get(slotPath)?.value,
    nextValue,
    `PutGet value mismatch at ${slotPath}`,
  )
  for (const [p, oldVal] of beforeSnap) {
    if (p === slotPath) continue
    assert.equal(redecoded.nodes.get(p)?.value, oldVal, `PutGet disturbed sibling "${p}"`)
  }

  const twice = encodeWireEnvelope(patchWireSlot(patched, slotPath, 'putput_final'))
  const once = encodeWireEnvelope(patchWireSlot(before, slotPath, 'putput_final'))
  assert.equal(twice.body, once.body, `PutPut body mismatch (${before.format})`)
  assert.equal(twice.path, once.path, `PutPut path mismatch (${before.format})`)
  assert.deepEqual(twice.headers, once.headers, `PutPut headers mismatch (${before.format})`)
  return enc
}

test('1: slot-codec — JSON-RPC 2.0 (single + batch) immutable control nodes & lens laws', () => {
  const singleReq: WireEnvelopeInput = {
    method: 'POST',
    path: '/rpc',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0',
      method: 'invoice.get',
      params: { invoiceId: 'inv_a_1001', includeLines: true },
      id: 42,
    }),
  }
  const tree = decodeWireEnvelope(singleReq)
  assert.equal(tree.format, 'jsonrpc')
  for (const ctrl of ['body.jsonrpc', 'body.method', 'body.id']) {
    const node = tree.nodes.get(ctrl)
    assert.ok(node, `expected control node ${ctrl}`)
    assert.equal(node.mutable, false, `${ctrl} must be immutable`)
    assert.equal(node.meta?.protocolControl, true, `${ctrl} must carry protocolControl: true`)
    assert.throws(() => patchWireSlot(tree, ctrl, 'tampered'), /immutable_control_slot/)
  }
  const enc = assertLensLaws(singleReq, 'body.params.invoiceId', 'inv_b_2002')
  assert.deepEqual(JSON.parse(enc.body!), {
    jsonrpc: '2.0',
    method: 'invoice.get',
    params: { invoiceId: 'inv_b_2002', includeLines: true },
    id: 42,
  })

  // Batch JSON-RPC + Invariant I5 atomic batch projection
  const batchReq: WireEnvelopeInput = {
    method: 'POST',
    path: '/rpc',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify([
      { jsonrpc: '2.0', method: 'health.ping', params: {}, id: 1 },
      { jsonrpc: '2.0', method: 'invoice.get', params: { invoiceId: 'inv_a_1001' }, id: 2 },
    ]),
  }
  const batchTree = decodeWireEnvelope(batchReq)
  assert.equal(batchTree.format, 'jsonrpc')
  assert.equal(batchTree.nodes.get('body.1.method')?.mutable, false)
  assert.equal(batchTree.nodes.get('body.1.method')?.meta?.protocolControl, true)
  assert.throws(
    () => patchWireSlot(batchTree, 'body.1.method', 'evil.op'),
    /immutable_control_slot/,
  )
  assertLensLaws(batchReq, 'body.1.params.invoiceId', 'inv_b_9999')

  const projected = projectBatchIndex(batchTree, 1)
  const projOut = encodeWireEnvelope(projected)
  assert.deepEqual(JSON.parse(projOut.body!), {
    jsonrpc: '2.0',
    method: 'invoice.get',
    params: { invoiceId: 'inv_a_1001' },
    id: 2,
  })
  assert.equal(
    decodeProtocolRequest({
      method: 'POST',
      path: projOut.path,
      headers: projOut.headers,
      body: projOut.body,
    }).operationKey,
    'POST /rpc#jsonrpc:invoice.get',
  )
  assert.throws(() => projectBatchIndex(batchTree, 5), /batch_index_out_of_bounds/)
})

test('2: slot-codec — explicit allowHeaderNames / attested header value match, RFC auth immutability & I5 batch projection', () => {
  const baseHeaders = {
    Authorization: 'Bearer secret_tok_abc',
    Cookie: 'sid=secret_cookie',
    'X-Api-Key': 'sk_live_secret',
    'X-Custom-Token': 'custom_cred_xyz',
    'X-Tenant-Id': 'tenant_a_100',
  }
  // Without allowHeaderNames, ALL headers default to mutable: false (zero name-guessing!)
  const defaultTree = decodeWireEnvelope({
    method: 'GET',
    path: '/api/v1/docs',
    headers: baseHeaders,
  })
  assert.equal(defaultTree.nodes.get('header.x-tenant-id')?.mutable, false)
  for (const [k, v] of [
    ['authorization', true],
    ['cookie', true],
    ['x-api-key', true],
  ] as const) {
    assert.equal(defaultTree.nodes.get(`header.${k}`)?.mutable, false)
    assert.equal(defaultTree.nodes.get(`header.${k}`)?.meta?.protocolControl, v)
  }
  assert.equal(defaultTree.nodes.get('header.authorization')?.value, undefined)
  assert.throws(
    () => patchWireSlot(defaultTree, 'header.x-tenant-id', 'tenant_b_200'),
    /immutable_control_slot/,
  )
  assert.equal(resolveEntitySlots(defaultTree).length, 0, 'must never guess header slots by name')

  // Attested runtime value match resolves custom header, while skipping RFC auth & caller credentialHeaders
  const attested = resolveEntitySlots(defaultTree, {
    attestedValues: ['tenant_a_100', 'custom_cred_xyz', 'Bearer secret_tok_abc'],
    credentialHeaders: new Set(['x-custom-token']),
  })
  assert.deepEqual(
    attested.map(s => s.slotPath),
    ['header.x-tenant-id'],
  )
  const attestedCompile = compileVariant(
    decodeTemplate({ method: 'GET', path: '/api/v1/docs', headers: baseHeaders }),
    {
      value: 'tenant_b_200',
      resolve: { attestedValues: ['tenant_a_100'], credentialHeaders: new Set(['x-custom-token']) },
    },
  )
  assert.equal(attestedCompile.ok, true)
  if (attestedCompile.ok)
    assert.equal(attestedCompile.request.headers['X-Tenant-Id'], 'tenant_b_200')

  // Explicit allowHeaderNames enables mutation ONLY for non-RFC / non-credential headers
  const hdrReq: WireEnvelopeInput = {
    method: 'GET',
    path: '/api/v1/docs',
    headers: baseHeaders,
    allowHeaderNames: new Set([
      'x-tenant-id',
      'authorization',
      'cookie',
      'x-api-key',
      'x-custom-token',
    ]),
    credentialHeaders: new Set(['x-custom-token']),
  }
  const hTree = decodeWireEnvelope(hdrReq)
  assert.equal(hTree.nodes.get('header.x-tenant-id')?.location, 'header')
  assert.equal(hTree.nodes.get('header.x-tenant-id')?.mutable, true)
  for (const blocked of [
    'header.authorization',
    'header.cookie',
    'header.x-api-key',
    'header.x-custom-token',
  ]) {
    assert.equal(hTree.nodes.get(blocked)?.mutable, false)
    assert.throws(() => patchWireSlot(hTree, blocked, 'evil'), /immutable_control_slot/)
  }
  assert.throws(
    () => patchWireSlot(hTree, 'header.x-tenant-id', 'bad\r\nX-Injected: 1'),
    /invalid or immutable/,
  )
  const hEnc = assertLensLaws(hdrReq, 'header.x-tenant-id', 'tenant_b_200')
  assert.equal(hEnc.headers['X-Tenant-Id'], 'tenant_b_200')
  assert.equal(hEnc.headers['Authorization'], 'Bearer secret_tok_abc')

  // tRPC GET batch -> projectBatchIndex(1)
  const trpcBatchPath = `/api/trpc/health.ping,doc.get?batch=1&input=${encodeURIComponent(
    JSON.stringify({
      '0': { json: {} },
      '1': { json: { id: 'doc_a_1001' }, meta: { values: { at: ['Date'] } } },
    }),
  )}`
  const trpcTpl = decodeTemplate({ method: 'GET', path: trpcBatchPath, batchIndex: 1 })
  assert.equal(trpcTpl.operationKey, 'GET /api/trpc/doc.get')
  assert.equal(trpcTpl.format, 'trpc-superjson')
  const trpcVar = compileVariant(trpcTpl, { value: 'doc_b_2002' })
  assert.equal(trpcVar.ok, true)
  if (trpcVar.ok) {
    assert.equal(trpcVar.request.operationKey, 'GET /api/trpc/doc.get')
    const u = new URL(`http://127.0.0.1${trpcVar.request.path}`)
    assert.equal(u.searchParams.get('batch'), null)
    assert.deepEqual(JSON.parse(u.searchParams.get('input')!), {
      json: { id: 'doc_b_2002' },
      meta: { values: { at: ['Date'] } },
    })
  }

  // GraphQL POST batch -> projectBatchIndex(1)
  const gqlBatchBody = JSON.stringify([
    { query: 'query Viewer { viewer { id } }' },
    {
      query: 'query GetDoc($id: ID!) { doc(id: $id) { id title } }',
      variables: { id: 'doc_a_1001' },
    },
  ])
  const gqlTpl = decodeTemplate({
    method: 'POST',
    path: '/graphql',
    headers: { 'content-type': 'application/json' },
    body: gqlBatchBody,
    batchIndex: 1,
  })
  assert.equal(gqlTpl.operationKey, 'POST /graphql#gql:query:doc')
  const gqlVar = compileVariant(gqlTpl, { value: 'doc_b_2002' })
  assert.equal(gqlVar.ok, true)
  if (gqlVar.ok) {
    assert.equal(gqlVar.request.operationKey, 'POST /graphql#gql:query:doc')
    assert.deepEqual(JSON.parse(gqlVar.request.body!).variables, { id: 'doc_b_2002' })
  }
})

test('3: resolveEntitySlots — strict 5-tier priority & fail-closed on immutable control nodes', () => {
  const req: WireEnvelopeInput = {
    method: 'POST',
    path: '/api/v1/orgs/org_a_1/items/itm_a_2?refId=ref_a_3',
    pathTemplate: '/api/v1/orgs/:orgId/items/:itemId',
    headers: { 'content-type': 'application/json', 'x-tenant-id': 'org_a_1' },
    body: JSON.stringify({
      docId: 'doc_a_4',
      reflectedToken: 'echo_a_5',
      explicitTarget: 'exp_a_6',
    }),
  }
  const tree = decodeWireEnvelope(req)
  const resolved = resolveEntitySlots(tree, {
    explicitSlotPath: 'body.explicitTarget',
    ledgerValues: ['doc_a_4'],
    attestedValues: ['echo_a_5'],
  })
  assert.equal(resolved[0]?.slotPath, 'body.explicitTarget')
  assert.equal(resolved[0]?.source, 'explicit_slot_path')
  assert.equal(resolved[0]?.priority, 1)

  assert.equal(resolved[1]?.slotPath, 'body.docId')
  assert.equal(resolved[1]?.source, 'ledger_value_match')
  assert.equal(resolved[1]?.priority, 2)

  // Priority 3: leaf template param `:itemId` before parent `:orgId`
  const p3 = resolved.filter(s => s.source === 'template_param')
  assert.equal(p3[0]?.slotPath, 'path.5')
  assert.equal(p3[0]?.fieldName, 'itemId')
  assert.equal(p3[1]?.slotPath, 'path.3')
  assert.equal(p3[1]?.fieldName, 'orgId')

  const p4 = resolved.find(s => s.source === 'attested_reflection')
  assert.equal(p4?.slotPath, 'body.reflectedToken')

  const p5 = resolved.filter(s => s.source === 'protocol_id_key')
  assert.ok(p5.some(s => s.slotPath === 'query.refId'))
  assert.equal(
    p5.some(s => s.slotPath === 'header.x-tenant-id'),
    false,
  )

  // Explicit slot pointing to immutable JSON-RPC method is ignored by resolveEntitySlots
  const rpcTree = decodeWireEnvelope({
    method: 'POST',
    path: '/rpc',
    body: JSON.stringify({ jsonrpc: '2.0', method: 'doc.get', params: { id: 'doc_1' }, id: 1 }),
  })
  const rpcSlots = resolveEntitySlots(rpcTree, { explicitSlotPath: 'body.method' })
  assert.equal(
    rpcSlots.some(s => s.slotPath === 'body.method'),
    false,
  )
  assert.equal(rpcSlots[0]?.slotPath, 'body.params.id')
})

test('4: RequestCompiler I1 & I4 — multi-protocol compileVariant, compileControlEnvelope & compileReadbackEnvelope', () => {
  // I1: JSON-RPC rejects method / jsonrpc / id patch; accepts params.id patch
  const rpcTpl = decodeTemplate({
    origin: 'http://127.0.0.1:4000',
    method: 'POST',
    path: '/rpc',
    body: {
      jsonrpc: '2.0',
      method: 'doc.update',
      params: { id: 'doc_a_1', note: 'kovo_mut_canary_1', tenantId: 'org-a' },
      id: 9,
    },
  })
  for (const ctrl of ['body.method', 'body.jsonrpc', 'body.id']) {
    const rej = compileVariant(rpcTpl, { slotPath: ctrl, value: 'tampered' })
    assert.equal(rej.ok, false)
    if (!rej.ok) assert.equal(rej.reasonCode, 'immutable_control_slot')
  }
  const rpcOk = compileVariant(rpcTpl, { value: 'doc_b_2' })
  assert.equal(rpcOk.ok, true)
  if (rpcOk.ok) {
    assert.equal(rpcOk.request.operationKey, 'POST /rpc#jsonrpc:doc.update')
    assert.deepEqual(JSON.parse(rpcOk.request.body!).params.id, 'doc_b_2')
  }

  // I1: tRPC rejects procedure path drift and SuperJSON meta tampering
  const trpcPostTpl = decodeTemplate({
    origin: 'http://127.0.0.1:4000',
    method: 'POST',
    path: '/api/trpc/doc.get',
    body: { json: { id: 'doc_a_1' }, meta: { values: { at: ['Date'] } } },
  })
  const driftRes = compileVariant(trpcPostTpl, { slotPath: 'path.2', value: 'admin.deleteAll' })
  assert.equal(driftRes.ok, false)
  if (!driftRes.ok) assert.equal(driftRes.reasonCode, 'operation_identity_drift')
  const metaRes = compileVariant(trpcPostTpl, { slotPath: 'body.meta', value: 'tampered' })
  assert.equal(metaRes.ok, false)
  if (!metaRes.ok) assert.equal(metaRes.reasonCode, 'immutable_control_slot')

  // I1: GraphQL rejects query/operationName patch; compiles POST vars, inline args, and GET
  const gqlInlineTpl = decodeTemplate({
    origin: 'http://127.0.0.1:4000',
    method: 'POST',
    path: '/graphql',
    headers: { 'content-type': 'application/json', 'x-tenant-id': 'org-a' },
    allowHeaderNames: new Set(['x-tenant-id']),
    body: {
      operationName: 'UpdateDoc',
      query: 'mutation UpdateDoc { updateDoc(id: "doc_a_1", note: "kovo_mut_canary_1") { id } }',
    },
  })
  const gqlCtrlRej = compileVariant(gqlInlineTpl, {
    slotPath: 'body.operationName',
    value: 'OtherOp',
  })
  assert.equal(gqlCtrlRej.ok, false)
  if (!gqlCtrlRej.ok) assert.equal(gqlCtrlRej.reasonCode, 'immutable_control_slot')

  // I4: compileControlEnvelope strips canaries & rewrites exact tenant across GraphQL inline args + headers
  const gqlCtrl = compileControlEnvelope(gqlInlineTpl, {
    stripCanaries: ['kovo_mut_canary_1'],
    tenantRewrite: { from: 'org-a', to: 'org-b' },
  })
  assert.equal(gqlCtrl.ok, true)
  if (gqlCtrl.ok) {
    assert.equal(gqlCtrl.request.operationKey, gqlInlineTpl.operationKey)
    assert.equal(gqlCtrl.request.body!.includes('kovo_mut_canary_1'), false)
    assert.equal(gqlCtrl.request.body!.includes('kovo_anon_control_probe'), true)
    assert.equal(gqlCtrl.request.headers['x-tenant-id'], 'org-b')
  }

  // I4: compileControlEnvelope across multipart + Next-Action Flight + form-urlencoded
  const b = '----CtrlBound77'
  const mpTpl = decodeTemplate({
    origin: 'http://127.0.0.1:4000',
    method: 'POST',
    path: '/upload',
    headers: { 'content-type': `multipart/form-data; boundary=${b}` },
    body: `--${b}\r\nContent-Disposition: form-data; name="title"\r\n\r\nkovo_mut_canary_1\r\n--${b}\r\nContent-Disposition: form-data; name="file"; filename="a.bin"\r\n\r\nBIN\r\n--${b}--\r\n`,
  })
  const mpCtrl = compileControlEnvelope(mpTpl, { stripCanaries: ['kovo_mut_canary_1'] })
  assert.equal(mpCtrl.ok, true)
  if (mpCtrl.ok) {
    assert.equal(mpCtrl.request.body!.includes('kovo_mut_canary_1'), false)
    assert.equal(mpCtrl.request.body!.includes('kovo_anon_control_probe'), true)
    assert.equal(mpCtrl.request.body!.includes('BIN'), true)
  }

  const formTpl = decodeTemplate({
    origin: 'http://127.0.0.1:4000',
    method: 'POST',
    path: '/form',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'docId=doc_a_1&title=kovo_mut_canary_1&tenant=org-a',
  })
  const formCtrl = compileControlEnvelope(formTpl, {
    stripCanaries: ['kovo_mut_canary_1'],
    tenantRewrite: { from: 'org-a', to: 'org-b' },
  })
  assert.equal(formCtrl.ok, true)
  if (formCtrl.ok) {
    assert.equal(formCtrl.request.body, 'docId=doc_a_1&title=kovo_anon_control_probe&tenant=org-b')
  }

  const flightTpl = decodeTemplate({
    origin: 'http://127.0.0.1:4000',
    method: 'POST',
    path: '/settings',
    headers: { 'Next-Action': 'a'.repeat(40), 'content-type': 'text/plain;charset=UTF-8' },
    body: JSON.stringify(['$undefined', { docId: 'doc_a_1', note: 'kovo_mut_canary_1' }]),
  })
  const flightCtrl = compileControlEnvelope(flightTpl, { stripCanaries: ['kovo_mut_canary_1'] })
  assert.equal(flightCtrl.ok, true)
  if (flightCtrl.ok) {
    assert.deepEqual(JSON.parse(flightCtrl.request.body!), [
      '$undefined',
      { docId: 'doc_a_1', note: 'kovo_anon_control_probe' },
    ])
  }

  // compileReadbackEnvelope across REST, GraphQL, tRPC, JSON-RPC
  const restRb = compileReadbackEnvelope(
    rpcTpl,
    { method: 'GET', readbackPath: '/api/docs/{id}' },
    'doc_999',
  )
  assert.equal(restRb.ok, true)
  if (restRb.ok) assert.equal(restRb.request.path, '/api/docs/doc_999')

  const gqlRb = compileReadbackEnvelope(
    rpcTpl,
    {
      method: 'POST',
      path: '/graphql',
      body: {
        query: 'query GetDoc($id: ID!) { doc(id: $id) { id title } }',
        variables: { id: 'seed_0' },
      },
    },
    'doc_999',
  )
  assert.equal(gqlRb.ok, true)
  if (gqlRb.ok) {
    assert.equal(gqlRb.request.operationKey, 'POST /graphql#gql:query:doc')
    assert.deepEqual(JSON.parse(gqlRb.request.body!).variables, { id: 'doc_999' })
  }

  const rpcRb = compileReadbackEnvelope(
    rpcTpl,
    {
      method: 'POST',
      path: '/rpc',
      body: { jsonrpc: '2.0', method: 'doc.get', params: { id: 'seed_0' }, id: 7 },
    },
    'doc_999',
  )
  assert.equal(rpcRb.ok, true)
  if (rpcRb.ok) {
    assert.equal(rpcRb.request.operationKey, 'POST /rpc#jsonrpc:doc.get')
    assert.deepEqual(JSON.parse(rpcRb.request.body!), {
      jsonrpc: '2.0',
      method: 'doc.get',
      params: { id: 'doc_999' },
      id: 7,
    })
  }
})

test('5: sanitizer.extractRequestEntityIds & extractEnvelopeEntityIds across GraphQL, tRPC, JSON-RPC, form, multipart, Flight', () => {
  // GraphQL POST variables + inline args + GET
  const gqlPostIds = extractRequestEntityIds(
    {},
    '/graphql',
    JSON.stringify({
      query: 'query GetDoc($docId: ID!) { doc(id: $docId) { id } }',
      variables: { docId: 'doc_gql_101', includeMeta: true },
    }),
    { 'x-tenant-id': 'tenant_ctx_skip' },
  )
  assert.deepEqual(gqlPostIds, ['doc_gql_101'])

  const gqlInlineIds = extractRequestEntityIds(
    {},
    '/graphql',
    JSON.stringify({ query: 'query { invoice(invoiceId: "inv_inline_202") { id } }' }),
  )
  assert.deepEqual(gqlInlineIds, ['inv_inline_202'])

  const gqlGetIds = extractRequestEntityIds(
    {},
    `/graphql?query=${encodeURIComponent('query { doc(id: "doc_get_303") { id } }')}`,
  )
  assert.deepEqual(gqlGetIds, ['doc_get_303'])

  // tRPC GET SuperJSON + POST batch
  const trpcGetIds = extractRequestEntityIds(
    {},
    `/api/trpc/doc.get?input=${encodeURIComponent(JSON.stringify({ json: { docId: 'doc_trpc_404', mode: 'summary' } }))}`,
  )
  assert.deepEqual(trpcGetIds, ['doc_trpc_404'])

  const trpcBatchIds = extractRequestEntityIds(
    {},
    '/api/trpc/doc.get,inv.get?batch=1',
    JSON.stringify({ '0': { json: { docId: 'doc_b0' } }, '1': { json: { invoiceId: 'inv_b1' } } }),
  )
  assert.deepEqual(trpcBatchIds, ['doc_b0', 'inv_b1'])

  // JSON-RPC 2.0 single & batch: extracts params.* IDs and NEVER extracts correlation `id: 99`
  const rpcIds = extractRequestEntityIds(
    {},
    '/rpc',
    JSON.stringify({ jsonrpc: '2.0', method: 'doc.get', params: { docId: 'doc_rpc_505' }, id: 99 }),
  )
  assert.deepEqual(rpcIds, ['doc_rpc_505'])

  const rpcBatchIds = extractRequestEntityIds(
    {},
    '/rpc',
    JSON.stringify([
      { jsonrpc: '2.0', method: 'doc.get', params: { id: 'doc_rb_1' }, id: 10 },
      { jsonrpc: '2.0', method: 'inv.get', params: { invoiceId: 'inv_rb_2' }, id: 20 },
    ]),
  )
  assert.deepEqual(rpcBatchIds, ['doc_rb_1', 'inv_rb_2'])

  // Form-urlencoded, multipart, Next-Action Flight
  assert.deepEqual(extractRequestEntityIds({}, '/api/items', 'itemId=itm_form_606&title=hi'), [
    'itm_form_606',
  ])
  assert.deepEqual(
    extractEnvelopeEntityIds({
      method: 'POST',
      path: '/actions',
      headers: { 'Next-Action': 'c'.repeat(40), 'content-type': 'text/plain;charset=UTF-8' },
      body: JSON.stringify(['$K1', { surveyId: 'srv_flight_707' }]),
    }),
    ['srv_flight_707'],
  )

  // matrix-sweep-protocol-slots works seamlessly on JSON-RPC too
  const rpcSlot = inferIdSlotFromRequest({
    method: 'POST',
    path: '/rpc',
    body: JSON.stringify({
      jsonrpc: '2.0',
      method: 'doc.get',
      params: { docId: 'doc_a_1' },
      id: 1,
    }),
  })
  assert.equal(rpcSlot?.fieldName, 'docId')
  const rpcSub = substituteVictimIdInRequest({
    method: 'POST',
    path: '/rpc',
    body: JSON.stringify({
      jsonrpc: '2.0',
      method: 'doc.get',
      params: { docId: 'doc_a_1' },
      id: 1,
    }),
    idSlot: rpcSlot,
    victimId: 'doc_b_2',
  })
  assert.equal(rpcSub.ok, true)
  assert.deepEqual(JSON.parse(rpcSub.body!), {
    jsonrpc: '2.0',
    method: 'doc.get',
    params: { docId: 'doc_b_2' },
    id: 1,
  })
})

test('6: prove-hypothesis-compiler live wiring — non-REST JSON-RPC SlotTree substitution without {id} path token', async () => {
  const ORIGIN = 'http://127.0.0.1:49911'
  const mkPersona = (handle: string, tenantRef: string, secret: string): ResolvedPersona => ({
    id: `p_${handle}`,
    handle,
    roleLabel: `owner (${tenantRef})`,
    tenantRef,
    privilege: 'owner',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret,
    canaryMarkers: [],
  })
  const personas = new Map<string, ResolvedPersona>([
    ['org_a_owner', mkPersona('org_a_owner', 'org-a', 'tok_a_1234567890')],
    ['org_b_owner', mkPersona('org_b_owner', 'org-b', 'tok_b_1234567890')],
  ])

  for (const vulnerable of [true, false]) {
    const store = new Map<string, { id: string; ownerTenant: string; title: string }>()
    type RecEx = NonNullable<
      ReturnType<NonNullable<Parameters<typeof executeProofPlan>[0]['getRecordedExchanges']>>
    >[number]
    const recorded: RecEx[] = []
    let seq = 0
    const registry = new RunCanaryRegistry('run_c16_nonrest')

    const pushEx = (
      exchangeId: string,
      persona: string | null,
      headers: Readonly<Record<string, string>>,
      body: string | undefined,
      status: number,
      resJson: unknown,
    ): void => {
      recorded.push({
        exchangeId,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/rpc',
        ...(persona ? { persona } : {}),
        requestHeaders: headers,
        ...(body ? { requestBody: body, requestJson: JSON.parse(body) } : {}),
        status,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify(resJson),
        responseJson: resJson,
        timestampMs: Date.now(),
      })
    }

    const transport: ProofCompilerTransport = async req => {
      const exchangeId = `ex_${++seq}`
      const parsed = req.body ? (JSON.parse(req.body) as Record<string, unknown>) : {}
      const doc = store.get(String(((parsed.params ?? {}) as Record<string, unknown>).docId ?? ''))
      const tenant = req.principalId === 'org_a_owner' ? 'org-a' : 'org-b'
      const status = !req.principalId ? 401 : 200
      const resJson = !req.principalId
        ? { jsonrpc: '2.0', error: { code: -32001, message: 'Unauthorized' }, id: parsed.id ?? 1 }
        : !doc || (!vulnerable && doc.ownerTenant !== tenant)
          ? { jsonrpc: '2.0', error: { code: -32003, message: 'Forbidden' }, id: parsed.id ?? 1 }
          : { jsonrpc: '2.0', result: doc, id: parsed.id ?? 1 }
      pushEx(exchangeId, req.principalId, req.headers ?? {}, req.body, status, resJson)
      return {
        exchangeId,
        status,
        headers: { 'content-type': 'application/json' },
        bodyText: JSON.stringify(resJson),
        json: resJson,
      }
    }

    const factory: EntityFactoryLike = {
      async mintAndBind(persona, _kind, purpose, planId) {
        const id = `doc_mint_${++seq}`
        const canary = mintHostTenancyCanary(persona, 'victim_seed', 'run_c16_nonrest')
        const tenant = persona === 'org_a_owner' ? 'org-a' : 'org-b'
        const doc = { id, ownerTenant: tenant, title: canary }
        store.set(id, doc)
        const createExchangeId = `ex_create_${seq}`
        const createBody = JSON.stringify({
          jsonrpc: '2.0',
          method: 'doc.create',
          params: { title: canary },
          id: seq,
        })
        pushEx(createExchangeId, persona, { 'content-type': 'application/json' }, createBody, 200, {
          jsonrpc: '2.0',
          result: doc,
          id: seq,
        })
        const handle: BoundEntityHandle = {
          entityId: id,
          entityKind: 'doc',
          canary,
          createExchangeId,
          anchorExchangeId: createExchangeId,
          createHasEchoJson: true,
          tenant,
          persona,
          purpose,
          scope: 'proof_plan',
          planId,
        }
        return { ok: true, handle, requests: 1 }
      },
      async harvestBaselinePair() {
        return { ok: false, reasonCode: 'unused' }
      },
    }

    const spec: ProveHypothesisSpec = {
      hypothesisId: `h_jsonrpc_${vulnerable ? 'vuln' : 'clean'}`,
      hypothesisClass: 'tenancy_read',
      attackerPersona: 'org_b_owner',
      victimPersona: 'org_a_owner',
      entityKind: 'doc',
      target: { origin: ORIGIN, method: 'POST', path: '/rpc' },
      recipe: {
        entityKind: 'doc',
        origin: ORIGIN,
        method: 'POST',
        path: '/rpc',
        source: 'explicit',
      },
    }
    const outcome = await executeProofPlan({
      spec,
      options: {
        headers: { 'content-type': 'application/json' },
        probeBody: {
          jsonrpc: '2.0',
          method: 'doc.get',
          params: { docId: 'placeholder_doc_1' },
          id: 1,
        },
      },
      factory,
      registry,
      transport,
      personas,
      getRecordedExchanges: () => recorded,
    })
    assert.equal(outcome.operationKey, 'POST /rpc#jsonrpc:doc.get')
    assert.equal(
      outcome.confirmed,
      vulnerable,
      `expected confirmed=${String(vulnerable)}, got ${outcome.reason}`,
    )
    if (vulnerable) assert.equal(outcome.replayVerifiedCount, 2)
  }
})

test('7: non-kernel boundary — new protocol modules stay absent from scripts/kernel-manifest.json', () => {
  const manifest = JSON.parse(
    readFileSync(join(process.cwd(), 'scripts', 'kernel-manifest.json'), 'utf8'),
  ) as { files: string[] }
  for (const rel of [
    'src/server/protocol/slot-codec.ts',
    'src/server/protocol/slot-codec-framings.ts',
    'src/server/protocol/entity-slot.ts',
    'src/server/protocol/request-compiler.ts',
  ]) {
    assert.equal(manifest.files.includes(rel), false, `${rel} must remain strictly non-kernel`)
  }
})

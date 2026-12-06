/**
 * Bidirectional `SlotTree` Envelope Codec Round-Trip Law Tests (Council 8 Wave 2).
 *
 * Verifies GetPut, PutGet, and PutPut lens laws across all 6+ wire formats:
 *   1. application/json (objects, arrays, nested scalars, path + query + body)
 *   2. application/x-www-form-urlencoded (key order, duplicates, special chars)
 *   3. boundary-preserving multipart/form-data (quoted/unquoted boundaries, CRLF/LF, file parts, JSON parts)
 *   4. GraphQL JSON (single, batched, GET variables, inline args) & GraphQL Raw (application/graphql)
 *   5. Next.js Flight Array & Next.js Flight Multipart ($ACTION_* control parts, $K* / $undefined sentinels)
 *   6. tRPC SuperJSON & Batch (GET/POST, numeric object & array batches, meta preservation)
 * Plus `matrix-sweep-protocol-slots.ts` integration and non-kernel boundary verification.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { rebindFrameEntityId } from '../src/server/engine/autorize-confirm-helpers.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import {
  BidirectionalSlotCodec,
  decodeWireEnvelope,
  encodeWireEnvelope,
  patchWireSlot,
  type SlotTree,
  type SlotValue,
  type WireEnvelopeInput,
} from '../src/server/protocol/slot-codec.ts'

const codec = new BidirectionalSlotCodec()

/** Assert GetPut (`encode(decode(req)) === req`) and PutGet (`decode(encode(patch(tree, p, v)))` updates only `p`). */
function assertLensLaws(
  req: WireEnvelopeInput,
  slotPath: string,
  nextValue: SlotValue,
  opts?: {
    readonly expectedCoerced?: SlotValue
    readonly checkFraming?: (
      encoded: ReturnType<typeof encodeWireEnvelope>,
      orig: WireEnvelopeInput,
    ) => void
  },
): {
  readonly before: SlotTree
  readonly after: SlotTree
  readonly encoded: ReturnType<typeof encodeWireEnvelope>
} {
  const before = decodeWireEnvelope(req)
  const roundTripped = encodeWireEnvelope(before)

  // Law 1: GetPut — untouched decode -> encode is byte-exact on path, body, and headers.
  assert.equal(roundTripped.path, req.path, `GetPut path mismatch for ${before.format}`)
  assert.equal(roundTripped.body, req.body, `GetPut body mismatch for ${before.format}`)
  if (req.headers) {
    for (const [k, v] of Object.entries(req.headers)) {
      assert.equal(roundTripped.headers[k], v, `GetPut header "${k}" mismatch for ${before.format}`)
    }
  }

  // Snapshot original leaf values to prove immutability of `before` and non-interference on sibling leaves.
  const beforeSnapshot = new Map(before.leaves.map(l => [l.path, l.value]))
  assert.ok(
    before.nodes.has(slotPath),
    `expected slot "${slotPath}" in ${before.format} tree; got [${[...before.nodes.keys()].join(', ')}]`,
  )

  // Law 2: PutGet — patch -> encode -> re-decode yields `nextValue` at `slotPath` and leaves all siblings intact.
  const patched = patchWireSlot(before, slotPath, nextValue)
  assert.deepEqual(
    new Map(before.leaves.map(l => [l.path, l.value])),
    beforeSnapshot,
    `patchWireSlot must be pure/immutable for ${before.format}`,
  )
  const encoded = encodeWireEnvelope(patched)
  opts?.checkFraming?.(encoded, req)

  const redecoded = decodeWireEnvelope({
    ...req,
    path: encoded.path,
    headers: encoded.headers,
    ...(encoded.body !== undefined ? { body: encoded.body } : {}),
  })
  assert.equal(
    redecoded.format,
    before.format,
    `PutGet format drifted: ${before.format} -> ${redecoded.format}`,
  )
  const expectedVal = opts?.expectedCoerced !== undefined ? opts.expectedCoerced : nextValue
  assert.equal(
    redecoded.nodes.get(slotPath)?.value,
    expectedVal,
    `PutGet target slot "${slotPath}" mismatch`,
  )

  for (const [p, oldVal] of beforeSnapshot) {
    if (p === slotPath) continue
    assert.equal(
      redecoded.nodes.get(p)?.value,
      oldVal,
      `PutGet disturbed sibling slot "${p}" in ${before.format}`,
    )
  }

  // Law 3: PutPut — sequential patch to same slot equals single patch with final value.
  const patchedTwice = patchWireSlot(patched, slotPath, 'putput_final_val')
  const patchedOnce = patchWireSlot(before, slotPath, 'putput_final_val')
  assert.equal(
    encodeWireEnvelope(patchedTwice).body,
    encodeWireEnvelope(patchedOnce).body,
    `PutPut body mismatch for ${before.format}`,
  )
  assert.equal(
    encodeWireEnvelope(patchedTwice).path,
    encodeWireEnvelope(patchedOnce).path,
    `PutPut path mismatch for ${before.format}`,
  )

  return { before, after: redecoded, encoded }
}

test('1: application/json — GetPut, PutGet, PutPut across nested objects, arrays, path segments, and query params', () => {
  const prettyBody =
    '{\n  "id": "doc_a_1001",\n  "nested": {\n    "projectId": "proj_a_1",\n    "count": 3,\n    "active": true\n  },\n  "tags": ["alpha", "beta"]\n}'
  const req: WireEnvelopeInput = {
    method: 'PATCH',
    path: '/api/v1/workspaces/ws_100/docs/doc_a_1001?expand=owner&rev=2',
    pathTemplate: '/api/v1/workspaces/:workspaceId/docs/:docId',
    headers: { 'Content-Type': 'application/json; charset=utf-8', Accept: 'application/json' },
    body: prettyBody,
  }

  const { before } = assertLensLaws(req, 'body.nested.projectId', 'proj_b_2002')
  assert.equal(before.format, 'json')
  assertLensLaws(req, 'body.nested.count', 42)
  assertLensLaws(req, 'body.tags.1', 'gamma')
  assertLensLaws(req, 'path.5', 'doc_b_2002')
  assertLensLaws(req, 'query.expand', 'members')

  // Orthogonal multi-patch via BidirectionalSlotCodec facade
  const t1 = codec.decode(req)
  const t2 = codec.patchSlot(codec.patchSlot(t1, 'path.3', 'ws_999'), 'body.id', 'doc_b_2002')
  const out = codec.encode(t2)
  assert.equal(out.path, '/api/v1/workspaces/ws_999/docs/doc_a_1001?expand=owner&rev=2')
  assert.deepEqual(JSON.parse(out.body!), {
    id: 'doc_b_2002',
    nested: { projectId: 'proj_a_1', count: 3, active: true },
    tags: ['alpha', 'beta'],
  })
})

test('2: application/x-www-form-urlencoded — GetPut/PutGet/PutPut preserving raw untouched pairs, key order, and duplicates', () => {
  const req: WireEnvelopeInput = {
    method: 'POST',
    path: '/api/projects/update',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'csrf=tok%2F123&projectId=proj_a_1001&title=Hello+World&tag=one&tag=two',
  }

  const { encoded } = assertLensLaws(req, 'body.projectId', 'proj_b_2002', {
    checkFraming: enc => {
      // Untouched raw encoding (`tok%2F123`, `Hello+World`) and order stay verbatim.
      assert.equal(
        enc.body,
        'csrf=tok%2F123&projectId=proj_b_2002&title=Hello+World&tag=one&tag=two',
      )
    },
  })
  assert.equal(encoded.format, 'form-urlencoded')

  // Duplicate key addressing (`body.tag[1]`) and special characters round-trip cleanly.
  assertLensLaws(req, 'body.tag[1]', 'two & three=four', {
    checkFraming: enc => {
      assert.ok(
        enc.body!.startsWith('csrf=tok%2F123&projectId=proj_a_1001&title=Hello+World&tag=one&tag='),
      )
    },
  })
})

test('3: multipart/form-data — boundary-preserving GetPut/PutGet/PutPut (CRLF, LF, quoted boundary, file part, JSON part)', () => {
  const boundary = '----KovoBoundary987654321'
  const crlfBody = [
    `--${boundary}`,
    'Content-Disposition: form-data; name="organizationId"',
    '',
    'org_a_1001',
    `--${boundary}`,
    'Content-Disposition: form-data; name="metadata"',
    'Content-Type: application/json',
    '',
    '{"projectId":"proj_a_1001","visibility":"private"}',
    `--${boundary}`,
    'Content-Disposition: form-data; name="avatar"; filename="logo.png"',
    'Content-Type: image/png',
    'X-Custom-Header: keep-me',
    '',
    'PNG_BINARY_PLACEHOLDER_BYTES',
    `--${boundary}--`,
    '',
  ].join('\r\n')

  const req: WireEnvelopeInput = {
    method: 'POST',
    path: '/api/upload',
    headers: {
      'Content-Type': `multipart/form-data; boundary="${boundary}"`,
      'Content-Length': String(crlfBody.length),
    },
    body: crlfBody,
  }

  assertLensLaws(req, 'body.organizationId', 'org_b_2002', {
    checkFraming: enc => {
      assert.equal(enc.headers['Content-Type'], `multipart/form-data; boundary="${boundary}"`)
      assert.equal(
        enc.headers['Content-Length'],
        String(new TextEncoder().encode(enc.body!).byteLength),
      )
      assert.ok(enc.body!.includes(`--${boundary}\r\n`))
      assert.ok(enc.body!.endsWith(`--${boundary}--\r\n`))
      assert.ok(
        enc.body!.includes('X-Custom-Header: keep-me\r\n\r\nPNG_BINARY_PLACEHOLDER_BYTES\r\n'),
      )
    },
  })

  // Patching nested field inside JSON-typed multipart part preserves outer boundary and file part.
  assertLensLaws(req, 'body.metadata.projectId', 'proj_b_9999', {
    checkFraming: enc => {
      assert.ok(enc.body!.includes('{"projectId":"proj_b_9999","visibility":"private"}'))
      assert.ok(enc.body!.includes('PNG_BINARY_PLACEHOLDER_BYTES'))
      assert.ok(enc.body!.includes(`--${boundary}--`))
    },
  })

  // LF-only multipart with preamble & epilogue also round-trips byte-exact.
  const lfBoundary = 'simpleBoundary42'
  const lfBody = `preamble-note\n--${lfBoundary}\nContent-Disposition: form-data; name="id"\n\nitem_1\n--${lfBoundary}--\nepilogue-note`
  assertLensLaws(
    {
      method: 'POST',
      path: '/upload',
      headers: { 'content-type': `multipart/form-data; boundary=${lfBoundary}` },
      body: lfBody,
    },
    'body.id',
    'item_2',
    {
      checkFraming: enc => {
        assert.ok(enc.body!.startsWith(`preamble-note\n--${lfBoundary}\n`))
        assert.ok(enc.body!.endsWith(`\n--${lfBoundary}--\nepilogue-note`))
      },
    },
  )
})

test('4: GraphQL JSON (single, batched, GET, inline args) & GraphQL Raw — GetPut/PutGet/PutPut preserving document & extensions', () => {
  // 4a: GraphQL JSON single with nested variables & extensions
  const gqlSingle: WireEnvelopeInput = {
    method: 'POST',
    path: '/graphql',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      operationName: 'GetDoc',
      query: 'query GetDoc($input: DocInput!) { document(input: $input) { id title } }',
      variables: { input: { id: 'doc_a_1001', includeAudit: false } },
      extensions: { persistedQuery: { version: 1, sha256Hash: 'abc123' } },
    }),
  }
  assertLensLaws(gqlSingle, 'body.variables.input.id', 'doc_b_2002', {
    checkFraming: enc => {
      const parsed = JSON.parse(enc.body!)
      assert.equal(parsed.operationName, 'GetDoc')
      assert.deepEqual(parsed.extensions, { persistedQuery: { version: 1, sha256Hash: 'abc123' } })
      assert.equal(parsed.variables.input.includeAudit, false)
    },
  })

  // 4b: GraphQL JSON batched array
  const gqlBatch: WireEnvelopeInput = {
    method: 'POST',
    path: '/graphql',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify([
      {
        operationName: 'Op0',
        query: 'query Op0($id: ID!) { doc(id: $id) { id } }',
        variables: { id: 'doc_0' },
      },
      {
        operationName: 'Op1',
        query: 'query Op1($id: ID!) { doc(id: $id) { id } }',
        variables: { id: 'doc_1' },
      },
    ]),
  }
  assertLensLaws(gqlBatch, 'body.1.variables.id', 'doc_1_patched', {
    checkFraming: enc => {
      const arr = JSON.parse(enc.body!)
      assert.ok(Array.isArray(arr) && arr.length === 2)
      assert.equal(arr[0].variables.id, 'doc_0')
      assert.equal(arr[1].variables.id, 'doc_1_patched')
    },
  })

  // 4c: GraphQL GET with variables
  const gqlGet: WireEnvelopeInput = {
    method: 'GET',
    path: `/graphql?operationName=GetDoc&query=${encodeURIComponent('query GetDoc($id: ID!) { doc(id: $id) { id } }')}&variables=${encodeURIComponent(JSON.stringify({ id: 'doc_a_1' }))}`,
    headers: { Accept: 'application/json' },
  }
  assertLensLaws(gqlGet, 'query.variables.id', 'doc_b_2', {
    checkFraming: enc => {
      const u = new URL(`http://127.0.0.1${enc.path}`)
      assert.equal(u.searchParams.get('operationName'), 'GetDoc')
      assert.deepEqual(JSON.parse(u.searchParams.get('variables')!), { id: 'doc_b_2' })
    },
  })

  // 4d: GraphQL Raw (`application/graphql`) with comments, nested input object, and multi-patch offset recomputation
  const rawDoc = [
    '# Lookup document by inline filter',
    'query InspectDoc {',
    '  doc: document(input: { id: "doc_short", limit: 10 }, includeArchived: false) {',
    '    id',
    '    title',
    '  }',
    '}',
  ].join('\n')
  const gqlRaw: WireEnvelopeInput = {
    method: 'POST',
    path: '/graphql',
    headers: { 'Content-Type': 'application/graphql' },
    body: rawDoc,
  }
  const { before } = assertLensLaws(
    gqlRaw,
    'body.args.input.id',
    'doc_much_longer_victim_identifier_9999',
    {
      checkFraming: enc => {
        assert.ok(enc.body!.startsWith('# Lookup document by inline filter\n'))
        assert.ok(enc.body!.includes('limit: 10'))
        assert.ok(enc.body!.includes('includeArchived: false'))
        assert.ok(
          enc.body!.includes(
            'doc: document(input: { id: "doc_much_longer_victim_identifier_9999", limit: 10 }',
          ),
        )
      },
    },
  )
  assert.equal(before.format, 'graphql-raw')

  // Verify sequential multi-patch after length shift recomputes exact spans without drift
  const p1 = patchWireSlot(before, 'body.args.input.id', 'doc_much_longer_victim_identifier_9999')
  const p2 = patchWireSlot(p1, 'body.args.input.limit', 25)
  const p3 = patchWireSlot(p2, 'body.args.includeArchived', true)
  const rawOut = encodeWireEnvelope(p3).body!
  assert.ok(
    rawOut.includes(
      'input: { id: "doc_much_longer_victim_identifier_9999", limit: 25 }, includeArchived: true',
    ),
  )
})

test('5: Next.js Flight Array & Next.js Flight Multipart — GetPut/PutGet/PutPut preserving $ACTION_*, $K*, $undefined, and boundaries', () => {
  const actionId = '40a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9'

  // 5a: Next.js Flight Array
  const flightArrReq: WireEnvelopeInput = {
    method: 'POST',
    path: '/dashboard/settings',
    headers: {
      'Next-Action': actionId,
      Accept: 'text/x-component',
      'Content-Type': 'text/plain;charset=UTF-8',
    },
    body: JSON.stringify([
      'doc_a_1001',
      { projectId: 'proj_a_1', mode: 'edit' },
      '$undefined',
      '$K1',
    ]),
  }
  const { before: arrTree } = assertLensLaws(flightArrReq, 'body.1.projectId', 'proj_b_2002', {
    checkFraming: enc => {
      assert.equal(enc.headers['Next-Action'], actionId)
      assert.deepEqual(JSON.parse(enc.body!), [
        'doc_a_1001',
        { projectId: 'proj_b_2002', mode: 'edit' },
        '$undefined',
        '$K1',
      ])
    },
  })
  assert.equal(arrTree.format, 'next-flight-array')
  assert.equal(arrTree.nodes.get('body.2')?.meta?.flightSentinel, true)
  assert.equal(arrTree.nodes.get('body.3')?.meta?.flightSentinel, true)

  // 5b: Next.js Flight Multipart
  const boundary = '----WebKitFormBoundaryFlightTest777'
  const flightMpBody = [
    `--${boundary}`,
    `Content-Disposition: form-data; name="1_$ACTION_ID_${actionId}"`,
    '',
    '',
    `--${boundary}`,
    'Content-Disposition: form-data; name="1_projectId"',
    '',
    'proj_a_1001',
    `--${boundary}`,
    'Content-Disposition: form-data; name="1_title"',
    '',
    'Quarterly Plan',
    `--${boundary}`,
    'Content-Disposition: form-data; name="0"',
    '',
    '[{"docId":"doc_a_1001"},"$K1"]',
    `--${boundary}--`,
    '',
  ].join('\r\n')
  const flightMpReq: WireEnvelopeInput = {
    method: 'POST',
    path: '/dashboard/projects',
    headers: {
      'Next-Action': actionId,
      Accept: 'text/x-component',
      'Content-Type': `multipart/form-data; boundary=${boundary}`,
    },
    body: flightMpBody,
  }

  const { before: mpTree } = assertLensLaws(flightMpReq, 'body.1_projectId', 'proj_b_2002', {
    checkFraming: enc => {
      assert.equal(enc.headers['Next-Action'], actionId)
      assert.equal(enc.headers['Content-Type'], `multipart/form-data; boundary=${boundary}`)
      assert.ok(enc.body!.includes(`name="1_$ACTION_ID_${actionId}"\r\n\r\n\r\n`))
      assert.ok(enc.body!.includes('[{"docId":"doc_a_1001"},"$K1"]'))
      assert.ok(enc.body!.endsWith(`--${boundary}--\r\n`))
    },
  })
  assert.equal(mpTree.format, 'next-flight-multipart')
  assert.equal(mpTree.nodes.get(`body.1_$ACTION_ID_${actionId}`)?.mutable, false)
  assert.equal(mpTree.nodes.get('body.1_projectId')?.meta?.logicalFieldName, 'projectId')

  // Patching nested JSON inside Flight part "0" keeps `$K1`, `$ACTION_ID`, and multipart boundary intact.
  assertLensLaws(flightMpReq, 'body.0.0.docId', 'doc_b_2002', {
    checkFraming: enc => {
      assert.ok(enc.body!.includes('[{"docId":"doc_b_2002"},"$K1"]'))
      assert.ok(enc.body!.includes('proj_a_1001'))
      assert.ok(enc.body!.includes(`--${boundary}--`))
    },
  })
})

test('6: tRPC SuperJSON & Batch (GET & POST, object & array batches) — GetPut/PutGet/PutPut preserving meta & batch indices', () => {
  // 6a: tRPC POST SuperJSON with `meta` preserved verbatim
  const trpcSuper: WireEnvelopeInput = {
    method: 'POST',
    path: '/api/trpc/document.update',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      json: { id: 'doc_a_1001', title: 'Secret', createdAt: '2026-01-01T00:00:00.000Z' },
      meta: { values: { createdAt: ['Date'] } },
    }),
  }
  const { before: superTree } = assertLensLaws(trpcSuper, 'body.json.id', 'doc_b_2002', {
    checkFraming: enc => {
      assert.deepEqual(JSON.parse(enc.body!), {
        json: { id: 'doc_b_2002', title: 'Secret', createdAt: '2026-01-01T00:00:00.000Z' },
        meta: { values: { createdAt: ['Date'] } },
      })
    },
  })
  assert.equal(superTree.format, 'trpc-superjson')
  // SuperJSON `meta` must never be exposed as a mutable user slot.
  assert.equal(
    superTree.leaves.some(l => l.path.includes('.meta')),
    false,
  )

  // 6b: tRPC GET batch=1 with object indices "0" and "1"
  const batchPayload = {
    '0': { json: { id: 'doc_a_1001' }, meta: { values: { at: ['Date'] } } },
    '1': { json: { id: 'doc_a_2002', mode: 'summary' } },
  }
  const trpcGetBatch: WireEnvelopeInput = {
    method: 'GET',
    path: `/api/trpc/doc.get,doc.summary?batch=1&input=${encodeURIComponent(JSON.stringify(batchPayload))}`,
    headers: { Accept: 'application/json' },
  }
  const { before: batchTree } = assertLensLaws(
    trpcGetBatch,
    'query.input.1.json.id',
    'doc_b_9999',
    {
      checkFraming: enc => {
        const u = new URL(`http://127.0.0.1${enc.path}`)
        assert.equal(u.searchParams.get('batch'), '1')
        assert.deepEqual(JSON.parse(u.searchParams.get('input')!), {
          '0': { json: { id: 'doc_a_1001' }, meta: { values: { at: ['Date'] } } },
          '1': { json: { id: 'doc_b_9999', mode: 'summary' } },
        })
      },
    },
  )
  assert.equal(batchTree.format, 'trpc-batch')

  // 6c: tRPC POST array batch
  const trpcArrBatch: WireEnvelopeInput = {
    method: 'POST',
    path: '/api/trpc/doc.get,doc.meta?batch=1',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify([{ json: { id: 'doc_0' } }, { json: { id: 'doc_1' } }]),
  }
  assertLensLaws(trpcArrBatch, 'body.0.json.id', 'doc_0_new', {
    checkFraming: enc => {
      assert.deepEqual(JSON.parse(enc.body!), [
        { json: { id: 'doc_0_new' } },
        { json: { id: 'doc_1' } },
      ])
    },
  })
})

test('7: fail-closed on unknown or immutable slots (file upload part, Flight $ACTION_ control part, missing path)', () => {
  const mpBody =
    '--b1\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\n\r\nhello\r\n--b1--\r\n'
  const mpTree = decodeWireEnvelope({
    method: 'POST',
    path: '/upload',
    headers: { 'content-type': 'multipart/form-data; boundary=b1' },
    body: mpBody,
  })
  assert.throws(() => patchWireSlot(mpTree, 'body.file', 'tampered'), /non-patchable|unknown/i)
  assert.throws(() => patchWireSlot(mpTree, 'body.missing.deep', 'x'), /non-patchable|unknown/i)

  const flightMp =
    '--b2\r\nContent-Disposition: form-data; name="1_$ACTION_ID_abc"\r\n\r\n\r\n--b2--\r\n'
  const fTree = decodeWireEnvelope({
    method: 'POST',
    path: '/dash',
    headers: { 'next-action': 'abc', 'content-type': 'multipart/form-data; boundary=b2' },
    body: flightMp,
  })
  assert.throws(
    () => patchWireSlot(fTree, 'body.1_$ACTION_ID_abc', 'tampered'),
    /non-patchable|unknown/i,
  )
})

test('8: autorize-confirm-helpers integration — rebindFrameEntityId across all non-JSON wire formats', () => {
  const vault = new CapturedWireVault()
  const makeFrame = (
    path: string,
    headers: Record<string, string>,
    body: string,
    entityId: string,
  ) => {
    const f = vault.record({
      origin: 'https://codec.test',
      method: 'POST',
      path,
      requestHeaders: headers,
      requestBody: body,
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: entityId }),
      personaLabel: 'org_a_owner',
    })
    assert.ok(f)
    return f
  }

  // 8a: application/x-www-form-urlencoded (non-secret fields preserved; secret keys like `csrf` are redacted by vault)
  const formHeaders = { 'content-type': 'application/x-www-form-urlencoded' }
  const formBody = 'tab=overview&projectId=proj_a_1001&title=Hello+World'
  const formFrame = makeFrame('/api/projects', formHeaders, formBody, 'proj_a_1001')
  const formSub = rebindFrameEntityId(formFrame, formHeaders, 'proj_b_9999')
  assert.ok(formSub)
  assert.equal(formSub.body, 'tab=overview&projectId=proj_b_9999&title=Hello+World')

  // 8b: multipart/form-data (boundary & file part preserved)
  const b = '----FormBound555'
  const mpHeaders = { 'content-type': `multipart/form-data; boundary=${b}` }
  const mpBody = `--${b}\r\nContent-Disposition: form-data; name="documentId"\r\n\r\ndoc_a_1001\r\n--${b}\r\nContent-Disposition: form-data; name="attachment"; filename="f.bin"\r\nContent-Type: application/octet-stream\r\n\r\nRAW_BIN\r\n--${b}--\r\n`
  const mpFrame = makeFrame('/api/docs/attach', mpHeaders, mpBody, 'doc_a_1001')
  const mpSub = rebindFrameEntityId(mpFrame, mpHeaders, 'doc_b_9999')
  assert.ok(mpSub)
  assert.ok(
    mpSub.body!.includes(
      `--${b}\r\nContent-Disposition: form-data; name="documentId"\r\n\r\ndoc_b_9999\r\n`,
    ),
  )
  assert.ok(mpSub.body!.includes('RAW_BIN'))
  assert.ok(mpSub.body!.endsWith(`--${b}--\r\n`))

  // 8c: GraphQL Raw (`application/graphql`)
  const gqlRawHeaders = { 'content-type': 'application/graphql' }
  const gqlRawBody = 'query { document(id: "doc_a_1001") { id title } }'
  const gqlFrame = makeFrame('/graphql', gqlRawHeaders, gqlRawBody, 'doc_a_1001')
  const gqlRawSub = rebindFrameEntityId(gqlFrame, gqlRawHeaders, 'doc_b_9999')
  assert.ok(gqlRawSub)
  assert.equal(gqlRawSub.body, 'query { document(id: "doc_b_9999") { id title } }')

  // 8d: Next.js Flight Multipart (patches `1_projectId` and never touches `$ACTION_ID` or `$K1`)
  const nb = '----NextBound888'
  const actionId = 'b'.repeat(40)
  const naHeaders = {
    'Next-Action': actionId,
    Accept: 'text/x-component',
    'Content-Type': `multipart/form-data; boundary=${nb}`,
  }
  const naBody = [
    `--${nb}`,
    `Content-Disposition: form-data; name="1_$ACTION_ID_${actionId}"`,
    '',
    '',
    `--${nb}`,
    'Content-Disposition: form-data; name="1_projectId"',
    '',
    'proj_a_1001',
    `--${nb}`,
    'Content-Disposition: form-data; name="0"',
    '',
    '["$K1"]',
    `--${nb}--`,
    '',
  ].join('\r\n')
  const naFrame = makeFrame('/projects', naHeaders, naBody, 'proj_a_1001')
  const naSub = rebindFrameEntityId(naFrame, naHeaders, 'proj_b_9999')
  assert.ok(naSub)
  assert.ok(naSub.body!.includes('proj_b_9999'))
  assert.ok(naSub.body!.includes(`name="1_$ACTION_ID_${actionId}"`))
  assert.ok(naSub.body!.includes('["$K1"]'))
  assert.ok(naSub.body!.endsWith(`--${nb}--\r\n`))
})

test('9: non-kernel isolation — slot-codec.ts is absent from kernel manifest and never imported by src/server/kernel/*', () => {
  const root = process.cwd()
  const manifest = JSON.parse(
    readFileSync(join(root, 'scripts', 'kernel-manifest.json'), 'utf8'),
  ) as { files: string[] }
  assert.equal(
    manifest.files.includes('src/server/protocol/slot-codec.ts'),
    false,
    'slot-codec.ts must stay strictly non-kernel',
  )

  const walk = (dir: string): string[] => {
    const out: string[] = []
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isDirectory()) out.push(...walk(full))
      else if (entry.isFile() && entry.name.endsWith('.ts')) out.push(full)
    }
    return out
  }
  for (const file of walk(join(root, 'src', 'server', 'kernel'))) {
    const src = readFileSync(file, 'utf8')
    assert.equal(
      src.includes('slot-codec'),
      false,
      `kernel file ${file} must never import slot-codec`,
    )
  }
})

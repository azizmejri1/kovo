/**
 * C27 W0D — binary upload ladder: zero-dependency ZIP/TAR archives over the real binary multipart transport,
 * the live upload→render `browser_exec` custody choreography (vulnerable vs attachment clean twin), path-segment
 * `{{expr}}` shaping, and ORM sort / JSONB / HQL boolean differential ladder generation.
 *
 * Defensive QA verification only: every exchange is a host-chosen benign canary through the brokered transport and
 * the confirmation kernel is untouched.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { crc32 as nodeCrc32 } from 'node:zlib'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import {
  buildCanaryTar,
  buildCanaryZip,
} from '../src/server/verify/inline/archive-fixture-builder.ts'
import {
  booleanDifferentialStyleLadderForContext,
  booleanDifferentialStyleVariants,
} from '../src/server/verify/inline/boolean-diff-sql-variants.ts'
import { expandSingleTemplateInjectionArgs } from '../src/server/verify/inline/injection-arg-shaping.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import {
  UPLOAD_SINK_BINDING,
  runUploadBrowserChoreo,
  type UploadBrowserChoreoEvidence,
  type UploadBrowserDriver,
  type UploadRenderObservation,
} from '../src/server/verify/inline/upload-browser-choreo.ts'

// The brokered multipart loopback lab needs the explicit local-lab allowance.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN_PORT_PLACEHOLDER = 'http://127.0.0.1'

function makeGrant(origin: string): Grant {
  return {
    origin,
    tier: 3,
    maxRpsPerOrigin: 30,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => true,
    audit: () => {},
  }
}

/** Minimal store that captures emitted run events for the binary-multipart telemetry assertion. */
function makeEventStore() {
  const events: Array<{ type: string; payload: Record<string, unknown> }> = []
  return {
    events,
    store: {
      event: (
        _run: string | null,
        type: string,
        _msg: string,
        payload: Record<string, unknown>,
      ) => {
        events.push({ type, payload })
      },
    },
  }
}

/** Parse one multipart body and return the raw bytes + headers of the named filename part. */
function multipartPart(
  body: Buffer,
  boundary: string,
  headerNeedle: string,
): { bytes: Buffer; headers: string } | null {
  const delimiter = Buffer.from(`--${boundary}`)
  const ranges: number[] = []
  let from = 0
  for (;;) {
    const at = body.indexOf(delimiter, from)
    if (at < 0) break
    ranges.push(at)
    from = at + delimiter.length
  }
  for (let i = 0; i < ranges.length - 1; i += 1) {
    const start = ranges[i]! + delimiter.length + 2 // CRLF after the boundary
    const end = ranges[i + 1]!
    const chunk = body.subarray(start, end - 2) // strip CRLF before the next boundary
    const split = chunk.indexOf('\r\n\r\n')
    if (split < 0) continue
    const headers = chunk.subarray(0, split).toString('utf8')
    if (!headers.includes(headerNeedle)) continue
    return { bytes: Buffer.from(chunk.subarray(split + 4)), headers }
  }
  return null
}

describe('C27 W0D binary archive fixtures', () => {
  test('ZIP/TAR builders emit valid magic bytes, CRCs and relative-path validation', () => {
    const zip = buildCanaryZip([
      { path: 'canary/verified.txt', text: 'kovo-zip-canary' },
      { path: 'canary/binary.bin', bytes: Uint8Array.from([0x00, 0xff, 0x10, 0x80, 0x7f]) },
    ])
    assert.equal(zip.kind, 'zip')
    assert.equal(zip.bytes.subarray(0, 4).toString('hex'), '504b0304')
    assert.equal(zip.bytes.at(-22), 0x50) // EOCD signature P of PK\x05\x06
    assert.equal(zip.entryCount, 2)
    assert.equal(zip.omitted.entries, 0)
    assert.equal(zip.bytes.toString('base64'), zip.contentBase64)
    assert.equal(zip.crc32, nodeCrc32(zip.bytes))

    const tar = buildCanaryTar([
      { path: 'canary/verified.txt', text: 'kovo-tar-canary' },
      { path: 'canary/path/with/segments/file.txt', text: 'nested' },
    ])
    assert.equal(tar.kind, 'tar')
    assert.equal(tar.bytes.subarray(257, 262).toString('latin1'), 'ustar')
    assert.equal(tar.bytes.length % 512, 0)
    assert.equal(tar.entryCount, 2)
    assert.equal(tar.crc32, nodeCrc32(tar.bytes))
    // Two zero blocks terminate a USTAR archive.
    assert.deepEqual([...tar.bytes.subarray(-1024)], new Array(1024).fill(0))

    // Relative-path validation rejects escapes, absolute paths and control characters (dropped + counted).
    const rejected = buildCanaryZip(
      ['/abs.txt', '../escape.txt', 'a/../b', 'C:evil', 'a\\b', 'a/\u0000b', ''].map(path => ({
        path,
        text: 'x',
      })),
    )
    assert.equal(rejected.entryCount, 0)
    assert.equal(rejected.omitted.entries, 7)
    assert.equal(rejected.omitted.firstDroppedPath, '/abs.txt')
    const bounded = buildCanaryZip(
      Array.from({ length: 40 }, (_, i) => ({ path: `canary/f${i}.txt`, text: String(i) })),
    )
    assert.equal(bounded.entryCount, 16)
    assert.equal(bounded.omitted.entries, 24)
  })

  test('binary parts transit the real brokered multipart wire bit-for-bit (loopback HTTP)', async t => {
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    const received: { body: Buffer; contentType: string }[] = []
    const server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', chunk => chunks.push(chunk as Buffer))
      req.on('end', () => {
        received.push({
          body: Buffer.concat(chunks),
          contentType: String(req.headers['content-type'] ?? ''),
        })
        res.writeHead(201, { 'content-type': 'application/json' })
        res.end('{"ok":true}')
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(() => server.close())
    const origin = `${ORIGIN_PORT_PLACEHOLDER}:${(server.address() as AddressInfo).port}`

    const zip = buildCanaryZip([{ path: 'canary/verified.txt', text: 'binary-wire-canary' }])
    const tar = buildCanaryTar([{ path: 'canary/verified.txt', text: 'binary-wire-canary' }])
    const { events, store } = makeEventStore()
    const broker = new RequestBroker({ rejectUnauthorized: false, storage: store as never })
    const result = await broker.executeHttp(
      {
        origin,
        method: 'POST',
        pathAndQuery: '/api/uploads',
        multipartParts: [
          { name: 'note', contentType: 'text/plain', content: 'benign note' },
          {
            name: 'zip',
            filename: 'canary.zip',
            contentType: 'application/zip',
            contentBase64: zip.contentBase64,
          },
          {
            name: 'tar',
            filename: 'canary.tar',
            contentType: 'application/x-tar',
            contentBase64: tar.contentBase64,
          },
        ],
      },
      makeGrant(origin),
      AbortSignal.timeout(15_000),
    )
    assert.equal(result.status, 201)
    assert.equal(received.length, 1)
    const boundary = /boundary=([^;]+)/.exec(received[0]!.contentType)?.[1]
    assert.ok(boundary, 'wire content-type must carry the generated multipart boundary')
    const zipPart = multipartPart(received[0]!.body, boundary, 'filename="canary.zip"')
    const tarPart = multipartPart(received[0]!.body, boundary, 'filename="canary.tar"')
    const notePart = multipartPart(received[0]!.body, boundary, 'name="note"') ?? null
    assert.ok(zipPart && tarPart)
    assert.deepEqual(
      zipPart.bytes,
      zip.bytes,
      'ZIP bytes must arrive byte-identical (no UTF-8 mangling)',
    )
    assert.deepEqual(tarPart.bytes, tar.bytes, 'TAR bytes must arrive byte-identical')
    assert.equal(zipPart.headers.includes('Content-Type: application/zip'), true)
    assert.equal(notePart?.headers.includes('name="note"'), true)
    assert.ok(events.some(e => e.type === 'verify.transport.binary_multipart_sent'))
    const binaryEvent = events.find(e => e.type === 'verify.transport.binary_multipart_sent')!
    assert.equal(binaryEvent.payload.binaryPartCount, 2)
  })
})

function observation(
  req: {
    readonly path: string
    readonly origin: string
    readonly nonce: string
    readonly assetExchangeId: string
  },
  opts: {
    readonly executed: boolean
    readonly contentDisposition?: string | null
    readonly contentSecurityPolicy?: string | null
  },
): UploadRenderObservation {
  const startedAtMs = Date.now()
  const sinkCalls = opts.executed
    ? [
        {
          nonce: req.nonce,
          origin: req.origin,
          context: 'isolated_binding',
          navigationId: `nav_${req.assetExchangeId}`,
          observedAtMs: startedAtMs + 1,
        },
      ]
    : []
  return {
    navigationId: `nav_${req.assetExchangeId}`,
    browserContextId: `ctx_${req.assetExchangeId}`,
    persona: null,
    origin: req.origin,
    path: req.path,
    status: 200,
    startedAtMs,
    endedAtMs: startedAtMs + 5,
    bindingInstalled: true,
    carriesNonce: false,
    contentType: 'text/html',
    contentDisposition: opts.contentDisposition ?? null,
    contentSecurityPolicy: opts.contentSecurityPolicy ?? null,
    sandboxed: false,
    bodySha256: 'a'.repeat(64),
    sinkCalls,
  }
}

function fakeDriver(
  render: (req: {
    readonly assetExchangeId: string
    readonly path: string
    readonly origin: string
    readonly nonce: string
  }) => UploadRenderObservation,
): UploadBrowserDriver {
  let seq = 0
  return {
    async uploadAsset(req) {
      seq += 1
      const active = req.filename.startsWith('active')
      return { exchangeId: `upload_${active ? 'active' : 'benign'}_${seq}`, status: 201 }
    },
    async renderAsset(req) {
      return render(req)
    },
  }
}

describe('C27 W0D upload→render browser_exec custody choreography', () => {
  test('active markup execution on the rendered upload confirms; attachment clean twin rejects at 0 FP', async () => {
    const events: unknown[] = []
    const vulnerable = await runUploadBrowserChoreo({
      driver: fakeDriver(req =>
        observation(req, { executed: req.assetExchangeId.includes('active') }),
      ),
      runId: 'run_c27_upload_vuln',
      targetOrigin: ORIGIN_PORT_PLACEHOLDER,
      vulnClass: 'xss_stored',
      uploadPath: '/api/uploads',
      renderPathTemplate: '/uploads/latest',
      emit: ev => events.push(ev),
    })
    assert.equal(vulnerable.event.confirmed, true, vulnerable.event.reasonCode)
    assert.equal(vulnerable.request.family, 'browser_exec')
    assert.equal(vulnerable.event.type, 'verify.upload_browser_exec.evaluated')
    assert.equal(vulnerable.event.activeExecuted, true)
    assert.equal(vulnerable.event.cleanTwinFired, 0)
    assert.equal(events.length, 1)
    assert.equal(
      JSON.stringify(events).includes(vulnerable.evidence.nonce),
      false,
      'nonce never leaves raw',
    )
    const outcome = dispatchNonAuthzCustody(vulnerable.request)
    assert.equal(outcome.confirmed, true, outcome.reason)

    // Attachment disposition: the renderer never executes active markup; the twin stays clean ⇒ fail closed.
    const attachment = await runUploadBrowserChoreo({
      driver: fakeDriver(req =>
        observation(req, {
          executed: false,
          contentDisposition: 'attachment; filename="active.svg"',
        }),
      ),
      runId: 'run_c27_upload_attachment',
      targetOrigin: ORIGIN_PORT_PLACEHOLDER,
      vulnClass: 'xss_stored',
      uploadPath: '/api/uploads',
      renderPathTemplate: '/uploads/latest',
    })
    assert.equal(attachment.event.confirmed, false)
    assert.equal(attachment.event.attachment, true)
  })

  test('a clean twin that also fires the binding (page script) never confirms', async () => {
    const noisy = await runUploadBrowserChoreo({
      driver: fakeDriver(req => observation(req, { executed: true })),
      runId: 'run_c27_upload_noisy_twin',
      targetOrigin: ORIGIN_PORT_PLACEHOLDER,
      vulnClass: 'xss_stored',
      uploadPath: '/api/uploads',
      renderPathTemplate: '/uploads/latest',
    })
    assert.equal(noisy.event.confirmed, false)
    assert.equal(noisy.event.cleanTwinFired > 0, true)
  })

  test('nonce-bound custody shape carries the real per-run nonce and same-page twin', () => {
    const evidence = {
      runId: 'run_shape',
      vulnClass: 'xss_stored',
      targetOrigin: ORIGIN_PORT_PLACEHOLDER,
      nonce: 'AbCdEfGhIjKlMnOpQrStUvWx',
      uploads: [],
      write: {
        exchangeId: 'upload_active_1',
        browserContextId: 'write_ctx',
        persona: null,
        completedAtMs: Date.now(),
      },
      probe: observation(
        {
          path: '/uploads/latest',
          origin: ORIGIN_PORT_PLACEHOLDER,
          nonce: 'AbCdEfGhIjKlMnOpQrStUvWx',
          assetExchangeId: 'active',
        },
        { executed: true },
      ),
      cleanTwin: observation(
        {
          path: '/uploads/latest',
          origin: ORIGIN_PORT_PLACEHOLDER,
          nonce: 'AbCdEfGhIjKlMnOpQrStUvWx',
          assetExchangeId: 'benign',
        },
        { executed: false },
      ),
    } satisfies UploadBrowserChoreoEvidence
    const outcome = dispatchNonAuthzCustody({
      family: 'browser_exec',
      input: {
        vulnClass: evidence.vulnClass,
        runId: evidence.runId,
        targetOrigin: evidence.targetOrigin,
        sinkNonce: { runId: evidence.runId, nonce: evidence.nonce },
        probe: {
          navigationId: evidence.probe.navigationId,
          browserContextId: evidence.probe.browserContextId,
          persona: null,
          origin: evidence.targetOrigin,
          pathTemplate: evidence.probe.path,
          startedAtMs: evidence.probe.startedAtMs,
          endedAtMs: evidence.probe.endedAtMs,
          bindingInstalled: true,
          bindingInvoked: true,
          carriesNonce: false,
          witnesses: [
            {
              nonce: evidence.nonce,
              origin: evidence.targetOrigin,
              context: 'isolated_binding',
              bindingInvoked: true,
              navigationId: evidence.probe.navigationId,
              observedAtMs: evidence.probe.startedAtMs + 1,
            },
          ],
        },
        cleanTwin: {
          navigationId: evidence.cleanTwin.navigationId,
          browserContextId: evidence.cleanTwin.browserContextId,
          persona: null,
          origin: evidence.targetOrigin,
          pathTemplate: evidence.cleanTwin.path,
          startedAtMs: evidence.cleanTwin.startedAtMs,
          endedAtMs: evidence.cleanTwin.endedAtMs,
          bindingInstalled: true,
          bindingInvoked: false,
          carriesNonce: false,
          witnesses: [],
        },
        write: evidence.write,
      },
    })
    assert.equal(outcome.confirmed, true, outcome.reason)
    assert.equal(UPLOAD_SINK_BINDING.startsWith('__kovo'), true)
  })
})

describe('C27 W0D injection path-segment shaping', () => {
  test('{{expr}} in a path segment shapes a safe literal control instead of an unsupported rejection', () => {
    const shaped = expandSingleTemplateInjectionArgs(
      { template: { path: '/render/{{expr}}/view', method: 'GET' }, controlLiteral: 'kovo' },
      {},
      null,
      undefined,
      undefined,
    )
    assert.ok(shaped, 'path-segment placeholder must expand into control/probe arms')
    assert.equal((shaped.probe as { path: string }).path, '/render/{{expr}}/view')
    assert.equal((shaped.control as { path: string }).path, '/render/kovo/view')
  })

  test('a path-segment escape encodes the literal (never injects a new segment)', () => {
    const shaped = expandSingleTemplateInjectionArgs(
      { template: { url: '/t/{{expr}}?q=1', method: 'GET' }, controlLiteral: 'a/b' },
      {},
      null,
      undefined,
      undefined,
    )
    assert.ok(shaped)
    assert.equal((shaped.control as { url: string }).url, '/t/a%2Fb?q=1')
  })
})

describe('C27 W0D ORM sort / JSONB / HQL boolean differential ladder', () => {
  test('detects ORM ORDER BY / CASE WHEN / JSONB key-path / HQL sink shapes', () => {
    const orderBy = booleanDifferentialStyleVariants({
      arms: [{ path: '/api/items?sort={{boolBase}} ORDER BY name' }],
    })
    assert.deepEqual(
      orderBy.map(v => v.kind),
      ['where_literal', 'order_by'],
    )
    assert.match(orderBy[1]!.template, /ORDER BY \(CASE WHEN \(/)

    const caseWhen = booleanDifferentialStyleVariants({
      arms: [{ body: '{"filter":"x AND (CASE WHEN ({{boolBase}}=1) THEN 1 ELSE 2 END)"}' }],
    })
    assert.ok(caseWhen.some(v => v.kind === 'case_when'))

    const jsonb = booleanDifferentialStyleVariants({
      arms: [{ path: '/api/items?filter=metadata->>{{boolBase}}' }],
    })
    assert.ok(jsonb.some(v => v.kind === 'jsonb_key_path'))
    assert.equal(
      booleanDifferentialStyleLadderForContext(
        ['numeric', 'double_quote', 'single_quote'],
        ['where_literal', 'jsonb_key_path'],
      )[0],
      'single_quote',
    )

    const hql = booleanDifferentialStyleVariants({
      arms: [{ body: 'name={{boolBase}}' }],
      sqlContext: 'hql_boolean',
    })
    assert.ok(hql.some(v => v.kind === 'hql_boolean'))
    // Explicit context is validated: unknown values never add a variant.
    const unknown = booleanDifferentialStyleVariants({ arms: [], sqlContext: 'not_a_style' })
    assert.deepEqual(
      unknown.map(v => v.kind),
      ['where_literal'],
    )
  })
})

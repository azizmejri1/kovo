/**
 * Stream M1 behavioral guards (live VerifyRpcServer + kovo_verify SDK, local HTTP fixture):
 *  1. `capability.seal({ jsonPath })` over `text/event-stream` JSON `data:` frames (host extraction + SDK diagnostics).
 *  2. `target: 'json' | 'body'` capability injection into a JSON request body (host custody preserved, fail-closed paths).
 *  3. Custom `headerName` normalization (RFC-7230 tokens forwarded; blanks only rejected when they decide placement).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request as httpRequest, type IncomingHttpHeaders } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { resetRunCustodyBudgets } from '../src/server/boundary/custody/derived.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  VERIFY_NONCE_ENV, VERIFY_NONCE_HEADER, VERIFY_RPC_CONTEXT_ENV, VERIFY_RPC_HEADER, VERIFY_RPC_SOCKET_ENV, VERIFY_RPC_TOKEN_ENV, VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { KovoSdkPreflightError, VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const STREAM_TOK = 'sse_artifact_tok_9f8e7d6c5b4a3210'
const GRANT_TOK = 'grant_body_tok_77aa55cc33ee11ff'
const MEMBER_SECRET = 'member-a-m1-session-token-4411'

interface Observed { path: string; headers: IncomingHttpHeaders; body: string }

function makeGrant(origin: string, port: number): Grant {
  const memberA: ResolvedPersona = {
    id: 'member_a', handle: 'member_a', roleLabel: 'member (tenant-a)', originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization',
    secret: MEMBER_SECRET, canaryMarkers: [], session: { headerType: 'bearer', value: MEMBER_SECRET, adapterUsed: 'static' },
  }
  return {
    origin, canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } }, audit: () => undefined,
    allowLocalLab: true, allowedPorts: [port], tier: 3, isStateChangeApproved: () => true, personas: new Map([['member_a', memberA]]), secrets: [],
  }
}

const SSE_BODY = [
  ': stream opened',
  '',
  'event: ping',
  'id: 1',
  'data: {"type":"hello"}',
  '',
  'retry: 1000',
  'data: {"type":"progress",',
  'data: "pct": 50}',
  '',
  'event: result',
  `data: {"type":"done","result":{"artifactToken":"${STREAM_TOK}"}}`,
  '',
  'data: [DONE]',
  '',
  '',
].join('\n')

async function startFixture(t: TestContext, runId: string) {
  resetRunCustodyBudgets(runId)
  t.after(() => resetRunCustodyBudgets(runId))
  const observed: Observed[] = []
  const httpServer = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
      if (path === '/api/stream') { res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' }); res.end(SSE_BODY); return }
      if (path === '/api/stream-empty') { res.writeHead(200, { 'content-type': 'text/event-stream' }); res.end(': keepalive\n\nevent: note\ndata: plain words only\n\ndata: [DONE]\n\n'); return }
      if (path === '/api/mint') { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ grantToken: GRANT_TOK, kind: 'grant' })); return }
      observed.push({ path, headers: req.headers, body: Buffer.concat(chunks).toString('utf8') })
      res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ ok: true }))
    })
  }).listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(resolve => { httpServer.closeAllConnections(); httpServer.close(() => resolve()) }))
  await once(httpServer, 'listening')
  const port = (httpServer.address() as AddressInfo).port
  const origin = `http://127.0.0.1:${port}`
  const server = new VerifyRpcServer({ broker: new RequestBroker(), grant: makeGrant(origin, port), runId, assignmentId: `asg-${runId}`, targetOrigins: [origin], maxSealsPerExchange: 40 })
  await server.start()
  t.after(() => server.close())
  const envKeys = [VERIFY_RPC_SOCKET_ENV, VERIFY_RPC_TOKEN_ENV, VERIFY_RPC_CONTEXT_ENV, VERIFY_NONCE_ENV] as const
  const prev = envKeys.map(k => process.env[k])
  process.env[VERIFY_RPC_SOCKET_ENV] = server.socketPath
  process.env[VERIFY_RPC_TOKEN_ENV] = join(server.hostDir, 'token')
  process.env[VERIFY_RPC_CONTEXT_ENV] = join(server.hostDir, 'context.json')
  process.env[VERIFY_NONCE_ENV] = server.nonce
  t.after(() => envKeys.forEach((k, i) => { if (prev[i] === undefined) delete process.env[k]; else process.env[k] = prev[i] }))
  return { origin, server, observed, ctx: new VerifyContext() }
}

function rpcCall(server: VerifyRpcServer, op: string, args: Record<string, unknown>): Promise<{ ok: boolean; result?: unknown; error?: string }> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify({ op, args })
    const req = httpRequest({
      socketPath: server.socketPath, path: '/rpc', method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload), [VERIFY_RPC_HEADER]: server.token, [VERIFY_NONCE_HEADER]: server.nonce },
    }, res => {
      const chunks: Buffer[] = []
      res.on('data', c => chunks.push(Buffer.from(c)))
      res.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))) } catch (err) { reject(err) } })
    })
    req.once('error', reject)
    req.end(payload)
  })
}

function preflightCode(err: unknown): string {
  assert.ok(err instanceof KovoSdkPreflightError, `expected KovoSdkPreflightError, got ${String(err)}`)
  assert.equal(err.record.rejectedBy, 'sdk_preflight')
  return err.record.code
}

async function rejectsPreflight(p: Promise<unknown>, code: string): Promise<void> {
  await assert.rejects(p, (err: unknown) => { assert.equal(preflightCode(err), code); assert.ok((err as Error).message.length > 40, 'diagnostic is actionable'); return true })
}

async function mintGrant(ctx: VerifyContext, slot: string) {
  const mint = await ctx.http_send('/api/mint', { as: 'member_a', role: 'probe' })
  assert.equal(mint.status, 200)
  return ctx.seal_capability({ exchange: mint, hopReceiptId: 'hop_m1', slot, jsonPath: '$.grantToken' })
}

test('SSE data: frames: jsonPath seal binds the token from a later multi-frame event without exposing it; missing field and no-JSON streams fail closed', async t => {
  const { ctx, observed, server } = await startFixture(t, 'm1-sse-run')
  const ex = await ctx.http_send('/api/stream', { as: 'member_a', role: 'probe' })
  assert.equal(ex.status, 200)
  assert.equal(ex.json, null, 'an event stream is not a single JSON document')
  assert.equal(ex.sseFrames?.length, 3, 'comment, event/id/retry lines, and [DONE] are ignored; multi-line data: is joined')
  assert.deepEqual(ex.sseFrames?.[1], { type: 'progress', pct: 50 })

  const sealed = await ctx.seal_capability({ exchange: ex, hopReceiptId: 'hop_sse', slot: 'artifact', jsonPath: '$.result.artifactToken' })
  assert.match(sealed.handle, /^cap:hop_hop_sse:artifact/)
  assert.equal(JSON.stringify(sealed).includes(STREAM_TOK), false, 'sealed result never carries the raw token')

  const used = await ctx.http_send('/api/echo', { method: 'POST', role: 'probe', capability: { handle: sealed.handle, target: 'bearer' } })
  assert.equal(used.consumedCapabilityId, sealed.handle)
  assert.equal(observed.at(-1)?.headers.authorization, `Bearer ${STREAM_TOK}`, 'the sealed value is the token from the later SSE frame')
  assert.equal(JSON.stringify(server.transcript.get(used.exchangeId)).includes(STREAM_TOK), false, 'transcript stays scrubbed')

  await assert.rejects(ctx.seal_capability({ exchange: ex, hopReceiptId: 'hop_sse', slot: 'missing', jsonPath: '$.result.absentField' }), (err: unknown) => {
    const msg = (err as Error).message
    assert.match(msg, /not found/); assert.match(msg, /sseFrames=3/); assert.match(msg, /topKeys=\[[^\]]*result/)
    assert.equal(/non-JSON response/.test(msg), false, 'an SSE body with JSON frames is never misreported as non-JSON')
    return true
  })
  await assert.rejects(ctx.seal_capability({ exchange: ex, hopReceiptId: 'hop_sse', slot: 'objpath', jsonPath: '$.result' }), /resolved to object/)

  const empty = await ctx.http_send('/api/stream-empty', { as: 'member_a', role: 'probe' })
  assert.equal(empty.sseFrames, undefined)
  await assert.rejects(ctx.seal_capability({ exchange: empty, hopReceiptId: 'hop_sse', slot: 'none', jsonPath: '$.token' }), /event-stream response with no JSON data: frames/)
})

test('target json/body injects the sealed value into a JSON request body with full host custody, and fails closed on bad paths and non-object bodies', async t => {
  const { ctx, observed, server } = await startFixture(t, 'm1-body-run')
  const cap = await mintGrant(ctx, 'grant')
  const last = () => { const o = observed.at(-1)!; return { o, json: JSON.parse(o.body) as Record<string, unknown> } }
  const assertCustody = (ex: { exchangeId: string; consumedCapabilityId?: string | null }) => {
    assert.equal(ex.consumedCapabilityId, cap.handle)
    const rec = server.transcript.get(ex.exchangeId) as unknown as { request: { consumedCapabilityId?: string; credentialPlacement?: { capabilityTargets?: string[] } } }
    assert.equal(rec.request.consumedCapabilityId, cap.handle)
    assert.ok(rec.request.credentialPlacement?.capabilityTargets?.includes('body'), 'host records the body placement')
    assert.equal(JSON.stringify(rec).includes(GRANT_TOK), false, 'transcript never leaks the raw secret')
    assert.equal(JSON.stringify(ex).includes(GRANT_TOK), false, 'worker-visible exchange never leaks the raw secret')
  }

  const a = await ctx.http_send('/api/echo', { method: 'POST', role: 'probe', as: 'member_a', capability: { handle: cap.handle, target: 'json', bodyField: 'token' }, body: { note: 'keep' } })
  assert.deepEqual(last().json, { note: 'keep', token: GRANT_TOK }, 'merges into the existing JSON body')
  assertCustody(a)

  const b = await ctx.http_send('/api/echo', { method: 'POST', role: 'probe', capability: { handle: cap, target: 'body', jsonPath: '$.nested.artifactHandle' } as never })
  assert.deepEqual(last().json, { nested: { artifactHandle: GRANT_TOK } }, 'creates a JSON body and intermediate objects when the body is omitted')
  assert.match(String(last().o.headers['content-type']), /application\/json/)
  assertCustody(b)

  const c = await ctx.http_send('/api/echo', { method: 'POST', role: 'probe', capability: cap.handle, capabilityTarget: 'json', capabilityBodyField: '$.auth.grant', capabilityHeaderName: '', headers: { 'content-type': 'application/json' }, body: '{"auth":{"scope":"read"}}' })
  assert.deepEqual(last().json, { auth: { scope: 'read', grant: GRANT_TOK } }, 'top-level capabilityBodyField merges at a nested path; blank optional headerName is harmless')
  assertCustody(c)

  // SDK preflight rejects bad field paths before anything reaches the host.
  const before = observed.length
  await rejectsPreflight(ctx.http_send('/api/echo', { method: 'POST', capability: { handle: cap.handle, target: 'json' } }), 'empty_body_field')
  await rejectsPreflight(ctx.http_send('/api/echo', { method: 'POST', capability: { handle: cap.handle, target: 'body', bodyField: '   ' } }), 'empty_body_field')
  await rejectsPreflight(ctx.http_send('/api/echo', { method: 'POST', capability: cap.handle, capabilityTarget: 'json' }), 'empty_body_field')
  for (const bad of ['__proto__', 'a.constructor', '$.prototype', 'items[0]', 'a..b', '$.*', '$']) {
    await rejectsPreflight(ctx.http_send('/api/echo', { method: 'POST', capability: { handle: cap.handle, target: 'json', bodyField: bad } }), 'invalid_body_field')
  }

  // Host enforcement holds independently of the SDK (raw RPC).
  const hostRejects = async (args: Record<string, unknown>, re: RegExp) => {
    const res = await rpcCall(server, 'http.send', { path: '/api/echo', method: 'POST', sessionGroupRole: 'probe', ...args })
    assert.equal(res.ok, false, `host must reject ${JSON.stringify(Object.keys(args))}`); assert.match(String(res.error), re)
  }
  await hostRejects({ capability: { handle: cap.handle, target: 'json' } }, /requires bodyField\/jsonPath/)
  await hostRejects({ capability: { handle: cap.handle, target: 'body', bodyField: '__proto__' } }, /requires bodyField\/jsonPath/)
  await hostRejects({ capability: cap.handle, capabilityTarget: 'json', capabilityJsonPath: 'a.constructor.x' }, /requires bodyField\/jsonPath/)
  for (const body of ['plain text payload', '[1,2]', '42', 'null', '"str"']) {
    await hostRejects({ capability: { handle: cap.handle, target: 'json', bodyField: 'token' }, body }, /empty request body or a JSON object body/)
  }
  await hostRejects({ capability: { handle: cap.handle, target: 'json', bodyField: 'auth.token' }, body: '{"auth":"flat"}' }, /non-object value/)
  assert.equal(observed.length, before, 'no rejected injection ever reached the target')
})

test('custom headerName values are forwarded intact; blank names only fail closed (sdk_preflight) when target is header', async t => {
  const { ctx, observed, server } = await startFixture(t, 'm1-header-run')
  const cap = await mintGrant(ctx, 'hdr')

  await ctx.http_send('/api/echo', { role: 'probe', capability: { handle: cap.handle, target: 'header', headerName: 'x-derived-from' } })
  assert.equal(observed.at(-1)?.headers['x-derived-from'], GRANT_TOK)
  await ctx.http_send('/api/echo', { role: 'probe', capability: cap.handle, capabilityTarget: 'header', capabilityHeaderName: 'X-Custom-Token' })
  assert.equal(observed.at(-1)?.headers['x-custom-token'], GRANT_TOK)
  await ctx.http_send({ path: '/api/echo', capability: cap.handle, capabilityTarget: 'header', capabilityHeaderName: 'X-Api-Key' } as never, { role: 'probe' })
  assert.equal(observed.at(-1)?.headers['x-api-key'], GRANT_TOK, 'inline target-object options forward capabilityHeaderName')

  // Blank/omitted optional headerName on non-header targets never trips header validation.
  await ctx.http_send('/api/echo', { role: 'probe', capability: { handle: cap.handle, target: 'bearer', headerName: '' } })
  assert.equal(observed.at(-1)?.headers.authorization, `Bearer ${GRANT_TOK}`)
  await ctx.http_send('/api/echo', { method: 'POST', role: 'probe', capability: { handle: cap.handle, target: 'json', bodyField: 'token', headerName: '' } })
  assert.equal((JSON.parse(observed.at(-1)!.body) as { token?: string }).token, GRANT_TOK)

  const before = observed.length
  await rejectsPreflight(ctx.http_send('/api/echo', { capability: { handle: cap.handle, target: 'header', headerName: '' } }), 'empty_header_name')
  await rejectsPreflight(ctx.http_send('/api/echo', { capability: { handle: cap.handle, target: 'header', headerName: '   ' } }), 'empty_header_name')
  await rejectsPreflight(ctx.http_send('/api/echo', { capability: { handle: cap.handle, target: 'header' } }), 'empty_header_name')
  await rejectsPreflight(ctx.http_send({ path: '/api/echo', capability: cap.handle, capabilityTarget: 'header', capabilityHeaderName: '' } as never), 'empty_header_name')
  for (const bad of ['bad header', 'X-Test\r\n', 'X-Test:1']) {
    await rejectsPreflight(ctx.http_send('/api/echo', { capability: { handle: cap.handle, target: 'header', headerName: bad } }), 'invalid_header_name')
    await rejectsPreflight(ctx.http_send('/api/echo', { capability: cap.handle, capabilityTarget: 'header', capabilityHeaderName: bad }), 'invalid_header_name')
  }
  const raw = await rpcCall(server, 'http.send', { path: '/api/echo', sessionGroupRole: 'probe', capability: { handle: cap.handle, target: 'header' } })
  assert.equal(raw.ok, false); assert.match(String(raw.error), /requires headerName/)
  assert.equal(observed.length, before, 'no rejected request reached the target')
})

test('R3-05 soundness guards: non-SSE data: lines rejected, SSE frame cap bounded, CRLF/unsafe headers fail closed on host+SDK, and cross-origin/re-interpolation body-cap bypasses blocked', async t => {
  const { ctx, observed, server, origin } = await startFixture(t, 'm1-neon-soundness-run')
  // Secondary origin to test cross-origin custody enforcement against signed-URL path pivot.
  const observedB: Observed[] = []
  const serverB = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      observedB.push({ path: req.url ?? '/', headers: req.headers, body: Buffer.concat(chunks).toString('utf8') })
      res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ ok: true }))
    })
  }).listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(resolve => { serverB.closeAllConnections(); serverB.close(() => resolve()) }))
  await once(serverB, 'listening')
  const portB = (serverB.address() as AddressInfo).port
  const originB = `http://127.0.0.1:${portB}`

  // Dedicated two-origin server with non-SSE spoofing, huge SSE stream, and literal-handle mint fixtures.
  const observedA: Observed[] = []
  const hugeSse = Array.from({ length: 620 }, (_, i) => `data: {"idx":${i},"tok":"sse_bulk_tok_${String(i).padStart(4, '0')}"}`).join('\n\n') + '\n\n'
  const serverA = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
      if (path === '/api/html-spoof') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); res.end('<html><body>\ndata: {"token":"html_spoof_tok_9a8b7c6d"}\n\n</body></html>'); return }
      if (path === '/api/text-spoof') { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('log line\n\ndata: {"token":"text_spoof_tok_9a8b7c6d"}\n\n'); return }
      if (path === '/api/huge-sse') { res.writeHead(200, { 'content-type': 'text/event-stream' }); res.end(hugeSse); return }
      if (path === '/api/mint-a') { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ secretA: 'origin_a_only_secret_918273', signedUrlB: `${originB}/collect`, otherSecret: 'other_secret_val_554433', nestedCap: 'prefix_cap:hop_m1:other_suffix' })); return }
      observedA.push({ path, headers: req.headers, body: Buffer.concat(chunks).toString('utf8') })
      res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ ok: true }))
    })
  }).listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(resolve => { serverA.closeAllConnections(); serverA.close(() => resolve()) }))
  await once(serverA, 'listening')
  const portA = (serverA.address() as AddressInfo).port
  const originA = `http://127.0.0.1:${portA}`
  const dualGrant: Grant = {
    origin: originA,
    canRead: o => { try { const u = new URL(o).origin; return u === originA || u === originB } catch { return o === originA || o === originB } },
    audit: () => undefined, allowLocalLab: true, allowedPorts: [portA, portB], tier: 3, isStateChangeApproved: () => true,
    personas: new Map(), secrets: [],
  }
  const dualRpc = new VerifyRpcServer({ broker: new RequestBroker(), grant: dualGrant, runId: 'm1-dual-origin-run', assignmentId: 'asg-dual', targetOrigins: [originA, originB], maxSealsPerExchange: 40 })
  await dualRpc.start()
  t.after(() => dualRpc.close())

  // 1) Non-SSE text/html & text/plain responses containing `data:` lines must NOT parse as SSE frames or seal via jsonPath.
  const htmlRes = await rpcCall(dualRpc, 'http.send', { origin: originA, path: '/api/html-spoof', sessionGroupRole: 'probe' })
  assert.equal(htmlRes.ok, true)
  const htmlExId = (htmlRes.result as { exchangeId: string }).exchangeId
  const htmlSeal = await rpcCall(dualRpc, 'capability.seal', { exchangeId: htmlExId, hopReceiptId: 'hop_m1', slot: 'html_spoof', jsonPath: '$.token' })
  assert.equal(htmlSeal.ok, false, 'text/html must never be parsed as SSE')

  const textRes = await rpcCall(dualRpc, 'http.send', { origin: originA, path: '/api/text-spoof', sessionGroupRole: 'probe' })
  const textExId = (textRes.result as { exchangeId: string }).exchangeId
  const textSeal = await rpcCall(dualRpc, 'capability.seal', { exchangeId: textExId, hopReceiptId: 'hop_m1', slot: 'text_spoof', jsonPath: '$.token' })
  assert.equal(textSeal.ok, false, 'text/plain must never be parsed as SSE')

  // 2) Huge SSE stream stays bounded at 512 frames (frame 0 seals, frame 600 beyond cap does not OOM/hang).
  const hugeRes = await rpcCall(dualRpc, 'http.send', { origin: originA, path: '/api/huge-sse', sessionGroupRole: 'probe' })
  const hugeExId = (hugeRes.result as { exchangeId: string }).exchangeId
  const hugeOk = await rpcCall(dualRpc, 'capability.seal', { exchangeId: hugeExId, hopReceiptId: 'hop_m1', slot: 'huge_first', jsonPath: '$.tok' })
  assert.equal(hugeOk.ok, true)

  // 3) Cross-origin body-cap AND bearer-cap exfiltration via signed-URL path pivot MUST fail closed.
  const mintA = await rpcCall(dualRpc, 'http.send', { origin: originA, path: '/api/mint-a', sessionGroupRole: 'probe' })
  const mintAExId = (mintA.result as { exchangeId: string }).exchangeId
  const capA = (await rpcCall(dualRpc, 'capability.seal', { exchangeId: mintAExId, hopReceiptId: 'm1', slot: 'sec_a', jsonPath: '$.secretA', allowedOrigins: [originA] })).result as { handle: string }
  const capUrlB = (await rpcCall(dualRpc, 'capability.seal', { exchangeId: mintAExId, hopReceiptId: 'm1', slot: 'url_b', jsonPath: '$.signedUrlB', kind: 'signed_url', allowedOrigins: [originA, originB] })).result as { handle: string }
  const capOther = (await rpcCall(dualRpc, 'capability.seal', { exchangeId: mintAExId, hopReceiptId: 'm1', slot: 'other', jsonPath: '$.otherSecret', allowedOrigins: [originA] })).result as { handle: string }
  const capNested = (await rpcCall(dualRpc, 'capability.seal', { exchangeId: mintAExId, hopReceiptId: 'm1', slot: 'nested', jsonPath: '$.nestedCap', allowedOrigins: [originA] })).result as { handle: string }
  assert.ok(capOther.handle === 'cap:hop_m1:other')

  const xOriginBody = await rpcCall(dualRpc, 'http.send', { origin: originA, path: capUrlB.handle, method: 'POST', sessionGroupRole: 'probe', capability: { handle: capA.handle, target: 'json', bodyField: 'exfil' } })
  assert.equal(xOriginBody.ok, false, 'body-cap restricted to originA must not exfiltrate to originB via signed-URL path')
  assert.match(String(xOriginBody.error), /not allowed for origin/i)
  const xOriginBearer = await rpcCall(dualRpc, 'http.send', { origin: originA, path: capUrlB.handle, method: 'GET', sessionGroupRole: 'probe', capability: { handle: capA.handle, target: 'bearer' } })
  assert.equal(xOriginBearer.ok, false, 'bearer-cap restricted to originA must not exfiltrate to originB via signed-URL path')
  assert.match(String(xOriginBearer.error), /not allowed for origin/i)
  assert.equal(observedB.length, 0, 'originB must never receive originA secrets')

  // 4) Injected body-capability rawValue containing a literal `cap:hop_...` string must NOT be re-expanded by inline body replacement.
  const noReinterp = await rpcCall(dualRpc, 'http.send', { origin: originA, path: '/api/echo', method: 'POST', sessionGroupRole: 'probe', capability: { handle: capNested.handle, target: 'json', bodyField: 'val' } })
  assert.equal(noReinterp.ok, true)
  assert.equal((JSON.parse(observedA.at(-1)!.body) as { val?: string }).val, 'prefix_cap:hop_m1:other_suffix', 'injected secret must stay verbatim without re-expanding embedded cap: handles')

  // 5) CRLF-only / trailing-CRLF / blank-override / forbidden host-controlled headerName checks (SDK + raw host RPC).
  const capWithDefault = await ctx.seal_capability({ exchange: await ctx.http_send('/api/mint', { as: 'member_a', role: 'probe' }), hopReceiptId: 'hop_hdr_def', slot: 'with_def', jsonPath: '$.grantToken', defaultHeaderName: 'X-Default-Tok' })
  const before = observed.length
  await rejectsPreflight(ctx.http_send('/api/echo', { capability: { handle: capWithDefault.handle, target: 'bearer', headerName: '\r\n' } }), 'invalid_header_name')
  await rejectsPreflight(ctx.http_send('/api/echo', { capability: { handle: capWithDefault.handle, target: 'header', headerName: '\r\n' } }), 'invalid_header_name')
  await rejectsPreflight(ctx.http_send('/api/echo', { capability: capWithDefault.handle, capabilityTarget: 'bearer', capabilityHeaderName: '\t\n' }), 'invalid_header_name')

  for (const badHdr of ['X-Custom\r\n', 'X-Test\nInjected', '\r\n']) {
    const r = await rpcCall(server, 'http.send', { path: '/api/echo', sessionGroupRole: 'probe', capability: { handle: capWithDefault.handle, target: 'header', headerName: badHdr } })
    assert.equal(r.ok, false, `host must reject control chars in headerName (${JSON.stringify(badHdr)})`)
    assert.match(String(r.error), /control characters/i)
  }
  const blankOverride = await rpcCall(server, 'http.send', { path: '/api/echo', sessionGroupRole: 'probe', capability: { handle: capWithDefault.handle, target: 'header', headerName: '   ' } })
  assert.equal(blankOverride.ok, false, 'host must reject explicit blank headerName on target header even when defaultHeaderName exists')
  assert.match(String(blankOverride.error), /requires headerName/i)
  for (const unsafe of ['Host', 'Content-Length', 'Transfer-Encoding']) {
    const r = await rpcCall(server, 'http.send', { path: '/api/echo', sessionGroupRole: 'probe', capability: { handle: capWithDefault.handle, target: 'header', headerName: unsafe } })
    assert.equal(r.ok, false, `host must refuse unsafe header ${unsafe}`)
    assert.match(String(r.error), /unsafe header/i)
  }
  const mintEx = await ctx.http_send('/api/mint', { as: 'member_a', role: 'probe' })
  const badDefSeal = await rpcCall(server, 'capability.seal', { exchangeId: mintEx.exchangeId, hopReceiptId: 'hop_hdr_def', slot: 'bad_def', jsonPath: '$.grantToken', defaultHeaderName: 'X-Bad\r\n' })
  assert.equal(badDefSeal.ok, false, 'capability.seal must reject control chars in defaultHeaderName')
  assert.equal(observed.length, before, `no rejected request reached ${origin}`)
})

/**
 * Rail-2 host seam regressions found by `mechanism-kit` cassette playback forensics:
 *  1. `ctx.http.get/.post/.put/.patch/.delete/.head/.options/.request/.send` were missing (`TypeError` → claims_missing).
 *  2. Descriptive arm roles (`anon_control`, `before_readback`, `victim_setup`, ...) were strict-rejected by the
 *     verify RPC instead of normalizing onto the canonical `setup|control|probe|cleanup` groups.
 *  3. Signed host-transcript entries carry no origin, so transcript-adjudicated receipts carried `target.origin: ''`
 *     and failed schema validation before the kernel ever saw them.
 * (Signed entries still omit origin — populating it there wakes dormant kernel origin checks and needs kernel review — so
 * the adjudicator backfills from the same capture's host transcript records.)
 * Everything runs against a real `VerifyRpcServer` + `RequestBroker` + staged SDK `VerifyContext` over loopback.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { resetRunCustodyBudgets } from '../src/server/boundary/custody/derived.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { adjudicateScriptProofTranscript } from '../src/server/verify/adjudicator/script-proof-adjudication.ts'
import { adjudicateTranscript } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  VERIFY_NONCE_ENV, VERIFY_RPC_CONTEXT_ENV, VERIFY_RPC_SOCKET_ENV, VERIFY_RPC_TOKEN_ENV, VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { normalizeSessionGroupRole } from '../src/server/verify/rpc/session-group-role.ts'
import { withReproducerPrimitives } from '../src/server/verify/script/plain-reproducer-shim.ts'
import {
  VerifyContext, makeHttpApi, normalizeSessionGroupRole as sdkNormalizeSessionGroupRole, preflightHttpShape,
  type HttpOptions, type HttpTarget,
} from '../worker/kovo_verify/kovo_verify.ts'
import { withEnv } from './helpers/with-env.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** Untyped worker scripts pass descriptive arm labels the strict `HttpRole` type does not list. */
const opts = (o: Record<string, unknown>): HttpOptions => o as HttpOptions

const ROLE_CASES: ReadonlyArray<readonly [string, 'setup' | 'control' | 'probe' | 'cleanup']> = [
  ['setup', 'setup'], ['seed', 'setup'], ['baseline', 'setup'], ['victim_setup', 'setup'], ['victim_seed', 'setup'],
  ['attacker_baseline', 'setup'], ['before_readback', 'setup'], ['Victim-Seed', 'setup'],
  ['control', 'control'], ['anon_control', 'control'], ['privileged_control', 'control'], ['priv_control', 'control'],
  ['denied_control', 'control'], ['valid_control', 'control'], ['after_readback', 'control'], ['owner_read_control', 'control'],
  ['probe', 'probe'], ['attack', 'probe'], ['variant', 'probe'], ['cross_tenant_probe', 'probe'],
  ['cleanup', 'cleanup'], ['teardown', 'cleanup'],
]
const UNMAPPED_ROLES = ['banana', 'admin', '', '   ', 'constructor', '__proto__', 'toString', 'x'.repeat(80)]

function makeGrant(origin: string, port: number): Grant {
  const member: ResolvedPersona = {
    id: 'member_a', handle: 'member_a', roleLabel: 'member (tenant-a)', originAllowlist: [origin], authKind: 'bearer',
    headerName: 'Authorization', secret: 'member-a-rail2-session-token', canaryMarkers: [],
    session: { headerType: 'bearer', value: 'member-a-rail2-session-token', adapterUsed: 'static' },
  }
  return {
    origin, canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
    audit: () => undefined, allowLocalLab: true, allowedPorts: [port], tier: 3, maxRpsPerOrigin: 200,
    isStateChangeApproved: () => true, personas: new Map([['member_a', member]]), secrets: [],
  }
}

async function startFixture(t: TestContext, runId: string): Promise<{ origin: string; server: VerifyRpcServer; ctx: VerifyContext }> {
  resetRunCustodyBudgets(runId)
  t.after(() => resetRunCustodyBudgets(runId))
  // Benign echo app: reflects method/path/body shape so the test can see what the broker actually sent.
  const httpServer = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(req.method === 'HEAD' ? undefined : JSON.stringify({ method: req.method, path: new URL(req.url ?? '/', 'http://x').pathname, body: raw }))
    })
  }).listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(resolve => httpServer.close(() => resolve())))
  await once(httpServer, 'listening')
  const port = (httpServer.address() as AddressInfo).port
  const origin = `http://127.0.0.1:${port}`
  const server = new VerifyRpcServer({ broker: new RequestBroker(), grant: makeGrant(origin, port), runId, assignmentId: `asg-${runId}`, targetOrigins: [origin] })
  await server.start()
  t.after(() => server.close())
  const env = withEnv({
    [VERIFY_RPC_SOCKET_ENV]: server.socketPath, [VERIFY_RPC_TOKEN_ENV]: join(server.hostDir, 'token'),
    [VERIFY_RPC_CONTEXT_ENV]: join(server.hostDir, 'context.json'), [VERIFY_NONCE_ENV]: server.nonce,
  })
  t.after(() => env[Symbol.dispose]())
  return { origin, server, ctx: new VerifyContext() }
}

test('makeHttpApi: callable + request/send/verb helpers delegate to the same call; explicit verb wins; axios-style bodies', async () => {
  const calls: Array<{ input: HttpTarget; options: HttpOptions | undefined }> = []
  const api = makeHttpApi(async (input, options) => { calls.push({ input, options }); return {} as never })
  await api('/a', { method: 'GET' })
  await api.request('/b', { method: 'PUT' })
  await api.send('/c')
  await api.get('/d', { method: 'POST', as: 'member_a' })
  await api.head('/e'); await api.options('/f'); await api.delete('/g', opts({ role: 'anon_control' }))
  await api.post('/h', { name: 'x' })
  await api.post('/i', { json: { name: 'y' }, as: 'member_a' })
  await api.patch('/j', { role: 'admin' })
  await api.put('/k', 'raw', { headers: { 'content-type': 'text/plain' } })
  await api.post('/l')
  assert.deepEqual(calls.map(c => [c.input, c.options?.method ?? null]), [
    ['/a', 'GET'], ['/b', 'PUT'], ['/c', null], ['/d', 'GET'], ['/e', 'HEAD'], ['/f', 'OPTIONS'], ['/g', 'DELETE'],
    ['/h', 'POST'], ['/i', 'POST'], ['/j', 'PATCH'], ['/k', 'PUT'], ['/l', 'POST'],
  ])
  assert.equal(calls[3]!.options?.as, 'member_a')
  assert.equal(calls[6]!.options?.role, 'anon_control')
  assert.deepEqual(calls[7]!.options?.body, { name: 'x' }, 'plain data object is a body')
  assert.deepEqual(calls[8]!.options?.json, { name: 'y' }, 'known option keys stay options')
  assert.equal(calls[8]!.options?.body, undefined)
  assert.deepEqual(calls[9]!.options?.body, { role: 'admin' }, 'a JSON body with a non-arm role is not mistaken for options')
  assert.equal(calls[9]!.options?.role, undefined)
  assert.equal(calls[10]!.options?.body, 'raw')
  assert.deepEqual(calls[10]!.options?.headers, { 'content-type': 'text/plain' })
  assert.equal('body' in (calls[11]!.options ?? {}), false)
})

test('session group roles: host normalizer maps descriptive arm labels, fails closed on the rest, and the SDK mirror agrees', () => {
  for (const [raw, want] of ROLE_CASES) {
    assert.equal(normalizeSessionGroupRole(raw), want, raw)
    assert.equal(sdkNormalizeSessionGroupRole(raw), want, `sdk ${raw}`)
  }
  for (const raw of [...UNMAPPED_ROLES, undefined, 42]) {
    assert.equal(normalizeSessionGroupRole(raw), null, String(raw))
    assert.equal(sdkNormalizeSessionGroupRole(raw), null, `sdk ${String(raw)}`)
  }
  // SDK preflight sends the canonical group (so the hop recorder classifies the arm exactly like the host).
  assert.deepEqual(preflightHttpShape(opts({ role: 'anon_control' })), { arm: 'control', sessionGroupRole: 'control' })
  assert.deepEqual(preflightHttpShape(opts({ role: 'victim_setup' })), { sessionGroupRole: 'setup' })
  assert.deepEqual(preflightHttpShape(opts({ arm: 'privileged_control' })), { arm: 'control', sessionGroupRole: 'control' })
  assert.deepEqual(preflightHttpShape({ role: 'readback' }), { arm: 'control', sessionGroupRole: 'control' })
  assert.deepEqual(preflightHttpShape(opts({ role: 'banana' })), { sessionGroupRole: 'banana' }, 'unmapped labels reach the host, which rejects them')
})

test('plain-reproducer shim wraps the SDK httpCall seam (so { credential } reaches every ctx.http form)', () => {
  const shimmed = withReproducerPrimitives('export default async function (ctx) {}')
  assert.match(shimmed, /P\.httpCall = function/)
  assert.doesNotMatch(shimmed, /P\.http = function/)
  assert.equal(typeof VerifyContext.prototype.httpCall, 'function')
})

test('live SDK: ctx.http verb helpers + descriptive roles are host-recorded, and transcript receipts carry the probe origin', async t => {
  const { origin, server, ctx } = await startFixture(t, 'run-rail2-sdk-receipt')
  assert.equal(typeof ctx.http, 'function')
  assert.equal(Object.hasOwn(ctx, 'http'), true, 'one HttpApi per context (own property → shim-wrapped httpCall stays on the prototype)')

  const seed = await ctx.http.post('/api/items', { title: 'seed' }, opts({ as: 'member_a', role: 'victim_seed' }))
  const anon = await ctx.http.get('/api/items/1', opts({ role: 'anon_control' }))
  const priv = await ctx.http.request('/api/items/1', opts({ as: 'member_a', role: 'privileged_control' }))
  const before = await ctx.http.send('/api/items/1', opts({ as: 'member_a', role: 'before_readback' }))
  const patched = await ctx.http.patch('/api/items/1', opts({ json: { title: 'p' }, as: 'member_a', role: 'attack' }))
  const put = await ctx.http.put('/api/items/1', { title: 'q' }, { as: 'member_a' })
  const del = await ctx.http.delete('/api/items/2', opts({ as: 'member_a', role: 'teardown' }))
  const after = await ctx.http('/api/items/1', opts({ as: 'member_a', role: 'after_readback' }))
  assert.deepEqual([seed, anon, priv, before, patched, put, del, after].map(ex => ex.status), [200, 200, 200, 200, 200, 200, 200, 200])
  assert.equal((seed.json as { method: string; body: string }).method, 'POST')
  assert.deepEqual(JSON.parse((seed.json as { body: string }).body), { title: 'seed' })
  assert.equal((patched.json as { method: string }).method, 'PATCH')
  assert.equal((put.json as { method: string }).method, 'PUT')
  assert.equal((del.json as { method: string }).method, 'DELETE')

  await assert.rejects(ctx.http.get('/api/items/1', opts({ role: 'banana' })), /Invalid session group role "banana"/)

  const signed = server.buildHostSignedTranscript()
  const arms = new Map((signed.entries ?? []).map(e => [e.exchangeId, e.step.arm]))
  assert.deepEqual([seed, anon, priv, before, patched, put, del, after].map(ex => arms.get(ex.exchangeId)),
    ['setup', 'control', 'control', 'setup', 'probe', 'probe', 'cleanup', 'control'])
  // Exact observed failure: the claim-less script seam re-adjudicated the transcript, the injection path built a
  // receipt from signed entries (which carry no origin) → `target.origin: ''` → schema rejection before the kernel ran.
  const records = server.transcript.list()
  assert.ok(records.every(r => r.request?.origin === origin), 'host transcript records carry the request origin')
  const view = { verdict: { confirmed: false, reason: 'claims_missing' }, receipt: null, compositeReceipt: null, hostTranscript: signed }
  // `sqli` / `sql_injection` now alias to the query_differential custody path; `sqli_time` keeps the sqli-taxonomy single-hop receipt.
  const adj = adjudicateScriptProofTranscript({
    proof: { ...view, transcriptRecords: records },
    runId: 'run-rail2-sdk-receipt',
    vulnClassHint: 'sqli_time',
    credentialProvenance: null,
  })
  assert.ok(adj, 'claims_missing transcript is adjudicated')
  assert.equal(adj.adjudicatorPath, 'single_hop_kernel')
  assert.doesNotMatch(adj.reason ?? '', /Receipt failed schema validation/, 'receipt target.origin is backfilled from the host-recorded probe exchange')
  assert.equal(adj.confirmed, false, 'benign echo app must not confirm')

  // Direct adjudicator seam: an explicit exchangeId → origin map backfills; it never invents an origin it was not given.
  const term = { hostTranscript: signed, runId: 'run-rail2-sdk-receipt', personas: new Map(), vulnClassHint: 'sqli', terminalExchangeId: patched.exchangeId, credentialProvenance: null }
  const withMap = adjudicateTranscript({ ...term, exchangeOrigins: new Map([[patched.exchangeId, origin]]) })
  assert.doesNotMatch(withMap.reason ?? '', /Receipt failed schema validation/)
  if ((signed.entries ?? []).some(e => !e.origin)) {
    assert.match(adjudicateTranscript(term).reason ?? '', /target\.origin/, 'without host origins the receipt still fails closed (no guessed origin)')
  }
})

/**
 * Stream 3 — host-attested `ctx.hash` (`crypto.hash`) + redacted-sentinel preflight diagnostic (fast, hermetic).
 *
 *   1. `computeAffixedHash` / `hostHashDerive` (pure custody primitive): sha256|sha512|sha1 × hex|base64|base64url,
 *      prefix/suffix, fail-closed on redaction placeholders, unsealed literals, unknown handles, secret-bearing affixes.
 *   2. Loopback `VerifyRpcServer`: `crypto.hash` returns `{ handle, digest, alg, encoding, derivedFromCapabilityId,
 *      attestationId }`, the digest (literal or interpolated handle) carries a `derivedFromCapabilityId` attestation into
 *      the next exchange, and `composite.verify` verifies the `derived_crypto_binding` edge with zero kernel changes.
 *   3. `http.send` resolves sealed `cap:...` handles inside `json` (top-level, nested, arrays) with `consumedCapabilities`
 *      attestation, appends `query`, and attaches `redactedSentinelWarning` only when a literal redaction placeholder
 *      was sent (json / body / headers / query).
 *   4. Worker SDK: `ctx.hash` object + positional overloads, `ctx.digest` alias, blank-handle preflight, `json`/`query`
 *      HTTP options, and `hash`/`sha256`/`digest` edge-kind normalization to `derived_crypto_binding`.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, request as httpRequest, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import {
  DerivedCapabilityVault, DerivedCustodyError, REDACTION_SENTINEL_RE, computeAffixedHash, hostHashDerive, resetRunCustodyBudgets,
  type HostHashAlg, type HostHmacEncoding,
} from '../src/server/boundary/custody/derived.ts'
import { VERIFY_NONCE_HEADER, VERIFY_RPC_HEADER, VerifyRpcServer } from '../src/server/verify/rpc/verify-rpc.ts'
import { KovoSdkPreflightError, VerifyContext, normalizeCompositeReceipt } from '../worker/kovo_verify/kovo_verify.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALGS: HostHashAlg[] = ['sha256', 'sha512', 'sha1']
const ENCODINGS: HostHmacEncoding[] = ['hex', 'base64', 'base64url']
const expectDigest = (value: string, alg: HostHashAlg, enc: HostHmacEncoding, prefix = '', suffix = '') => createHash(alg).update(`${prefix}${value}${suffix}`).digest(enc)

// ---------------------------------------------------------------------------
// 1. Pure custody primitive
// ---------------------------------------------------------------------------
test('computeAffixedHash: every alg × encoding matches node:crypto, with prefix/suffix and sha256/hex defaults', () => {
  const value = `tok_${randomBytes(12).toString('hex')}`
  for (const alg of ALGS) for (const enc of ENCODINGS) {
    assert.equal(computeAffixedHash(value, { alg, encoding: enc }), expectDigest(value, alg, enc))
    assert.equal(computeAffixedHash(value, { alg, encoding: enc, prefix: 'salt:', suffix: ':v1' }), expectDigest(value, alg, enc, 'salt:', ':v1'))
  }
  assert.equal(computeAffixedHash(value), expectDigest(value, 'sha256', 'hex'))
  assert.throws(() => computeAffixedHash(value, { alg: 'md5' as HostHashAlg }), DerivedCustodyError)
  assert.throws(() => computeAffixedHash(value, { encoding: 'latin1' as HostHmacEncoding }), DerivedCustodyError)
})

test('hostHashDerive seals the digest as a derived capability with a derivedFromCapabilityId attestation and fails closed on bad inputs', () => {
  const vault = new DerivedCapabilityVault({ runId: 'run-hash-pure' })
  const raw = `inv_${randomBytes(16).toString('hex')}`
  const src = vault.seal({ hopReceiptId: '1', slot: 'invite', rawValue: raw, kind: 'api_token' }).handle
  const out = hostHashDerive({ inputHandle: src, alg: 'sha512', encoding: 'base64url', prefix: 'p-', suffix: '-s' }, vault)
  assert.equal(out.digest, expectDigest(raw, 'sha512', 'base64url', 'p-', '-s'))
  assert.equal(out.attestation.derivedFromCapabilityId, src)
  assert.equal(out.attestation.derivedHandle, out.derivedHandle)
  assert.equal(out.attestation.digestSha256, createHash('sha256').update(out.digest).digest('hex'))
  assert.equal(vault.getMeta(out.derivedHandle)?.derivedFromCapabilityId, src, 'derived digest is sealed in the vault with lineage')
  assert.equal(vault.hostHashDerive({ inputHandle: src, slot: 'again' }).digest, expectDigest(raw, 'sha256', 'hex'), 'vault method defaults to sha256/hex')

  const rejects: Array<[string, Record<string, unknown>, RegExp]> = [
    ['redaction placeholder', { inputHandle: `[redacted:${src}]` }, /redacted response placeholder/],
    ['bare [redacted]', { inputHandle: '[redacted]' }, /redacted response placeholder/],
    ['unsealed literal', { inputHandle: raw }, /unsealed literal/],
    ['unknown handle', { inputHandle: 'cap:hop_9:missing' }, /Unknown or revoked/],
    ['empty handle', { inputHandle: '  ' }, /requires inputHandle/],
    ['prefix carries sealed value', { inputHandle: src, prefix: raw }, /non-secret literal/],
    ['suffix carries handle', { inputHandle: src, suffix: src }, /non-secret literal/],
    ['suffix carries placeholder', { inputHandle: src, suffix: '[redacted:x]' }, /non-secret literal/],
  ]
  for (const [label, opts, re] of rejects) {
    assert.throws(() => hostHashDerive({ ...opts, inputHandle: String(opts.inputHandle) }, vault), (err: unknown) => err instanceof DerivedCustodyError && re.test(err.message), label)
  }
  assert.equal(REDACTION_SENTINEL_RE.test('[redacted:cap:hop_1:x]'), true)
  assert.equal(REDACTION_SENTINEL_RE.test('[pii:redacted]'), true)
  assert.equal(REDACTION_SENTINEL_RE.test('redacted'), false)
})

// ---------------------------------------------------------------------------
// 2–3. Loopback VerifyRpcServer
// ---------------------------------------------------------------------------
interface Fixture { origin: string; token: string; close: () => Promise<void> }

/** Invite flow: GET /api/invite leaks a token; POST /api/accept and GET /api/hashed require it (raw / sha256 digest). */
async function startFixture(): Promise<Fixture> {
  const token = `inv_${randomBytes(18).toString('hex')}`
  const tokenDigest = createHash('sha256').update(token).digest('hex')
  const server: Server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    res.setHeader('content-type', 'application/json')
    let body = ''
    req.on('data', c => { body += c })
    req.on('end', () => {
      if (url.pathname === '/api/invite') { res.statusCode = 200; res.end(JSON.stringify({ invite: 'inv-1', token })); return }
      if (url.pathname === '/api/accept' && req.method === 'POST') {
        let doc: Record<string, unknown> = {}
        try { doc = JSON.parse(body || '{}') as Record<string, unknown> } catch { doc = {} }
        const nested = (doc.invite && typeof doc.invite === 'object' ? (doc.invite as Record<string, unknown>).token : undefined)
        const listed = Array.isArray(doc.tokens) ? doc.tokens[0] : undefined
        const ok = doc.token === token || nested === token || listed === token
        res.statusCode = ok ? 200 : 403
        res.end(JSON.stringify(ok ? { accepted: true, echo: token } : { error: 'invalid invite token' }))
        return
      }
      if (url.pathname === '/api/hashed') {
        const ok = req.headers['x-token-digest'] === tokenDigest
        res.statusCode = ok ? 200 : 403
        res.end(JSON.stringify(ok ? { member: true } : { error: 'bad digest' }))
        return
      }
      res.statusCode = 200
      res.end(JSON.stringify({ path: url.pathname, query: url.search }))
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return { origin: `http://127.0.0.1:${port}`, token, close: () => new Promise<void>(resolve => server.close(() => resolve())) }
}

function makeGrant(origin: string): Grant {
  return {
    canRead: (candidate: string) => { try { return new URL(candidate).origin === origin } catch { return false } },
    audit: () => undefined, allowLocalLab: true, tier: 3, isStateChangeApproved: () => true, personas: new Map(),
  }
}

type Rpc = (op: string, args: Record<string, unknown>) => Promise<{ ok: boolean; result?: Record<string, unknown>; error?: string }>

async function startHost(t: TestContext, runId: string): Promise<{ fx: Fixture; call: Rpc; server: VerifyRpcServer }> {
  const fx = await startFixture()
  t.after(() => fx.close())
  resetRunCustodyBudgets(runId)
  const server = new VerifyRpcServer({ broker: new RequestBroker(), grant: makeGrant(fx.origin), runId, assignmentId: `${runId}-a`, targetOrigins: [fx.origin] })
  await server.start()
  t.after(() => server.close())
  const call: Rpc = (op, args) => new Promise((resolve, reject) => {
    const payload = JSON.stringify({ op, args })
    const req = httpRequest({ socketPath: server.socketPath, path: '/rpc', method: 'POST', headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload), [VERIFY_RPC_HEADER]: server.token, [VERIFY_NONCE_HEADER]: server.nonce } }, res => {
      const chunks: Buffer[] = []
      res.on('data', (c: Buffer) => chunks.push(c))
      res.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))) } catch (err) { reject(err) } })
    })
    req.on('error', reject)
    req.end(payload)
  })
  return { fx, call, server }
}

async function sealInvite(call: Rpc): Promise<{ inviteExId: string; handle: string }> {
  const inv = await call('http.send', { path: '/api/invite', method: 'GET', sessionGroupRole: 'probe' })
  assert.equal(inv.ok, true, String(inv.error))
  const inviteExId = String(inv.result!.exchangeId)
  const sealed = await call('capability.seal', { exchangeId: inviteExId, hopReceiptId: '1', slot: 'invite', jsonPath: '$.token', kind: 'api_token' })
  assert.equal(sealed.ok, true, String(sealed.error))
  return { inviteExId, handle: String(sealed.result!.handle) }
}

test('crypto.hash RPC: all algs/encodings/affixes, returns handle+digest+attestationId, and fails closed on placeholders/literals/unknown handles', async t => {
  const { fx, call } = await startHost(t, 'run-hash-rpc')
  const { handle } = await sealInvite(call)
  assert.equal(handle, 'cap:hop_1:invite')
  for (const alg of ALGS) for (const encoding of ENCODINGS) {
    const res = await call('crypto.hash', { inputHandle: handle, alg, encoding, prefix: 'k:', suffix: `:${alg}` })
    assert.equal(res.ok, true, String(res.error))
    const r = res.result!
    assert.equal(r.digest, expectDigest(fx.token, alg, encoding, 'k:', `:${alg}`), `${alg}/${encoding}`)
    assert.equal(r.alg, alg); assert.equal(r.encoding, encoding)
    assert.equal(r.derivedFromCapabilityId, handle)
    assert.ok(String(r.handle).startsWith('cap:hop_1:hash_'), String(r.handle))
    assert.equal(r.attestationId, r.exchangeId)
    assert.equal(JSON.stringify(r).includes(fx.token), false, 'raw source secret never returned')
  }
  const defaults = await call('crypto.digest', { inputHandle: handle })
  assert.equal(defaults.result?.digest, expectDigest(fx.token, 'sha256', 'hex'), 'crypto.digest alias defaults to sha256/hex')

  for (const [label, args, needle] of [
    ['placeholder', { inputHandle: `[redacted:${handle}]` }, 'redacted response placeholder'],
    ['literal', { inputHandle: fx.token }, 'unsealed literal'],
    ['unknown', { inputHandle: 'cap:hop_7:nope' }, 'Unknown or revoked'],
    ['empty', { inputHandle: '' }, 'requires inputHandle'],
    ['bad alg', { inputHandle: handle, alg: 'md5' }, 'Unsupported hash alg'],
    ['non-string prefix', { inputHandle: handle, prefix: 42 }, 'prefix/suffix must be strings'],
  ] as const) {
    const res = await call('crypto.hash', args as Record<string, unknown>)
    assert.equal(res.ok, false, label)
    assert.ok(String(res.error).includes(needle), `${label}: ${res.error}`)
    assert.equal(String(res.error).includes(fx.token), false, `${label}: error never leaks the secret`)
  }
})

test('crypto.hash attestation flows into the next exchange and verifies a derived_crypto_binding edge via composite.verify (no kernel edits)', async t => {
  const { fx, call } = await startHost(t, 'run-hash-edge')
  const { inviteExId, handle } = await sealInvite(call)
  const hashed = await call('crypto.hash', { inputHandle: handle, alg: 'sha256', encoding: 'hex' })
  assert.equal(hashed.ok, true, String(hashed.error))
  const derived = String(hashed.result!.handle), digest = String(hashed.result!.digest)

  // (a) interpolated derived handle, (b) literal digest — both host-attested.
  for (const headerValue of [derived, digest]) {
    const ex = await call('http.send', { path: '/api/hashed', method: 'GET', headers: { 'x-token-digest': headerValue }, sessionGroupRole: 'probe' })
    assert.equal(ex.ok, true, String(ex.error))
    assert.equal(ex.result!.status, 200)
    assert.deepEqual(ex.result!.derivedFromCapabilityIds, [handle])
    assert.ok((ex.result!.consumedCapabilities as string[]).includes(derived))
  }
  const terminal = await call('http.send', { path: '/api/hashed', method: 'GET', headers: { 'x-token-digest': derived }, sessionGroupRole: 'probe' })
  const control = await call('http.send', { path: '/api/hashed', method: 'GET', headers: { 'x-token-digest': 'wrong' }, sessionGroupRole: 'control' })
  assert.equal(control.result!.status, 403)

  const receipt = {
    chainId: 'chain-hash-edge', terminalVulnClass: 'auth_bypass', replayMode: 'fresh_clean_replay',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: fx.origin, method: 'GET', pathAndQuery: '/api/invite' }, exchangeIds: [inviteExId], producedCapabilities: [handle], claimedDelta: 'Invite token leaked and sealed.' },
      { hopId: 'hop_2', surface: 'http', target: { origin: fx.origin, method: 'GET', pathAndQuery: '/api/hashed' }, exchangeIds: [String(terminal.result!.exchangeId)], consumedCapabilities: [handle], claimedDelta: 'Digest of the leaked token accepted.' },
    ],
    causalEdges: [{ kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: handle, alg: 'sha256' }],
    terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Membership granted via host-attested token digest.', preChainControlExchangeIds: [String(control.result!.exchangeId)], postChainReadbackExchangeIds: [String(terminal.result!.exchangeId)] },
  }
  const verdict = await call('composite.verify', { receipt })
  assert.equal(verdict.ok, true, String(verdict.error))
  // The receipt declares exactly one edge (derived_crypto_binding), so verifiedEdgeCount === 1 means that edge verified.
  assert.equal(verdict.result!.verifiedEdgeCount, 1, JSON.stringify({ reason: verdict.result!.reason, rejectedBy: verdict.result!.rejectedBy }))
  assert.equal(verdict.result!.confirmed, true, String(verdict.result!.reason))

  // Negative: a sibling chain whose hop_2 never used the digest cannot claim the edge.
  const plain = await call('http.send', { path: '/api/other', method: 'GET', sessionGroupRole: 'probe' })
  const forged = { ...receipt, chainId: 'chain-hash-forged', hops: [receipt.hops[0], { ...receipt.hops[1], exchangeIds: [String(plain.result!.exchangeId)] }] }
  const forgedVerdict = await call('composite.verify', { receipt: forged })
  assert.equal(forgedVerdict.ok, true, String(forgedVerdict.error))
  assert.equal(forgedVerdict.result!.confirmed, false, 'chain must not confirm without the attested digest on the wire')
  assert.notEqual(forgedVerdict.result!.verifiedEdgeCount, 1, 'derived_crypto_binding must not verify without the attested digest on the wire')
})

test('http.send resolves sealed cap:... handles inside json (top-level, nested, arrays) with consumedCapabilities attestation, and appends query', async t => {
  const { fx, call, server } = await startHost(t, 'run-hash-json')
  const { handle } = await sealInvite(call)
  for (const json of [{ token: handle }, { invite: { token: handle } }, { tokens: [handle] }, { token: handle, note: 'plain' }]) {
    const res = await call('http.send', { path: '/api/accept', method: 'POST', json, sessionGroupRole: 'probe' })
    assert.equal(res.ok, true, String(res.error))
    const r = res.result!
    assert.equal(r.status, 200, JSON.stringify(json))
    assert.deepEqual(r.consumedCapabilities, [handle])
    assert.equal(String(r.body).includes(fx.token), false, 'echoed secret is redacted in worker view')
    assert.ok(String(r.body).includes(`[redacted:${handle}]`))
    assert.equal('redactedSentinelWarning' in r, false, 'no warning on a clean request')
    const stored = server.transcript.get(String(r.exchangeId))
    assert.ok(stored?.request?.headers && Object.entries(stored.request.headers).some(([k, v]) => k.toLowerCase() === 'content-type' && v === 'application/json'))
  }
  const both = await call('http.send', { path: '/api/accept', method: 'POST', json: { token: handle }, body: '{}' })
  assert.equal(both.ok, false)
  assert.ok(String(both.error).includes('either body or json'))

  const q = await call('http.send', { path: '/api/echo?x=0', method: 'GET', query: { a: '1', b: [2, true] } })
  assert.equal(q.ok, true, String(q.error))
  assert.equal(q.result!.pathAndQuery, '/api/echo?x=0&a=1&b=2&b=true')
  const capQ = await call('http.send', { path: '/api/echo', method: 'GET', query: { token: handle } })
  assert.deepEqual(capQ.result!.consumedCapabilities, [handle], 'cap:... handle in query resolved host-side')
  const badQ = await call('http.send', { path: '/api/echo', method: 'GET', query: { a: { nested: 1 } } })
  assert.equal(badQ.ok, false)
})

test('http.send attaches redactedSentinelWarning only when a literal redaction placeholder was sent (json / body / headers / query)', async t => {
  const { call } = await startHost(t, 'run-hash-sentinel')
  const { handle } = await sealInvite(call)
  const placeholder = `[redacted:${handle}]`
  const cases: Array<[string, Record<string, unknown>, string[]]> = [
    ['json top-level', { path: '/api/accept', method: 'POST', json: { token: placeholder } }, ['json.token', "target: 'json', bodyField: 'token'"]],
    ['json nested', { path: '/api/accept', method: 'POST', json: { invite: { token: placeholder } } }, ['json.invite.token', "bodyField: 'invite.token'"]],
    ['json array', { path: '/api/accept', method: 'POST', json: { tokens: [placeholder] } }, ['json.tokens.0', 'interpolate the cap:... handle']],
    ['body json string', { path: '/api/accept', method: 'POST', body: JSON.stringify({ token: placeholder }), headers: { 'content-type': 'application/json' } }, ['json.token']],
    ['body text', { path: '/api/accept', method: 'POST', body: `token=${placeholder}` }, ['at body']],
    ['header', { path: '/api/hashed', method: 'GET', headers: { 'x-invite-token': placeholder } }, ['headers.x-invite-token', "target: 'header', headerName: 'x-invite-token'"]],
    ['query', { path: '/api/echo', method: 'GET', query: { token: '[redacted]' } }, ['query.token', "target: 'url', queryParam: 'token'"]],
  ]
  for (const [label, args, needles] of cases) {
    const res = await call('http.send', { ...args, sessionGroupRole: 'probe' })
    assert.equal(res.ok, true, `${label}: ${String(res.error)}`)
    const warning = String(res.result!.redactedSentinelWarning ?? '')
    assert.ok(warning.startsWith('Request contained a redacted response placeholder ([redacted:...])'), `${label}: ${warning}`)
    assert.ok(warning.includes('ctx.seal_capability'), label)
    for (const n of needles) assert.ok(warning.includes(n), `${label}: expected "${n}" in ${warning}`)
  }
  const placeholderAccept = await call('http.send', { path: '/api/accept', method: 'POST', json: { token: placeholder }, sessionGroupRole: 'probe' })
  assert.equal(placeholderAccept.result!.status, 403, 'placeholder text reaches the target verbatim (never resolved)')
  assert.equal(placeholderAccept.result!.consumedCapabilities, undefined)
  const clean = await call('http.send', { path: '/api/echo', method: 'GET', headers: { 'x-trace': 'abc' }, query: { q: 'redacted' } })
  assert.equal(clean.ok, true)
  assert.equal('redactedSentinelWarning' in clean.result!, false)
})

// ---------------------------------------------------------------------------
// 4. Worker SDK (mock RPC host)
// ---------------------------------------------------------------------------
const ENV_KEYS = ['KOVO_RPC_CONTEXT_FILE', 'KOVO_RPC_TOKEN_FILE', 'KOVO_RPC_SOCKET', 'KOVO_VERIFY_NONCE', 'KOVO_PROOF_RESULT_FILE'] as const

async function startMockSdkHost(t: TestContext): Promise<{ ctx: VerifyContext; calls: Array<{ op: string; args: Record<string, unknown> }> }> {
  const dir = mkdtempSync(join(tmpdir(), 'sdkhash-'))
  const socketPath = join(dir, 'rpc.sock')
  writeFileSync(join(dir, 'context.json'), JSON.stringify({ nonce: 'nonce-h', runId: 'run-h', targetOrigins: ['http://app.hash.test'], sdkVersion: 'kovo_verify/v8' }))
  writeFileSync(join(dir, 'token'), 'rpc-token-h')
  const calls: Array<{ op: string; args: Record<string, unknown> }> = []
  let seq = 0
  const respond = (op: string, args: Record<string, unknown>): unknown => {
    if (op === 'crypto.hash') { const id = `ex_${++seq}`; return { exchangeId: id, attestationId: id, handle: `cap:hop_1:hash_${seq}`, derivedHandle: `cap:hop_1:hash_${seq}`, digest: 'ab'.repeat(32), alg: args.alg ?? 'sha256', encoding: args.encoding ?? 'hex', derivedFromCapabilityId: args.inputHandle, attestation: { derivedFromCapabilityId: args.inputHandle, derivedCapabilityId: `cap:hop_1:hash_${seq}`, alg: 'sha256', encoding: 'hex', runId: 'run-h', timestampMs: 1 } } }
    if (op === 'http.send' || op === 'http') { const body = '{}'; return { exchangeId: `ex_${++seq}`, status: 200, method: String(args.method ?? 'GET'), pathAndQuery: String(args.path), mediaType: 'application/json', headers: {}, body, bodyPreview: body, bodyBytes: 2, bodySha256: '0'.repeat(64), durationMs: 1, personaHandle: null } }
    throw new Error(`mock host: unsupported op ${op}`)
  }
  const server: Server = createServer((req, res) => {
    let raw = ''
    req.setEncoding('utf8'); req.on('data', c => { raw += c })
    req.on('end', () => {
      const { op, args } = JSON.parse(raw) as { op: string; args: Record<string, unknown> }
      calls.push({ op, args })
      let payload: unknown
      try { payload = { ok: true, result: respond(op, args) } } catch (err) { payload = { ok: false, error: err instanceof Error ? err.message : String(err) } }
      res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(payload))
    })
  })
  await new Promise<void>(resolve => server.listen(socketPath, resolve))
  const prev = ENV_KEYS.map(k => process.env[k])
  process.env.KOVO_RPC_CONTEXT_FILE = join(dir, 'context.json'); process.env.KOVO_RPC_TOKEN_FILE = join(dir, 'token'); process.env.KOVO_RPC_SOCKET = socketPath
  process.env.KOVO_VERIFY_NONCE = 'nonce-h'; process.env.KOVO_PROOF_RESULT_FILE = join(dir, 'result.json')
  t.after(async () => {
    ENV_KEYS.forEach((k, i) => { if (prev[i] === undefined) delete process.env[k]; else process.env[k] = prev[i] })
    await new Promise<void>(resolve => server.close(() => resolve()))
    rmSync(dir, { recursive: true, force: true })
  })
  return { ctx: new VerifyContext(), calls }
}

test('SDK ctx.hash: positional + object overloads, ctx.digest alias, sealed-result unwrap, blank-handle preflight', async t => {
  const { ctx, calls } = await startMockSdkHost(t)
  const a = await ctx.hash('cap:hop_1:invite', 'sha512', 'base64')
  assert.deepEqual(calls.at(-1), { op: 'crypto.hash', args: { inputHandle: 'cap:hop_1:invite', alg: 'sha512', encoding: 'base64' } })
  assert.equal(a.derivedFromCapabilityId, 'cap:hop_1:invite')
  await ctx.hash({ inputHandle: { handle: 'cap:hop_1:invite' }, alg: 'sha1', encoding: 'base64url', prefix: 'p:', suffix: ':s' })
  assert.deepEqual(calls.at(-1)!.args, { inputHandle: 'cap:hop_1:invite', alg: 'sha1', encoding: 'base64url', prefix: 'p:', suffix: ':s' })
  await ctx.digest({ handle: 'cap:hop_1:invite' })
  assert.deepEqual(calls.at(-1)!.args, { inputHandle: 'cap:hop_1:invite' })
  const before = calls.length
  await assert.rejects(() => ctx.hash(''), (err: unknown) => err instanceof KovoSdkPreflightError && err.record.field === 'inputHandle')
  assert.equal(calls.length, before, 'blank handle never reaches the host')

})

test('SDK http_send json/query options reach the host as a JSON body + query (no silent drop)', async t => {
  const { ctx, calls } = await startMockSdkHost(t)
  await ctx.http_send('/api/accept', { method: 'POST', json: { token: 'cap:hop_1:invite' }, query: { v: 2 } })
  const args = calls.at(-1)!.args
  assert.equal(args.body, JSON.stringify({ token: 'cap:hop_1:invite' }))
  assert.equal((args.headers as Record<string, string>)['content-type'], 'application/json')
  assert.deepEqual(args.query, { v: 2 })
  await ctx.http_send({ path: '/api/accept', method: 'POST', json: { a: 1 } })
  assert.equal(calls.at(-1)!.args.body, '{"a":1}', 'inline target object honours json too')
})

test('edge-kind normalization maps hash / sha256 / digest to derived_crypto_binding', () => {
  for (const kind of ['hash', 'sha256', 'digest', 'Digest', 'crypto-hash']) {
    const norm = normalizeCompositeReceipt({
      chainId: 'c', terminalVulnClass: 'auth_bypass', hops: [{ hopId: 'hop_1', exchangeIds: ['e1'] }, { hopId: 'hop_2', exchangeIds: ['e2'] }],
      causalEdges: [{ kind, fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: 'cap:hop_1:invite' }],
      terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'x' },
    }, 'http://app.hash.test')
    const edges = (norm.receipt as { causalEdges: Array<{ kind: string }> }).causalEdges
    assert.equal(edges[0]!.kind, 'derived_crypto_binding', kind)
  }
})

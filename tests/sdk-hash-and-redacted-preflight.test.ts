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
 *   5. Argument-alias normalization for `ctx.hmac_sign` / `crypto.hmacSign` (handle / payload / alg aliases, exact string
 *      bytes vs JSON auto-stringify) and `ctx.hash` / `ctx.digest` / `crypto.hash` / `crypto.digest` (handle / alg aliases),
 *      plus missing-handle diagnostics that list the expected key shape AND the keys actually received (SDK + raw RPC).
 */
import assert from 'node:assert/strict'
import { createHash, createHmac, randomBytes } from 'node:crypto'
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
  assert.equal(hostHashDerive({ inputHandle: src, slot: 'again' }, vault).digest, expectDigest(raw, 'sha256', 'hex'), 'defaults to sha256/hex')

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
      if (url.pathname === '/api/hmac-check') {
        const alg = String(req.headers['x-alg'] ?? 'sha256'), signed = Buffer.from(String(req.headers['x-payload-b64'] ?? ''), 'base64url').toString('utf8')
        const ok = req.headers['x-sig'] === createHmac(alg, token).update(signed).digest('hex')
        res.statusCode = ok ? 200 : 403
        res.end(JSON.stringify(ok ? { verified: true } : { error: 'bad signature' }))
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
  // Loopback fixture: lift the default per-origin token bucket so the many sequential RPC hops here
  // are not paced by the production rate limiter (pacing is not under test in this file).
  return {
    canRead: (candidate: string) => { try { return new URL(candidate).origin === origin } catch { return false } },
    audit: () => undefined, allowLocalLab: true, tier: 3, isStateChangeApproved: () => true, personas: new Map(), maxRpsPerOrigin: 200,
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
    if (op === 'crypto.hmacSign') { const id = `ex_${++seq}`, h = `cap:hop_1:hmac_${seq}`; return { exchangeId: id, handle: h, derivedHandle: h, attestation: { derivedFromCapabilityId: args.secretHandle, derivedCapabilityId: h, alg: args.alg ?? 'sha256', encoding: args.encoding ?? 'hex', payloadDigest: createHash('sha256').update(String(args.payload)).digest('hex'), runId: 'run-h', timestampMs: 1 } } }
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

// ---------------------------------------------------------------------------
// 5. Argument-alias normalization + missing-handle diagnostics (SDK + raw RPC)
// ---------------------------------------------------------------------------
const KEY = 'cap:hop_1:signing_key'
const isPreflight = (op: string, field: string, needles: string[]) => (err: unknown) => {
  assert.ok(err instanceof KovoSdkPreflightError, String(err))
  assert.equal(err.record.code, 'empty_secret_handle'); assert.equal(err.record.op, op); assert.equal(err.record.field, field)
  for (const n of needles) assert.ok(err.message.includes(n), `expected "${n}" in ${err.message}`)
  return true
}

test('SDK ctx.hmac_sign: every secret-handle alias (incl. sealed { handle } objects) resolves to secretHandle', async t => {
  const { ctx, calls } = await startMockSdkHost(t)
  const sealed = { handle: KEY, meta: {}, exchangeId: 'ex_seal', sealExchangeId: 'ex_seal2', scrubbedPreview: '' }
  const forms: Array<[string, Record<string, unknown>]> = [
    ['secretHandle', { secretHandle: KEY }], ['secretHandle object', { secretHandle: sealed }], ['handle', { handle: KEY }],
    ['handle object', { handle: { handle: KEY } }], ['capability', { capability: KEY }], ['capability object', { capability: { handle: KEY } }],
    ['capability sealed result', { capability: sealed }], ['keyHandle', { keyHandle: KEY }], ['secret', { secret: KEY }], ['key', { key: KEY }],
    ['padded string', { capability: `  ${KEY}  ` }],
  ]
  for (const [label, form] of forms) {
    const out = await ctx.hmac_sign({ ...form, payload: 'p' })
    assert.deepEqual(calls.at(-1), { op: 'crypto.hmacSign', args: { secretHandle: KEY, payload: 'p' } }, label)
    assert.equal(out.attestation.derivedFromCapabilityId, KEY, label)
  }
  await ctx.hmac_sign({ secretHandle: KEY, handle: 'cap:hop_1:other', capability: 'cap:hop_1:third', payload: 'p' })
  assert.equal(calls.at(-1)!.args.secretHandle, KEY, 'secretHandle wins over later aliases')
  await ctx.hmac_sign({ keyHandle: 'cap:hop_1:kh', secret: 'cap:hop_1:s', key: 'cap:hop_1:k', payload: 'p' })
  assert.equal(calls.at(-1)!.args.secretHandle, 'cap:hop_1:kh', 'keyHandle wins over secret/key')
  // Positional forms are unchanged.
  await ctx.hmac_sign(KEY, 'p', 'sha512', 'base64')
  assert.deepEqual(calls.at(-1)!.args, { secretHandle: KEY, payload: 'p', alg: 'sha512', encoding: 'base64' })
  await ctx.hmacSign(sealed as unknown as Record<string, unknown>, { a: 1 })
  assert.deepEqual(calls.at(-1)!.args, { secretHandle: KEY, payload: '{"a":1}' })
})

test('SDK ctx.hmac_sign: payload aliases keep exact string bytes, objects JSON.stringify deterministically, alg aliases map to alg', async t => {
  const { ctx, calls } = await startMockSdkHost(t)
  const raw = '{ "b" : 2,\n  "a":1 }  ', empty = ''
  for (const key of ['payload', 'data', 'body', 'message', 'input']) {
    await ctx.hmac_sign({ capability: KEY, [key]: raw })
    assert.equal(calls.at(-1)!.args.payload, raw, `${key}: string bytes preserved exactly`)
    await ctx.hmac_sign({ capability: { handle: KEY }, [key]: { b: 2, a: 1 } })
    assert.equal(calls.at(-1)!.args.payload, '{"b":2,"a":1}', `${key}: object auto-stringified (insertion order)`)
    await ctx.hmac_sign({ handle: KEY, [key]: [1, 'x'] })
    assert.equal(calls.at(-1)!.args.payload, '[1,"x"]', `${key}: array auto-stringified`)
  }
  await ctx.hmac_sign({ secretHandle: KEY, payload: empty, data: 'ignored' })
  assert.equal(calls.at(-1)!.args.payload, '', 'empty string payload is a valid payload and wins over later aliases')
  await ctx.hmac_sign({ secretHandle: KEY, data: 'd', body: 'b', message: 'm', input: 'i' })
  assert.equal(calls.at(-1)!.args.payload, 'd', 'data wins over body/message/input')
  await ctx.hmac_sign({ secretHandle: KEY, body: 'b', message: 'm', input: 'i' })
  assert.equal(calls.at(-1)!.args.payload, 'b')
  await ctx.hmac_sign({ secretHandle: KEY, message: 'm', input: 'i' })
  assert.equal(calls.at(-1)!.args.payload, 'm')

  for (const [form, alg] of [[{ algorithm: 'sha512' }, 'sha512'], [{ hash: 'sha384' }, 'sha384'], [{ alg: 'sha256', algorithm: 'sha512', hash: 'sha384' }, 'sha256'], [{ algorithm: 'sha512', hash: 'sha384' }, 'sha512']] as const) {
    await ctx.hmac_sign({ keyHandle: KEY, data: 'p', encoding: 'base64url', ...form })
    assert.deepEqual(calls.at(-1)!.args, { secretHandle: KEY, payload: 'p', alg, encoding: 'base64url' }, JSON.stringify(form))
  }
  await ctx.hmac_sign({ secret: KEY, message: 'p' })
  assert.deepEqual(calls.at(-1)!.args, { secretHandle: KEY, payload: 'p' }, 'no alg/encoding sent when none given (host defaults)')
})

test('SDK ctx.hmac_sign / ctx.hash: missing handle after alias normalization fails fast with expected shape + received keys', async t => {
  const { ctx, calls } = await startMockSdkHost(t)
  const before = calls.length
  await assert.rejects(() => ctx.hmac_sign({ capabilty: KEY, data: 'p', algorithm: 'sha256' }), isPreflight('hmac_sign', 'secretHandle', [
    'secretHandle is empty', 'secretHandle: cap.handle', 'payload: bodyStr', "alg: 'sha256'", "encoding: 'hex'", 'received keys: [capabilty, data, algorithm]',
  ]))
  await assert.rejects(() => ctx.hmac_sign({ capability: '   ', payload: 'p' }), isPreflight('hmac_sign', 'secretHandle', ['received keys: [capability, payload]']))
  await assert.rejects(() => ctx.hmac_sign({ handle: { handle: '' }, payload: 'p' }), isPreflight('hmac_sign', 'secretHandle', ['received keys: [handle, payload]']))
  await assert.rejects(() => ctx.hmac_sign(''), isPreflight('hmac_sign', 'secretHandle', ['secretHandle: cap.handle', 'received keys: [none]']))
  await assert.rejects(() => ctx.hash({ input_handle: KEY, algorithm: 'sha1' }), isPreflight('hash', 'inputHandle', [
    'inputHandle is empty', 'inputHandle: cap.handle', "alg: 'sha256'", "encoding: 'hex'", 'received keys: [input_handle, algorithm]',
  ]))
  await assert.rejects(() => ctx.digest({ capability: { handle: ' ' } }), isPreflight('hash', 'inputHandle', ['received keys: [capability]']))
  await assert.rejects(() => ctx.hash('  '), isPreflight('hash', 'inputHandle', ['inputHandle: cap.handle', 'received keys: [none]']))
  assert.equal(calls.length, before, 'no rejected call reaches the host')
})

test('SDK ctx.hash / ctx.digest: every input-handle alias (incl. { handle } objects) and algorithm alias', async t => {
  const { ctx, calls } = await startMockSdkHost(t)
  const src = 'cap:hop_1:invite'
  const forms: Array<Record<string, unknown>> = [
    { inputHandle: src }, { handle: src }, { handle: { handle: src } }, { capability: src }, { capability: { handle: src } },
    { secretHandle: src }, { secretHandle: { handle: src } }, { sourceHandle: src }, { sourceHandle: { handle: src } },
  ]
  for (const form of forms) for (const fn of [ctx.hash.bind(ctx), ctx.digest.bind(ctx)]) {
    await fn({ ...form, algorithm: 'sha512', encoding: 'base64' })
    assert.deepEqual(calls.at(-1), { op: 'crypto.hash', args: { inputHandle: src, alg: 'sha512', encoding: 'base64' } }, JSON.stringify(form))
    await fn(form)
    assert.deepEqual(calls.at(-1)!.args, { inputHandle: src }, `${JSON.stringify(form)}: host defaults when no alg`)
  }
  await ctx.hash({ inputHandle: src, handle: 'cap:hop_1:b', capability: 'cap:hop_1:c', secretHandle: 'cap:hop_1:d', sourceHandle: 'cap:hop_1:e' })
  assert.equal(calls.at(-1)!.args.inputHandle, src, 'inputHandle wins')
  await ctx.hash({ capability: 'cap:hop_1:c', secretHandle: 'cap:hop_1:d', sourceHandle: 'cap:hop_1:e' })
  assert.equal(calls.at(-1)!.args.inputHandle, 'cap:hop_1:c', 'capability wins over secretHandle/sourceHandle')
  await ctx.hash({ handle: src, alg: 'sha1', algorithm: 'sha512' })
  assert.equal(calls.at(-1)!.args.alg, 'sha1', 'alg wins over algorithm')
  await ctx.hash({ handle: src, prefix: 'p:', suffix: ':s', slot: 'h1' })
  assert.deepEqual(calls.at(-1)!.args, { inputHandle: src, prefix: 'p:', suffix: ':s', slot: 'h1' }, 'affix/slot options still forwarded')
  // Result-shaped objects (sealed / prior hash results carrying exchangeId) are unwrapped whole; positional alg still applies.
  const prior = await ctx.hash(src)
  await ctx.hash(prior, 'sha512')
  assert.deepEqual(calls.at(-1)!.args, { inputHandle: prior.handle, alg: 'sha512' })
  await ctx.digest({ handle: src, meta: {}, exchangeId: 'ex_seal', sealExchangeId: 'ex_s2', scrubbedPreview: '' }, 'sha1', 'hex')
  assert.deepEqual(calls.at(-1)!.args, { inputHandle: src, alg: 'sha1', encoding: 'hex' })
})

async function sealSigningKey(call: Rpc): Promise<string> {
  const inv = await call('http.send', { path: '/api/invite', method: 'GET', sessionGroupRole: 'probe' })
  const sealed = await call('capability.seal', { exchangeId: String(inv.result!.exchangeId), hopReceiptId: '1', slot: 'signing_key', jsonPath: '$.token', kind: 'hmac_key' })
  assert.equal(sealed.ok, true, String(sealed.error))
  return String(sealed.result!.handle)
}

test('crypto.hmacSign RPC: every secret-handle alias (incl. { handle } objects) signs with the sealed key; payload/alg aliases verified on the wire', async t => {
  const { fx, call } = await startHost(t, 'run-hmac-alias-rpc')
  const key = await sealSigningKey(call)
  const sha256 = (v: string) => createHash('sha256').update(v).digest('hex')
  for (const form of [
    { secretHandle: key }, { secretHandle: { handle: key } }, { handle: key }, { handle: { handle: key } }, { capability: key },
    { capability: { handle: key } }, { keyHandle: key }, { secret: key }, { key }, { secret_handle: key }, { capability: `  ${key} ` },
  ] as Array<Record<string, unknown>>) {
    const res = await call('crypto.hmacSign', { ...form, payload: 'p' })
    assert.equal(res.ok, true, `${JSON.stringify(form)}: ${res.error}`)
    const att = res.result!.attestation as Record<string, unknown>
    assert.equal(att.derivedFromCapabilityId, key, JSON.stringify(form))
    assert.equal(att.payloadDigest, sha256('p'))
    assert.equal(JSON.stringify(res.result).includes(fx.token), false, 'raw key never returned')
  }
  const raw = '{ "b" : 2,\n  "a":1 }  '
  for (const key2 of ['payload', 'data', 'body', 'message', 'input']) {
    const str = await call('crypto.hmacSign', { capability: key, [key2]: raw })
    assert.equal((str.result!.attestation as Record<string, unknown>).payloadDigest, sha256(raw), `${key2}: exact string bytes`)
    const obj = await call('crypto.hmacSign', { capability: { handle: key }, [key2]: { b: 2, a: 1 } })
    assert.equal((obj.result!.attestation as Record<string, unknown>).payloadDigest, sha256('{"b":2,"a":1}'), `${key2}: object auto-stringified`)
  }
  const empty = await call('crypto.hmacSign', { secretHandle: key, payload: '' })
  assert.equal(empty.ok, true, 'empty string is a valid payload')
  // End-to-end: the derived signature interpolated on the wire matches HMAC(key, exact payload bytes) under the aliased alg.
  for (const [algForm, alg, signed, payloadForm] of [
    [{ algorithm: 'sha512' }, 'sha512', '{"b":2,"a":1}', { data: { b: 2, a: 1 } }],
    [{ hash: 'sha384' }, 'sha384', raw, { body: raw }],
    [{ alg: 'sha256', algorithm: 'sha512' }, 'sha256', raw, { message: raw }],
  ] as const) {
    const sig = await call('crypto.hmacSign', { capability: { handle: key }, ...payloadForm, ...algForm })
    assert.equal(sig.ok, true, String(sig.error))
    assert.equal((sig.result!.attestation as Record<string, unknown>).alg, alg)
    const wire = await call('http.send', { path: '/api/hmac-check', method: 'GET', headers: { 'x-sig': String(sig.result!.handle), 'x-alg': alg, 'x-payload-b64': Buffer.from(signed).toString('base64url') }, sessionGroupRole: 'probe' })
    assert.equal(wire.result!.status, 200, `${alg}: wire signature over exact payload bytes`)
  }
})

test('crypto.hmacSign RPC (literalKey path): payload + alg aliases yield the exact HMAC; literalKey rules and missing-handle diagnostics preserved', async t => {
  const { call } = await startHost(t, 'run-hmac-alias-literal')
  const literalKey = 'public-literal-key-123', mac = (alg: string, v: string) => createHmac(alg, literalKey).update(v).digest('hex')
  const raw = ' {"z":1,  "a":[2]}\t'
  for (const k of ['payload', 'data', 'body', 'message', 'input']) {
    const s1 = await call('crypto.hmacSign', { literalKey, [k]: raw })
    assert.equal(s1.result?.signature, mac('sha256', raw), `${k}: exact string bytes`)
    const s2 = await call('crypto.hmacSign', { literalKey, [k]: { z: 1, a: [2] }, algorithm: 'sha512' })
    assert.equal(s2.result?.signature, mac('sha512', '{"z":1,"a":[2]}'), `${k}: object auto-stringified + algorithm alias`)
  }
  assert.equal((await call('crypto.hmacSign', { literalKey, data: 'x', hash: 'sha384' })).result?.signature, mac('sha384', 'x'), 'hash alias')
  assert.equal((await call('crypto.hmacSign', { literalKey, payload: 'p', data: 'd' })).result?.signature, mac('sha256', 'p'), 'payload wins over data')

  const fails: Array<[string, Record<string, unknown>, string[]]> = [
    ['missing handle', { capabilty: 'cap:hop_1:x', data: 'p', algorithm: 'sha256' }, ['requires secretHandle', 'secretHandle: cap.handle', 'payload: bodyStr', "alg: 'sha256'", "encoding: 'hex'", 'received keys: [capabilty, data, algorithm]']],
    ['empty args', {}, ['requires secretHandle', 'received keys: [none]']],
    ['blank alias', { capability: '  ', payload: 'p' }, ['requires secretHandle', 'received keys: [capability, payload]']],
    ['empty { handle }', { handle: { handle: '' }, payload: 'p' }, ['requires secretHandle', 'received keys: [handle, payload]']],
    ['alias + literalKey', { capability: 'cap:hop_1:x', literalKey, payload: 'p' }, ['either secretHandle or literalKey']],
    ['missing payload', { literalKey }, ['requires a string payload', 'received keys: [literalKey]']],
    ['null payload', { literalKey, payload: null }, ['requires a string payload']],
    ['numeric payload', { literalKey, payload: 123 }, ['requires a string payload']],
    ['unknown handle', { capability: { handle: 'cap:hop_9:nope' }, data: 'p' }, ['Unknown or revoked']],
    ['placeholder handle', { handle: '[redacted:cap:hop_1:x]', data: 'p' }, []],
  ]
  for (const [label, args, needles] of fails) {
    const res = await call('crypto.hmacSign', args)
    assert.equal(res.ok, false, label)
    for (const n of needles) assert.ok(String(res.error).includes(n), `${label}: expected "${n}" in ${res.error}`)
  }
})

test('crypto.hash / crypto.digest RPC: every input-handle alias (incl. { handle } objects) + algorithm alias; missing-handle diagnostics', async t => {
  const { fx, call } = await startHost(t, 'run-hash-alias-rpc')
  const { handle } = await sealInvite(call)
  for (const op of ['crypto.hash', 'crypto.digest']) for (const form of [
    { inputHandle: handle }, { inputHandle: { handle } }, { handle }, { handle: { handle } }, { capability: handle },
    { capability: { handle } }, { secretHandle: handle }, { sourceHandle: handle }, { sourceHandle: { handle } },
  ] as Array<Record<string, unknown>>) {
    const res = await call(op, { ...form, algorithm: 'sha512', encoding: 'base64' })
    assert.equal(res.ok, true, `${op} ${JSON.stringify(form)}: ${res.error}`)
    assert.equal(res.result!.digest, expectDigest(fx.token, 'sha512', 'base64'), `${op} ${JSON.stringify(form)}`)
    assert.equal(res.result!.derivedFromCapabilityId, handle)
  }
  const pri = await call('crypto.hash', { inputHandle: handle, capability: 'cap:hop_9:nope', alg: 'sha1', algorithm: 'sha512' })
  assert.equal(pri.result?.digest, expectDigest(fx.token, 'sha1', 'hex'), 'inputHandle and alg win over later aliases')
  for (const [label, op, args, needles] of [
    ['missing', 'crypto.hash', { input_handle: handle, algorithm: 'sha1' }, ['requires inputHandle', 'inputHandle: cap.handle', "alg: 'sha256'", "encoding: 'hex'", 'received keys: [input_handle, algorithm]']],
    ['digest empty', 'crypto.digest', {}, ['requires inputHandle', 'received keys: [none]']],
    ['blank { handle }', 'crypto.hash', { capability: { handle: ' ' } }, ['requires inputHandle', 'received keys: [capability]']],
    ['placeholder alias', 'crypto.hash', { capability: `[redacted:${handle}]` }, ['redacted response placeholder']],
    ['literal alias', 'crypto.hash', { sourceHandle: fx.token }, ['unsealed literal']],
  ] as const) {
    const res = await call(op, args as Record<string, unknown>)
    assert.equal(res.ok, false, label)
    for (const n of needles) assert.ok(String(res.error).includes(n), `${label}: expected "${n}" in ${res.error}`)
    assert.equal(String(res.error).includes(fx.token), false, `${label}: error never leaks the secret`)
  }
})

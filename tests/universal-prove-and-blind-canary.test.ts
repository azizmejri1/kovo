/**
 * Universal `ctx.prove.*` + blind `CanaryVault` + `ctx.promoteCapability` over real loopback HTTP.
 *
 * Every confirming case has a clean twin that must reject (0 FP). Seam counters E6-E11:
 *   E6 rpc.canary_vault.wire_substitutions, E7 rpc.canary_vault.plane2_redactions, E8 rpc.universal_prove.calls,
 *   E9 rpc.universal_prove.receipts_minted, E10 finding_sink.universal_prove_confirmed, E11 rpc.promote_capability.arms_bound.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import {
  createCanaryVault,
  mintCanaryRef,
  type CanaryVault,
} from '../src/server/verify/rpc/canary-vault.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
  type VerifyBrowserDriver,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type RpcReply = { ok: boolean; result?: Record<string, unknown>; error?: string }

const ALICE_BASIC = `Basic ${Buffer.from('alice:wonderland-7f3a').toString('base64')}`
const BOB_TOKEN = 'tok-bob-5d1e9a77c2'
const DAVE_TOKEN = 'tok-dave-0b4c6e81f3'
const CAROL_TOKEN = 'tok-carol-91aa2f6b0d'
const ERIN_COOKIE = 'sid=erin-c9e1f04a7b'
const LEAKED_TOKEN = 'leak-4f0c2d9e8b7a6153'
const PRIVATE: Record<string, { email: string; account: string }> = {
  alice: { email: 'alice.private@corp.test', account: 'acct-alice-7f3a9c' },
  bob: { email: 'bob.private@corp.test', account: 'acct-bob-11d0e4' },
  dave: { email: 'dave.private@corp.test', account: 'acct-dave-82ab5f' },
  erin: { email: 'erin.private@corp.test', account: 'acct-erin-c3d9a0' },
  leaked: { email: 'svc.private@corp.test', account: 'acct-svc-6e2f71' },
}

const seen: { echoQueries: string[] } = { echoQueries: [] }
const revokedTokens = new Set<string>()
const coupons = { vuln: 0, clean: 0 }

function json(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
) {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(body))
}
function whoAmI(req: IncomingMessage, opts: { allowRevoked: boolean }): string | null {
  const auth = req.headers.authorization ?? ''
  if (auth === ALICE_BASIC) return 'alice'
  if ((req.headers.cookie ?? '').includes(ERIN_COOKIE)) return 'erin'
  const tok = auth.startsWith('Bearer ') ? auth.slice(7) : ''
  if (!opts.allowRevoked && revokedTokens.has(tok)) return null
  return tok === BOB_TOKEN
    ? 'bob'
    : tok === DAVE_TOKEN
      ? 'dave'
      : tok === LEAKED_TOKEN
        ? 'leaked'
        : tok === CAROL_TOKEN
          ? 'carol'
          : null
}
const corsHeaders = (req: IncomingMessage): Record<string, string> =>
  req.headers.origin
    ? {
        'access-control-allow-origin': req.headers.origin,
        'access-control-allow-credentials': 'true',
      }
    : {}

async function route(req: IncomingMessage, res: ServerResponse, raw: string): Promise<void> {
  const url = new URL(req.url ?? '/', 'http://loopback')
  const p = url.pathname
  if (p === '/echo') {
    const v = url.searchParams.get('v') ?? ''
    seen.echoQueries.push(v)
    return json(res, 200, { echoed: v, half1: v.slice(0, 20), half2: v.slice(20) }, { 'x-echo': v })
  }
  if (p === '/api/cors/me' || p === '/api/cookie/me') {
    const who = whoAmI(req, { allowRevoked: true })
    if (!who) return json(res, 401, { error: 'unauthorized' }, corsHeaders(req))
    return json(res, 200, { profile: PRIVATE[who] }, corsHeaders(req))
  }
  if (p === '/api/public/stats')
    return json(res, 200, { stats: { visitors: 'public-counter-4421' } }, corsHeaders(req))
  if (p === '/go') {
    res.writeHead(302, { location: url.searchParams.get('next') ?? '/' }).end()
    return
  }
  if (p === '/go-safe') {
    const next = url.searchParams.get('next') ?? '/'
    const safe = next.startsWith('/') && !next.startsWith('//') ? next : '/home'
    res.writeHead(302, { location: safe }).end()
    return
  }
  if (p === '/api/v1/me' || p === '/api/v2/me') {
    const who = whoAmI(req, { allowRevoked: p === '/api/v1/me' })
    if (!who) return json(res, 401, { error: 'unauthorized' })
    return json(res, 200, { profile: PRIVATE[who] })
  }
  if (p === '/api/v1/logout' || p === '/api/v2/logout') {
    const auth = req.headers.authorization ?? ''
    if (auth.startsWith('Bearer ')) revokedTokens.add(auth.slice(7))
    return json(res, 200, { loggedOut: true })
  }
  if (p === '/api/debug/session')
    return json(res, 200, { session: { token: LEAKED_TOKEN, kind: 'service' } })
  const coupon = /^\/api\/(vuln|clean)\/coupon(\/redeem|\/reset)?$/.exec(p)
  if (coupon && whoAmI(req, { allowRevoked: false }) === 'carol') {
    const key = coupon[1] as 'vuln' | 'clean'
    if (coupon[2] === '/reset') return ((coupons[key] = 0), json(res, 200, { reset: true }))
    if (!coupon[2]) return json(res, 200, { coupon: { redemptions: coupons[key] } })
    if (key === 'clean') {
      if (coupons.clean >= 1) return json(res, 409, { error: 'already_redeemed' })
      coupons.clean += 1
      return json(res, 200, { redeemed: true })
    }
    if (coupons.vuln >= 1) return json(res, 409, { error: 'already_redeemed' })
    await new Promise(r => setTimeout(r, 40)) // check-then-act gap (the race window under test)
    coupons.vuln += 1
    return json(res, 200, { redeemed: true })
  }
  return json(res, 404, { error: 'not_found' })
}

const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += c))
  req.on('end', () => void route(req, res, raw))
})
let origin = ''
const sinkCalls: ConfirmedOutcome[] = []
const sink: FindingSink = {
  confirm: outcome => (
    sinkCalls.push(outcome),
    { findingId: `f-${sinkCalls.length}`, created: true }
  ),
  adoptPersisted: () => undefined,
  get confirmedPersisted() {
    return sinkCalls.length
  },
}

function persona(
  handle: string,
  authKind: ResolvedPersona['authKind'],
  secret: string,
  headerName: string | null = null,
): ResolvedPersona {
  return {
    id: `p-${handle}`,
    handle,
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind,
    headerName,
    secret,
    canaryMarkers: [],
  }
}
function grantFor(): Grant {
  return {
    canRead: o => {
      try {
        return new URL(o).origin === origin
      } catch {
        return o === origin
      }
    },
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 500,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: new Map([
      ['alice', persona('alice', 'header', ALICE_BASIC, 'Authorization')],
      ['bob', persona('bob', 'bearer', BOB_TOKEN)],
      ['dave', persona('dave', 'bearer', DAVE_TOKEN)],
      ['carol', persona('carol', 'bearer', CAROL_TOKEN)],
      ['erin', persona('erin', 'cookie', ERIN_COOKIE)],
    ]),
    secrets: [],
  }
}

let rpc: VerifyRpcServer
async function startRpc(extra: { browser?: VerifyBrowserDriver } = {}): Promise<VerifyRpcServer> {
  const s = new VerifyRpcServer({
    broker: new RequestBroker(),
    grant: grantFor(),
    runId: `run-universal-prove-${Math.random().toString(16).slice(2)}`,
    assignmentId: 'a-universal-prove',
    targetOrigins: [origin],
    findingSink: sink,
    ...extra,
  })
  await s.start()
  return s
}
function call(s: VerifyRpcServer, op: string, args: Record<string, unknown>): Promise<RpcReply> {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({ op, args })
    const req = httpRequest(
      {
        socketPath: s.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          [VERIFY_RPC_HEADER]: s.token,
          [VERIFY_NONCE_HEADER]: s.nonce,
        },
      },
      res => {
        let data = ''
        res.on('data', c => (data += c))
        res.on('end', () => resolve(JSON.parse(data) as RpcReply))
      },
    )
    req.on('error', reject)
    req.end(body)
  })
}
const vaultOf = (s: VerifyRpcServer): CanaryVault =>
  (s as unknown as { canaryVault: CanaryVault }).canaryVault
const secretOf = (v: CanaryVault, ref: string): string =>
  [...v.entries.values()].find(e => e.ref === ref)!.secret

before(async () => {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  rpc = await startRpc()
})
after(async () => {
  await rpc.close()
  await new Promise<void>(r => server.close(() => r()))
})

test('canary vault refuses an empty HMAC key or fresh-state id', () => {
  assert.throws(() => createCanaryVault({ hmacKey: '', freshStateId: 'n1' }), /non-empty HMAC key/)
  assert.throws(
    () => createCanaryVault({ hmacKey: '   ', freshStateId: 'n1' }),
    /non-empty HMAC key/,
  )
  assert.throws(() => createCanaryVault({ hmacKey: 'k', freshStateId: '' }), /freshStateId/)
  const a = createCanaryVault({ hmacKey: 'k', freshStateId: 'attempt-1' })
  const b = createCanaryVault({ hmacKey: 'k', freshStateId: 'attempt-2' })
  const bind = { persona: 'bob', arm: 'probe', round: 1 }
  assert.notEqual(mintCanaryRef(a, bind), mintCanaryRef(b, bind), 'fresh state ids never collide')
})

test('blind canary: the wire gets the plaintext, Plane-2 only ever sees the opaque handle (split echo too)', async () => {
  const vault = vaultOf(rpc)
  const ref = mintCanaryRef(vault, { persona: 'anonymous', arm: 'probe', round: 0 })
  const secret = secretOf(vault, ref)
  const core = secret.slice(3)
  const res = await call(rpc, 'http.send', { method: 'GET', path: `/echo?v=${ref}` })
  assert.equal(res.ok, true, res.error ?? '')
  assert.equal(
    seen.echoQueries.at(-1),
    secret,
    'host substituted the plaintext canary on the outbound wire',
  )
  const plane2 = JSON.stringify(res.result)
  assert.equal(plane2.includes(secret), false, 'plaintext canary never crosses back into Plane-2')
  for (let i = 0; i + 8 <= core.length; i++) {
    assert.equal(
      plane2.includes(core.slice(i, i + 8)),
      false,
      `no laundered canary fragment at ${i}`,
    )
  }
  assert.ok(plane2.includes(ref), 'Plane-2 sees the opaque handle in place of the echoed secret')
  const counters = rpc.getSeamCounters()
  assert.ok(counters['rpc.canary_vault.wire_substitutions']! > 0)
  assert.ok(counters['rpc.canary_vault.plane2_redactions']! > 0)
})

test('blind canary: cross-persona, cross-round and unknown handles are refused before any traffic', async () => {
  const vault = vaultOf(rpc)
  const bobRef = mintCanaryRef(vault, { persona: 'bob', arm: 'probe', round: 0 })
  const before = seen.echoQueries.length
  const crossPersona = await call(rpc, 'http.send', {
    method: 'GET',
    path: `/echo?v=${bobRef}`,
    persona: 'dave',
  })
  assert.equal(crossPersona.ok, false)
  assert.match(crossPersona.error ?? '', /canary_ref_binding_mismatch/)
  const roundOne = mintCanaryRef(vault, { persona: 'anonymous', arm: 'probe', round: 7 })
  const crossRound = await call(rpc, 'http.send', { method: 'GET', path: `/echo?v=${roundOne}` })
  assert.match(crossRound.error ?? '', /canary_ref_binding_mismatch/)
  const unknown = await call(rpc, 'http.send', {
    method: 'GET',
    path: '/echo?v={{kovo_canary:0123456789abcdef01234567}}',
  })
  assert.match(unknown.error ?? '', /canary_ref_unknown/)
  assert.equal(seen.echoQueries.length, before, 'no refused canary request reached the target')
})

test('prove.headerContract: credentialed CORS read (ambient Basic auth) confirms twice and persists through FindingSink', async () => {
  const res = await call(rpc, 'prove.headerContract', {
    mode: 'cors_credentialed_read',
    path: '/api/cors/me',
    persona: 'alice',
  })
  assert.equal(res.ok, true, res.error ?? '')
  assert.equal(res.result?.confirmed, true, String(res.result?.rejectedBy))
  assert.equal(res.result?.oracle, 'header_contract')
  const rounds = res.result?.rounds as Array<{ confirmed: boolean; canaryRef: string }>
  assert.equal(rounds.length, 2)
  assert.notEqual(
    rounds[0]!.canaryRef,
    rounds[1]!.canaryRef,
    'each round mints a fresh blind canary',
  )
  assert.equal(
    JSON.stringify(res.result).includes('canary.kovo.invalid'),
    false,
    'no plaintext canary origin in Plane-2',
  )
  assert.equal(sinkCalls.at(-1)?.vulnClass, 'cors_misconfiguration')
  assert.ok(res.result?.findingId)
  const replay = await call(rpc, 'http.send', {
    method: 'GET',
    path: `/echo?v=${rounds[0]!.canaryRef}`,
    persona: 'alice',
  })
  assert.match(
    replay.error ?? '',
    /canary_ref_binding_mismatch/,
    'a closed round canary never expands again',
  )
})

test('prove.headerContract: SameSite cookie-only CORS without a Chromium witness and a public endpoint are 0 FP', async () => {
  const cookieOnly = await call(rpc, 'prove.headerContract', {
    mode: 'cors_credentialed_read',
    path: '/api/cookie/me',
    persona: 'erin',
  })
  assert.equal(cookieOnly.result?.confirmed, false)
  assert.equal(cookieOnly.result?.rejectedBy, 'cors_browser_witness_missing')
  const pub = await call(rpc, 'prove.headerContract', {
    mode: 'cors_credentialed_read',
    path: '/api/public/stats',
    persona: 'alice',
  })
  assert.equal(pub.result?.confirmed, false)
  assert.equal(pub.result?.rejectedBy, 'cors_no_private_leaf_beyond_anonymous_control')
})

test('prove.headerContract: cookie-only CORS confirms with an isolated Chromium cross-origin read; a blocked read rejects', async () => {
  const mkDriver = (crossOriginRead: boolean): VerifyBrowserDriver => ({
    open: async () => ({ status: 200, url: origin, html: '' }),
    crossOriginRead: async req => {
      const r = await fetch(req.targetUrl, {
        headers: { cookie: ERIN_COOKIE, origin: req.canaryOrigin },
      })
      return {
        engine: 'chromium',
        isolated: true,
        crossOriginRead,
        bodyText: crossOriginRead ? await r.text() : '',
      }
    },
  })
  for (const allowed of [true, false]) {
    const s = await startRpc({ browser: mkDriver(allowed) })
    try {
      const res = await call(s, 'prove.headerContract', {
        mode: 'cors_credentialed_read',
        path: '/api/cookie/me',
        persona: 'erin',
      })
      assert.equal(res.result?.confirmed, allowed, String(res.result?.rejectedBy))
      if (!allowed) assert.equal(res.result?.rejectedBy, 'cors_browser_cross_origin_read_blocked')
    } finally {
      await s.close()
    }
  }
})

test('prove.headerContract: open redirect to the blind canary confirms; same-origin-only redirect is 0 FP', async () => {
  const vuln = await call(rpc, 'prove.headerContract', {
    mode: 'open_redirect',
    path: '/go',
    param: 'next',
  })
  assert.equal(vuln.result?.confirmed, true, String(vuln.result?.rejectedBy))
  assert.equal(vuln.result?.subRule, 'open_redirect')
  const clean = await call(rpc, 'prove.headerContract', {
    mode: 'open_redirect',
    path: '/go-safe',
    param: 'next',
  })
  assert.equal(clean.result?.confirmed, false)
  assert.equal(clean.result?.rejectedBy, 'redirect_location_not_canary_origin')
})

test('transcript.get / transcript.list never hand Plane-2 a reflected CanaryVault plaintext secret', async () => {
  const s = await startRpc()
  try {
    const cors = await call(s, 'prove.headerContract', {
      mode: 'cors_credentialed_read',
      path: '/api/cors/me',
      persona: 'alice',
    })
    const redirect = await call(s, 'prove.headerContract', {
      mode: 'open_redirect',
      path: '/go',
      param: 'next',
    })
    assert.equal(cors.result?.confirmed, true, String(cors.result?.rejectedBy))
    assert.equal(redirect.result?.confirmed, true, String(redirect.result?.rejectedBy))
    const entries = [...vaultOf(s).entries.values()]
    assert.ok(entries.length >= 4, 'each prove round minted a blind canary')
    const leaks = (text: string): string[] =>
      entries.flatMap(e => [e.secret, e.core]).filter(secret => text.includes(secret))
    const exchangeIds = [cors, redirect].flatMap(r =>
      (r.result?.rounds as Array<{ exchangeIds: string[] }>).flatMap(round => round.exchangeIds),
    )
    let handles = 0
    for (const exchangeId of exchangeIds) {
      const got = await call(s, 'transcript', { action: 'get', exchangeId })
      assert.equal(got.ok, true, got.error ?? '')
      const text = JSON.stringify(got.result)
      assert.deepEqual(leaks(text), [], `transcript.get(${exchangeId}) leaked a canary secret`)
      if (text.includes('{{kovo_canary:')) handles += 1
    }
    assert.ok(handles > 0, 'reflected canaries surface as opaque handles')
    const listed = await call(s, 'transcript', { action: 'list' })
    assert.equal(listed.ok, true, listed.error ?? '')
    assert.deepEqual(
      leaks(JSON.stringify(listed.result)),
      [],
      'transcript.list leaked a canary secret',
    )
  } finally {
    await s.close()
  }
})

test('prove.revocation: post-logout reuse confirms; a revoked session refused with 401 is 0 FP', async () => {
  const vuln = await call(rpc, 'prove.revocation', {
    persona: 'bob',
    readRoute: '/api/v1/me',
    revocation: { method: 'POST', path: '/api/v1/logout' },
    revocationKind: 'logout',
    effectRoute: '/api/v2/me',
  })
  assert.equal(vuln.result?.confirmed, true, String(vuln.result?.rejectedBy))
  // A caller-labelled logout without a witnessed 401 effect never confirms (BH6-C23 kernel hardening).
  const unwitnessed = await call(rpc, 'prove.revocation', {
    persona: 'bob',
    readRoute: '/api/v1/me',
    revocation: { method: 'POST', path: '/api/v1/logout' },
    revocationKind: 'logout',
  })
  assert.equal(unwitnessed.result?.confirmed, false)
  assert.equal(unwitnessed.result?.rejectedBy, 'revocation_effect_unwitnessed')
  assert.equal(vuln.result?.oracle, 'temporal_revocation')
  const clean = await call(rpc, 'prove.revocation', {
    persona: 'dave',
    readRoute: '/api/v2/me',
    revocation: { method: 'POST', path: '/api/v2/logout' },
  })
  assert.equal(clean.result?.confirmed, false)
  assert.equal(clean.result?.rejectedBy, 'replay_denied_revocation_enforced')
})

test('prove.conservation: concurrent over-admission confirms from Plane-1 leaves; an atomic clean twin is 0 FP', async () => {
  const vuln = await call(rpc, 'prove.conservation', {
    persona: 'carol',
    readRoute: '/api/vuln/coupon',
    leafPath: 'json:$.coupon.redemptions',
    mutation: { method: 'POST', path: '/api/vuln/coupon/redeem' },
    reset: { method: 'POST', path: '/api/vuln/coupon/reset' },
    count: 3,
    // Caller-supplied numbers are ignored: the oracle reads balances only from host-recorded wire leaves.
    before: 0,
    after: 99,
  })
  assert.equal(vuln.result?.confirmed, true, String(vuln.result?.rejectedBy))
  assert.equal(vuln.result?.subRule, 'over_admission')
  const clean = await call(rpc, 'prove.conservation', {
    persona: 'carol',
    readRoute: '/api/clean/coupon',
    leafPath: 'json:$.coupon.redemptions',
    mutation: { method: 'POST', path: '/api/clean/coupon/redeem' },
    reset: { method: 'POST', path: '/api/clean/coupon/reset' },
    count: 3,
  })
  assert.equal(clean.result?.confirmed, false)
  assert.equal(clean.result?.rejectedBy, 'burst_insufficient_successes')
})

test('promoteCapability: leaked token -> promoted arm -> revocation impact; raw caller strings are refused', async () => {
  const raw = await call(rpc, 'promoteCapability', { value: LEAKED_TOKEN, target: 'bearer' })
  assert.equal(raw.ok, false)
  assert.match(raw.error ?? '', /refuses raw caller-supplied strings/)
  const unknownEx = await call(rpc, 'promoteCapability', {
    exchangeId: 'ex-not-recorded',
    leafPath: 'json:$.session.token',
  })
  assert.match(unknownEx.error ?? '', /host-witnessed/)
  const leak = await call(rpc, 'http.send', { method: 'GET', path: '/api/debug/session' })
  assert.equal(leak.ok, true, leak.error ?? '')
  const exchangeId = String(leak.result?.exchangeId)
  const ambiguous = await call(rpc, 'promoteCapability', {
    exchangeId,
    leafPath: 'json:$.session.missing',
  })
  assert.match(ambiguous.error ?? '', /exactly one string wire leaf/)
  const promoted = await call(rpc, 'promoteCapability', {
    exchangeId,
    leafPath: 'json:$.session.token',
    target: 'bearer',
  })
  assert.equal(promoted.ok, true, promoted.error ?? '')
  const arm = String(promoted.result?.arm)
  assert.equal(
    JSON.stringify(promoted.result).includes(LEAKED_TOKEN),
    false,
    'the promoted credential stays in host custody',
  )
  const proof = await call(rpc, 'prove.revocation', {
    arm,
    readRoute: '/api/v1/me',
    revocation: { method: 'POST', path: '/api/v1/logout' },
    effectRoute: '/api/v2/me',
  })
  assert.equal(proof.result?.confirmed, true, String(proof.result?.rejectedBy))
  const bogus = await call(rpc, 'prove.revocation', {
    arm: 'cap:hop_forged:promoted_9',
    readRoute: '/api/v1/me',
    revocation: { method: 'POST', path: '/api/v1/logout' },
  })
  assert.equal(bogus.ok, false)
  assert.match(bogus.error ?? '', /Unknown promoted arm/)
})

test('prove.headerContract: a sink-persisted finding cites only persisted broker exchanges and stores its hashed receipt', async () => {
  const stored = new Map<string, Parameters<Store['recordExchange']>[0]>()
  const storage: Pick<Store, 'recordExchange'> = {
    recordExchange: input => {
      const id = `bx-${stored.size + 1}`
      stored.set(id, input)
      return { id } as ReturnType<Store['recordExchange']>
    },
  }
  const run = { id: 'run-universal-persist', scopeRevision: 1 }
  const s = new VerifyRpcServer({
    broker: new RequestBroker(),
    grant: grantFor(),
    runId: run.id,
    assignmentId: 'a-universal-persist',
    targetOrigins: [origin],
    findingSink: sink,
    exchangeRecorder: {
      record: exchange =>
        recordWireExchange(storage, {
          run,
          assignmentId: 'a-universal-persist',
          exchange,
          secrets: [],
        }),
    },
  })
  await s.start()
  try {
    const before = sinkCalls.length
    const res = await call(s, 'prove.headerContract', {
      mode: 'cors_credentialed_read',
      path: '/api/cors/me',
      persona: 'alice',
    })
    assert.equal(res.result?.confirmed, true, String(res.result?.rejectedBy))
    assert.equal(sinkCalls.length, before + 1)
    const outcome = sinkCalls.at(-1)!
    const cited = [...(outcome.finding.exchangeIds ?? []), ...outcome.receipt.receipt.exchangeIds]
    assert.ok(cited.length >= 2, 'control + variant exchanges cited across both rounds')
    for (const id of cited) {
      assert.ok(stored.has(id), `exchange ${id} must resolve to a persisted broker exchange`)
    }
    const transcriptIds = (res.result?.rounds as Array<{ exchangeIds: string[] }>).flatMap(
      r => r.exchangeIds,
    )
    assert.equal(stored.size, new Set(transcriptIds).size, 'each cited exchange persists once')
    assert.ok(
      cited.every(id => !transcriptIds.includes(id)),
      'no ephemeral transcript id is cited on the persisted finding',
    )
    for (const row of stored.values()) {
      assert.equal(row.runId, run.id)
      assert.equal(row.origin, origin)
      assert.equal(row.pathAndQuery, '/api/cors/me')
    }
    const payload = outcome.artifact.payload as {
      receiptSha256: string
      receipt: { rounds: Array<{ exchangeIds: string[] }> }
      exchangeIds: string[]
    }
    assert.equal(
      createHash('sha256').update(JSON.stringify(payload.receipt)).digest('hex'),
      payload.receiptSha256,
      'artifact payload stores the exact receipt object receiptSha256 covers',
    )
    assert.equal(outcome.receipt.verification.observed, payload.receiptSha256)
    for (const id of payload.receipt.rounds.flatMap(r => r.exchangeIds)) assert.ok(stored.has(id))
    assert.deepEqual(payload.exchangeIds, outcome.finding.exchangeIds)
    assert.equal((res.result?.receipt as { sha256: string }).sha256, payload.receiptSha256)
  } finally {
    await s.close()
  }
})

test('seam edges E6-E11 all fired on the shared verification session', () => {
  const c = rpc.getSeamCounters()
  for (const name of [
    'rpc.canary_vault.wire_substitutions',
    'rpc.canary_vault.plane2_redactions',
    'rpc.universal_prove.calls',
    'rpc.universal_prove.receipts_minted',
    'finding_sink.universal_prove_confirmed',
    'rpc.promote_capability.arms_bound',
  ]) {
    assert.ok((c[name] ?? 0) > 0, `${name} must be > 0 (got ${c[name] ?? 0})`)
  }
})

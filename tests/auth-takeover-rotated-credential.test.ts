/**
 * Hermetic loopback tests for `ctx.prove.authTakeover` rotated-credential readback (`readbackCredential`).
 * Proves through the untouched `evaluateAuthStateMachineOracle` kernel:
 *   (a) Set-Cookie (200 & 302 OAuth redirect), JSON bearer, and custom headerName/headerPrefix transitions confirm
 *       with `evidence.credentialRotated === true` and zero raw credential leakage to Plane-2;
 *   (b) Clean twins (T rejects / no rotated credential / R stays 403 / empty or duplicate credential) reject at 0 FP;
 *   (c) Control-identical, already-sent persona, echoed request, prior-session, and worker-supplied credentials reject
 *       fail-closed at STRICT 0 FP.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import {
  createVerifyProveApi,
  type AuthTakeoverInput,
  type ProofHost,
} from '../worker/kovo_verify/kovo_verify.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import { VERIFY_FINDING_MODE_D_PROVE_GUIDE } from '../src/server/verify/script/plain-reproducer-shim.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type RpcReply = { ok: boolean; result?: Record<string, unknown>; error?: string }

const MALLORY_BEARER = 'tok-mallory-base-8c1f9e2b7d40a835'
const TRUDY_COOKIE = 'sess-trudy-base-3e7a9c1f5d20b648'

const elevatedCookies = new Set<string>()
const elevatedBearers = new Set<string>()
const elevatedPrefixed = new Set<string>()
const elevatedApiKeys = new Set<string>()
const seenReadbackHeaders: Array<Record<string, string | string[] | undefined>> = []
const issuedTokens: string[] = []
const CONTROL_SHARED_TOKEN = 'tok-shared-ctl-4f9e2a1c8d7b6053'
const PRIOR_SESSION_TOKEN = 'tok-prior-sess-7a2c9e5f1b8d4036'

const mintToken = (prefix: string): string => {
  const tok = `${prefix}-${randomBytes(12).toString('hex')}`
  issuedTokens.push(tok)
  return tok
}

const json = (
  res: ServerResponse,
  status: number,
  body: unknown,
  extra: Record<string, string | string[]> = {},
): void => {
  res.writeHead(status, { 'content-type': 'application/json', ...extra })
  res.end(JSON.stringify(body))
}

const cookieOf = (req: IncomingMessage, name: string): string => {
  const raw = req.headers.cookie ?? ''
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=')
    if (eq > 0 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim()
  }
  return ''
}

const isKnownAttacker = (req: IncomingMessage): boolean =>
  req.headers.authorization === `Bearer ${MALLORY_BEARER}` || cookieOf(req, 'sid') === TRUDY_COOKIE

function handleRequest(req: IncomingMessage, res: ServerResponse, raw: string): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  const path = url.pathname

  if (path === '/api/session/prior') {
    return json(res, 200, { token: PRIOR_SESSION_TOKEN })
  }

  // Protected admin readback surface (requires a rotated elevated credential; base credentials stay 403).
  if (path === '/api/admin/report') {
    seenReadbackHeaders.push({ ...req.headers })
    const sid = cookieOf(req, 'sid')
    const auth = req.headers.authorization ?? ''
    const xAuth = String(req.headers['x-auth-token'] ?? '')
    const xKey = String(req.headers['x-api-key'] ?? '')
    const allowed =
      (sid && elevatedCookies.has(sid)) ||
      (auth.startsWith('Bearer ') && elevatedBearers.has(auth.slice(7))) ||
      (xAuth.startsWith('Token ') && elevatedPrefixed.has(xAuth.slice(6))) ||
      (xKey && elevatedApiKeys.has(xKey))
    if (allowed) return json(res, 200, { report: { org: 'enterprise', secrets: 7 } })
    return isKnownAttacker(req) || sid || auth || xAuth || xKey
      ? json(res, 403, { error: 'forbidden' })
      : json(res, 401, { error: 'unauthorized' })
  }

  if (!isKnownAttacker(req)) return json(res, 401, { error: 'unauthorized' })
  const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}

  // (a1) Set-Cookie rotation (200 OK)
  if (path === '/api/vuln/rotate-cookie') {
    if (body.elevateOrg === true) {
      const next = mintToken('rot-cookie')
      elevatedCookies.add(next)
      return json(res, 200, { rotated: true }, { 'set-cookie': `sid=${next}; HttpOnly; Path=/` })
    }
    return json(res, 403, { error: 'not_eligible' })
  }

  // (a1b) 302 OAuth callback redirect issuing Set-Cookie
  if (path === '/api/vuln/oauth/callback') {
    if (url.searchParams.get('overrideRole') === 'admin') {
      const next = mintToken('rot-oauth')
      elevatedCookies.add(next)
      res.writeHead(302, {
        location: '/dashboard',
        'set-cookie': `sid=${next}; HttpOnly; Path=/`,
      })
      res.end()
      return
    }
    return json(res, 403, { error: 'oauth_denied' })
  }
  if (path === '/dashboard') return json(res, 200, { page: 'dashboard' })

  // (a2) JSON bearer token rotation
  if (path === '/api/vuln/rotate-bearer') {
    if (body.elevateOrg === true) {
      const next = mintToken('rot-bearer')
      elevatedBearers.add(next)
      return json(res, 200, { data: { accessToken: next } })
    }
    return json(res, 403, { error: 'not_eligible' })
  }

  // (a2b) Custom headerName + headerPrefix (`X-Auth-Token: Token <tok>`)
  if (path === '/api/vuln/rotate-prefixed') {
    if (body.elevateOrg === true) {
      const next = mintToken('rot-prefixed')
      elevatedPrefixed.add(next)
      return json(res, 200, { token: next })
    }
    return json(res, 403, { error: 'not_eligible' })
  }

  // (a2c) Custom bare header (`X-Api-Key: <tok>`)
  if (path === '/api/vuln/rotate-apikey') {
    if (body.elevateOrg === true) {
      const next = mintToken('rot-apikey')
      elevatedApiKeys.add(next)
      return json(res, 200, { apiKey: next })
    }
    return json(res, 403, { error: 'not_eligible' })
  }

  // (b1) Clean twin: transition rejects without minting a credential
  if (path === '/api/clean/reject-transition') {
    return json(res, 403, { error: 'forbidden' })
  }

  // (b2) Clean twin: rotates session cleanly, but rotated credential stays low-priv (403 on readback)
  if (path === '/api/clean/rotate-lowpriv') {
    if (body.elevateOrg === true) {
      const next = mintToken('rot-lowpriv')
      return json(res, 200, { rotated: true }, { 'set-cookie': `sid=${next}; HttpOnly; Path=/` })
    }
    return json(res, 403, { error: 'not_eligible' })
  }

  // (b3) Clean twin: empty / non-string / duplicate Set-Cookie
  if (path === '/api/clean/empty-token') {
    return body.elevateOrg === true
      ? json(res, 200, { data: { accessToken: '' } })
      : json(res, 403, { error: 'denied' })
  }
  if (path === '/api/clean/duplicate-cookie') {
    return body.elevateOrg === true
      ? json(
          res,
          200,
          { rotated: true },
          {
            'set-cookie': [
              `sid=${mintToken('dup-a')}; Path=/`,
              `sid=${mintToken('dup-b')}; Path=/`,
            ],
          },
        )
      : json(res, 403, { error: 'denied' })
  }

  // (c1) Already-sent base persona credential returned verbatim by T
  if (path === '/api/fp/same-persona-token') {
    if (body.elevateOrg === true) {
      elevatedBearers.add(MALLORY_BEARER)
      return json(res, 200, { data: { accessToken: MALLORY_BEARER } })
    }
    return json(res, 403, { error: 'denied' })
  }
  if (path === '/api/fp/same-persona-cookie') {
    if (body.elevateOrg === true) {
      elevatedCookies.add(TRUDY_COOKIE)
      return json(res, 200, { rotated: true }, { 'set-cookie': `sid=${TRUDY_COOKIE}; Path=/` })
    }
    return json(res, 403, { error: 'denied' })
  }

  // (c2) Control-identical credential (N already saw the same token in its response before T)
  if (path === '/api/fp/control-identical') {
    if (body.elevateOrg === true) {
      elevatedBearers.add(CONTROL_SHARED_TOKEN)
      return json(res, 200, { data: { accessToken: CONTROL_SHARED_TOKEN } })
    }
    return json(res, 403, { error: 'denied', hintToken: CONTROL_SHARED_TOKEN })
  }

  // (c3) Echoed request token (attacker passed desired token in T/N body and T sets it as Set-Cookie)
  if (path === '/api/fp/echo-cookie') {
    if (body.elevateOrg === true && typeof body.desiredSid === 'string') {
      elevatedCookies.add(body.desiredSid)
      return json(res, 200, { rotated: true }, { 'set-cookie': `sid=${body.desiredSid}; Path=/` })
    }
    return json(res, 403, { error: 'denied' })
  }

  // (c4) Prior-session credential minted on an earlier exchange before authTakeover
  if (path === '/api/fp/prior-session-token') {
    if (body.elevateOrg === true) {
      elevatedBearers.add(PRIOR_SESSION_TOKEN)
      return json(res, 200, { data: { accessToken: PRIOR_SESSION_TOKEN } })
    }
    return json(res, 403, { error: 'denied' })
  }

  return json(res, 404, { error: 'not_found' })
}

const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += c))
  req.on('end', () => handleRequest(req, res, raw))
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

function makePersonas(): Map<string, ResolvedPersona> {
  return new Map([
    [
      'mallory',
      {
        id: 'p-mallory',
        handle: 'mallory',
        roleLabel: 'member',
        originAllowlist: [origin],
        authKind: 'bearer',
        headerName: null,
        secret: MALLORY_BEARER,
        canaryMarkers: [],
      },
    ],
    [
      'trudy',
      {
        id: 'p-trudy',
        handle: 'trudy',
        roleLabel: 'member',
        originAllowlist: [origin],
        authKind: 'cookie',
        headerName: null,
        secret: `sid=${TRUDY_COOKIE}`,
        canaryMarkers: [],
      },
    ],
  ])
}

async function withRpc<T>(
  fn: (call: (op: string, args: Record<string, unknown>) => Promise<RpcReply>) => Promise<T>,
): Promise<T> {
  const grant: Grant = {
    canRead: o => o.startsWith(origin),
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 500,
    tier: 3,
    isStateChangeApproved: () => true,
    personas: makePersonas(),
    secrets: [],
  }
  const s = new VerifyRpcServer({
    broker: new RequestBroker({ transportConfig: { http2: false } }),
    grant,
    runId: `run-auth-rot-${randomBytes(4).toString('hex')}`,
    assignmentId: 'a-auth-rot',
    targetOrigins: [origin],
    findingSink: sink,
  })
  await s.start()
  const call = (op: string, args: Record<string, unknown>): Promise<RpcReply> =>
    new Promise((resolve, reject) => {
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
  try {
    return await fn(call)
  } finally {
    await s.close()
  }
}

const postTakeover = (
  path: string,
  readbackCredential: Record<string, unknown>,
  persona = 'mallory',
  extraBody: Record<string, unknown> = {},
): Record<string, unknown> => ({
  persona,
  baseline: { path: '/api/admin/report' },
  control: { method: 'POST', path, json: { step: 'verify', ...extraBody } },
  transition: { method: 'POST', path, json: { step: 'verify', ...extraBody, elevateOrg: true } },
  flawedParameter: 'elevateOrg',
  readbackCredential,
})

before(async () => {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  await new Promise<void>(r => server.close(() => r()))
})

describe('prove.authTakeover rotated-credential readback (TPs)', () => {
  test('(a1) Set-Cookie rotation (200 OK) confirms via untouched kernel with credentialRotated=true', async () => {
    await withRpc(async call => {
      const beforeSink = sinkCalls.length
      const beforeHdrs = seenReadbackHeaders.length
      const res = await call(
        'prove.authTakeover',
        postTakeover('/api/vuln/rotate-cookie', { setCookie: 'sid' }, 'mallory'),
      )
      assert.equal(res.ok, true, res.error ?? '')
      assert.equal(res.result?.confirmed, true, `${res.result?.rejectedBy}: ${res.result?.reason}`)
      assert.equal(res.result?.oracle, 'auth_state_machine')
      const receipt = res.result?.receipt as {
        rounds: Array<{ evidence: { credentialRotated: boolean; attacker: string } }>
      }
      assert.equal(receipt.rounds[0]?.evidence.credentialRotated, true)
      assert.equal(receipt.rounds[0]?.evidence.attacker, 'mallory')
      assert.equal(sinkCalls.length, beforeSink + 1)
      assert.equal(sinkCalls.at(-1)?.vulnClass, 'auth_bypass')
      // Base bearer header was dropped on R; only the rotated cookie was sent.
      const readbackHdr = seenReadbackHeaders[beforeHdrs + 1]!
      assert.equal(
        readbackHdr.authorization,
        undefined,
        'base persona Authorization is dropped on R',
      )
      assert.match(String(readbackHdr.cookie ?? ''), /^sid=rot-cookie-/)
      // Zero rotated credential leakage into Plane-2 response.
      const serialized = JSON.stringify(res.result)
      for (const tok of issuedTokens) assert.equal(serialized.includes(tok), false)
    })
  })

  test('(a1b) 302 OAuth callback Set-Cookie rotation confirms without losing Set-Cookie on redirect', async () => {
    await withRpc(async call => {
      const res = await call('prove.authTakeover', {
        persona: 'trudy',
        baseline: { path: '/api/admin/report' },
        control: { method: 'GET', path: '/api/vuln/oauth/callback?state=st-771' },
        transition: {
          method: 'GET',
          path: '/api/vuln/oauth/callback?state=st-771&overrideRole=admin',
        },
        flawedParameter: 'overrideRole',
        readbackCredential: { setCookie: 'sid' },
      })
      assert.equal(res.ok, true, res.error ?? '')
      assert.equal(res.result?.confirmed, true, `${res.result?.rejectedBy}: ${res.result?.reason}`)
      const receipt = res.result?.receipt as {
        rounds: Array<{ evidence: { credentialRotated: boolean; attacker: string } }>
      }
      assert.equal(receipt.rounds[0]?.evidence.credentialRotated, true)
      assert.equal(receipt.rounds[0]?.evidence.attacker, 'trudy')
    })
  })

  test('(a2) JSON bearer token rotation (default Authorization: Bearer) confirms via untouched kernel', async () => {
    await withRpc(async call => {
      const beforeSink = sinkCalls.length
      const res = await call(
        'prove.authTakeover',
        postTakeover('/api/vuln/rotate-bearer', { jsonPath: '$.data.accessToken' }, 'mallory'),
      )
      assert.equal(res.ok, true, res.error ?? '')
      assert.equal(res.result?.confirmed, true, `${res.result?.rejectedBy}: ${res.result?.reason}`)
      const receipt = res.result?.receipt as {
        rounds: Array<{ evidence: { credentialRotated: boolean } }>
      }
      assert.equal(receipt.rounds[0]?.evidence.credentialRotated, true)
      assert.equal(sinkCalls.length, beforeSink + 1)
      const serialized = JSON.stringify(res.result)
      for (const tok of issuedTokens) assert.equal(serialized.includes(tok), false)
    })
  })

  test('(a2b) JSON token with custom headerName + headerPrefix and bare headerName both confirm', async () => {
    await withRpc(async call => {
      const prefixed = await call(
        'prove.authTakeover',
        postTakeover(
          '/api/vuln/rotate-prefixed',
          { jsonPath: 'token', headerName: 'X-Auth-Token', headerPrefix: 'Token ' },
          'mallory',
        ),
      )
      assert.equal(prefixed.ok, true, prefixed.error ?? '')
      assert.equal(
        prefixed.result?.confirmed,
        true,
        `${prefixed.result?.rejectedBy}: ${prefixed.result?.reason}`,
      )
      const pReceipt = prefixed.result?.receipt as {
        rounds: Array<{ evidence: { credentialRotated: boolean } }>
      }
      assert.equal(pReceipt.rounds[0]?.evidence.credentialRotated, true)
    })
    await withRpc(async call => {
      const bare = await call(
        'prove.authTakeover',
        postTakeover(
          '/api/vuln/rotate-apikey',
          { jsonPath: '$.apiKey', headerName: 'X-Api-Key' },
          'mallory',
        ),
      )
      assert.equal(bare.ok, true, bare.error ?? '')
      assert.equal(
        bare.result?.confirmed,
        true,
        `${bare.result?.rejectedBy}: ${bare.result?.reason}`,
      )
      const bReceipt = bare.result?.receipt as {
        rounds: Array<{ evidence: { credentialRotated: boolean } }>
      }
      assert.equal(bReceipt.rounds[0]?.evidence.credentialRotated, true)
    })
  })
})

describe('prove.authTakeover rotated-credential clean twins (0 FP)', () => {
  test('(b1) T rejects without returning a rotated credential -> fail-closed before R', async () => {
    await withRpc(async call => {
      const beforeSink = sinkCalls.length
      const beforeHdrs = seenReadbackHeaders.length
      const res = await call(
        'prove.authTakeover',
        postTakeover('/api/clean/reject-transition', { setCookie: 'sid' }),
      )
      assert.equal(res.result?.confirmed, false)
      assert.equal(res.result?.rejectedBy, 'readback_credential_missing')
      assert.equal(
        seenReadbackHeaders.length,
        beforeHdrs + 1,
        'only baseline B hit /api/admin/report, not R',
      )
      assert.equal(sinkCalls.length, beforeSink)
    })
  })

  test('(b2) T rotates cleanly but R stays 403 -> kernel rejects readback_not_ok', async () => {
    await withRpc(async call => {
      const beforeSink = sinkCalls.length
      const res = await call(
        'prove.authTakeover',
        postTakeover('/api/clean/rotate-lowpriv', { setCookie: 'sid' }),
      )
      assert.equal(res.result?.confirmed, false)
      assert.equal(res.result?.rejectedBy, 'readback_not_ok')
      assert.equal(sinkCalls.length, beforeSink)
    })
  })

  test('(b3) empty JSON token and duplicate Set-Cookie reject fail-closed before R', async () => {
    await withRpc(async call => {
      const empty = await call(
        'prove.authTakeover',
        postTakeover('/api/clean/empty-token', { jsonPath: '$.data.accessToken' }),
      )
      assert.equal(empty.result?.confirmed, false)
      assert.equal(empty.result?.rejectedBy, 'readback_credential_missing')
    })
    await withRpc(async call => {
      const dup = await call(
        'prove.authTakeover',
        postTakeover('/api/clean/duplicate-cookie', { setCookie: 'sid' }),
      )
      assert.equal(dup.result?.confirmed, false)
      assert.equal(dup.result?.rejectedBy, 'readback_credential_ambiguous')
    })
  })
})

describe('prove.authTakeover already-sent / control-identical / invalid credentials (0 FP)', () => {
  test('(c1) returning attacker pre-existing bearer or cookie credential rejects fail-closed', async () => {
    await withRpc(async call => {
      const beforeSink = sinkCalls.length
      const bearerReuse = await call(
        'prove.authTakeover',
        postTakeover('/api/fp/same-persona-token', { jsonPath: '$.data.accessToken' }, 'mallory'),
      )
      assert.equal(bearerReuse.result?.confirmed, false)
      assert.equal(bearerReuse.result?.rejectedBy, 'readback_credential_already_seen')
      assert.equal(sinkCalls.length, beforeSink)
    })
    await withRpc(async call => {
      const beforeSink = sinkCalls.length
      const cookieReuse = await call(
        'prove.authTakeover',
        postTakeover('/api/fp/same-persona-cookie', { setCookie: 'sid' }, 'trudy'),
      )
      assert.equal(cookieReuse.result?.confirmed, false)
      assert.equal(cookieReuse.result?.rejectedBy, 'readback_credential_already_seen')
      assert.equal(sinkCalls.length, beforeSink)
    })
  })

  test('(c2) control-identical credential returned on N and T rejects fail-closed', async () => {
    await withRpc(async call => {
      const beforeSink = sinkCalls.length
      const res = await call(
        'prove.authTakeover',
        postTakeover('/api/fp/control-identical', { jsonPath: '$.data.accessToken' }),
      )
      assert.equal(res.result?.confirmed, false)
      assert.equal(res.result?.rejectedBy, 'readback_credential_already_seen')
      assert.equal(sinkCalls.length, beforeSink)
    })
  })

  test('(c3) echoed attacker-supplied request token rejects fail-closed', async () => {
    await withRpc(async call => {
      const beforeSink = sinkCalls.length
      const res = await call(
        'prove.authTakeover',
        postTakeover('/api/fp/echo-cookie', { setCookie: 'sid' }, 'mallory', {
          desiredSid: 'echo-attacker-sid-9a4e1c7b2d6f',
        }),
      )
      assert.equal(res.result?.confirmed, false)
      assert.equal(res.result?.rejectedBy, 'readback_credential_already_seen')
      assert.equal(sinkCalls.length, beforeSink)
    })
  })

  test('(c4) credential seen in an earlier session exchange rejects fail-closed', async () => {
    await withRpc(async call => {
      const beforeSink = sinkCalls.length
      const prior = await call('http', {
        method: 'GET',
        path: '/api/session/prior',
        persona: 'mallory',
      })
      assert.equal(prior.ok, true)
      const res = await call(
        'prove.authTakeover',
        postTakeover('/api/fp/prior-session-token', { jsonPath: '$.data.accessToken' }),
      )
      assert.equal(res.result?.confirmed, false)
      assert.equal(res.result?.rejectedBy, 'readback_credential_already_seen')
      assert.equal(sinkCalls.length, beforeSink)
    })
  })

  test('(c5) invalid readbackCredential shapes refuse at preflight before any request', async () => {
    await withRpc(async call => {
      const beforeHdrs = seenReadbackHeaders.length
      const badSpecs: Record<string, unknown>[] = [
        { setCookie: 'sid', value: 'forged-raw-token-123456' },
        { setCookie: 'sid', jsonPath: '$.token' },
        {},
        { jsonPath: '$.*' },
        { jsonPath: '$.token', headerName: 'X-Not-A-Kernel-Cred' },
        { setCookie: 'sid', headerName: 'Authorization' },
      ]
      for (const bad of badSpecs) {
        const res = await call('prove.authTakeover', postTakeover('/api/vuln/rotate-cookie', bad))
        assert.equal(res.result?.confirmed, false)
        assert.equal(res.result?.rejectedBy, 'auth_takeover_readback_credential_invalid')
        assert.deepEqual(res.result?.rounds, [])
      }
      assert.equal(seenReadbackHeaders.length, beforeHdrs, 'preflight refusal sends zero requests')
    })
  })
})

describe('SDK typing and Mode-D guide parity for readbackCredential', () => {
  test('createVerifyProveApi.authTakeover accepts typed AuthTakeoverInput with readbackCredential', async () => {
    const sent: Array<{ op: string; args: Record<string, unknown> }> = []
    const host: ProofHost = {
      callRpc: async (op, args) => {
        sent.push({ op, args })
        return { ok: true, confirmed: true }
      },
      recordProofClaims: () => undefined,
    }
    const input: AuthTakeoverInput = {
      persona: 'mallory',
      baseline: { path: '/api/admin/report' },
      control: { method: 'POST', path: '/api/rotate', json: {} },
      transition: { method: 'POST', path: '/api/rotate', json: { elevateOrg: true } },
      flawedParameter: 'elevateOrg',
      readbackCredential: {
        jsonPath: '$.token',
        headerName: 'X-Auth-Token',
        headerPrefix: 'Token ',
      },
    }
    const out = await createVerifyProveApi(host).authTakeover(input)
    assert.equal(out.confirmed, true)
    assert.equal(sent[0]?.op, 'prove.authTakeover')
    assert.deepEqual(sent[0]?.args.readbackCredential, input.readbackCredential)
    assert.equal(VERIFY_FINDING_MODE_D_PROVE_GUIDE.split('\n').length, 6)
    assert.ok(VERIFY_FINDING_MODE_D_PROVE_GUIDE.includes('readbackCredential'))
  })
})

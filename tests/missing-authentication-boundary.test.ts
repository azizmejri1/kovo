/**
 * `missing_authentication` (CWE-306) auth-state differential, class-level guard (<5s, loopback only).
 *
 * Covers the four compounding gaps that kept every CWE-306 `prove_access_boundary` proof from confirming: the
 * handler's label routing, the claim-layer boundary arm, the `boundaryPassed` aggregate, and the receipt builder /
 * verifier (`receipt_unbuildable`). It also pins the fail-closed rules: probe denial, anonymity, mutating method,
 * credential lifecycle, freshly minted persisted id, sibling-guard non-public premise, and publicness.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/support/missing-authentication.ts'
import {
  buildAgentScriptReceipt,
  receiptRuleFor,
  verifyReceipt,
  type ScriptProofExchange,
} from '../src/server/proof-receipt.ts'
import { evaluateClaims } from '../src/server/verify-claims.ts'
import {
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_TOKEN_NAME,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ORIGIN = 'https://app.example.invalid'
const UPLOAD = '/api/files/upload-pdf'
const SIBLING = '/api/files/presigned-post-url'

type Ex = ScriptProofExchange
let seq = 0
const ex = (o: Partial<Ex> & Pick<Ex, 'exchangeId' | 'status'>): Ex => ({
  method: 'POST',
  pathAndQuery: UPLOAD,
  origin: ORIGIN,
  personaHandle: null,
  actorRoleLabel: null,
  seq: ++seq,
  ...o,
})
const owner = (id: string, status: number, body: string, extra: Partial<Ex> = {}): Ex =>
  ex({
    exchangeId: id,
    status,
    body,
    personaHandle: 'alice',
    actorRoleLabel: 'owner (acme)',
    ambientAuth: 'bearer',
    requestHeaders: { authorization: 'Bearer tok-alice-0123456789' },
    ...extra,
  })
const anon = (id: string, status: number, body: string, extra: Partial<Ex> = {}): Ex =>
  ex({
    exchangeId: id,
    status,
    body,
    requestHeaders: { 'content-type': 'application/json' },
    ...extra,
  })
const guard = (): Ex => anon('ex-guard', 401, '{"error":"Unauthorized"}', { pathAndQuery: SIBLING })

function verdict(exchanges: Ex[], vulnClass = 'missing_authentication') {
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'Unauthenticated document upload (CWE-306)',
    exchanges,
    claims: [
      {
        kind: 'boundary',
        boundaryClass: 'auth',
        vulnClass,
        controlExchangeId: 'ex-ctl',
        probeExchangeId: 'ex-prb',
        expectControlDenied: false,
      },
    ],
  })
  assert.ok(
    built,
    'a missing_authentication boundary claim must build a ProofReceipt (never receipt_unbuildable)',
  )
  return verifyReceipt(built.receipt, built.transcript)
}

const DOC_1 = '{"id":"doc_1","type":"BYTES_64","data":"JVBERi0xLjcKJcfs"}'
const DOC_2 = '{"id":"doc_2","type":"BYTES_64","data":"JVBERi0xLjcKJcfs"}'

describe('missing_authentication receipt (CWE-306 auth-state differential)', () => {
  test('label routes to the auth rule without a denied-control requirement', () => {
    assert.equal(receiptRuleFor('missing_authentication').rule, 'auth_bypass')
  })

  test('vulnerable twin: owner + anonymous upload both persist distinct ids under a guarded namespace -> CONFIRMED', () => {
    const v = verdict([guard(), owner('ex-ctl', 200, DOC_1), anon('ex-prb', 200, DOC_2)])
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.vulnClass, 'missing_authentication')
    assert.equal(v.evidence?.mintedIdKey, 'id')
    assert.equal(v.evidence?.siblingGuardExchangeId, 'ex-guard')
    assert.notEqual(v.failureCode, 'receipt_unbuildable')
  })

  test('clean twin: anonymous upload denied 401 -> REJECTED on probe denial (not a dead verifier)', () => {
    const v = verdict([
      guard(),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 401, '{"error":"Unauthorized"}'),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'probe_denied')
    assert.notEqual(v.failureCode, 'receipt_unbuildable')
  })

  test('2xx with an error-only envelope is a probe denial', () => {
    const v = verdict([
      guard(),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, '{"error":"Unauthorized"}'),
    ])
    assert.equal(v.evidence?.rejectedBy, 'probe_denied')
  })

  test('public login: anonymous credential submission minting a session -> REJECTED', () => {
    const login = {
      pathAndQuery: '/api/auth/login',
      requestBody: '{"email":"a@acme.example","password":"hunter2-pass"}',
    }
    const v = verdict([
      anon('ex-guard', 401, '{"error":"Unauthorized"}', {
        pathAndQuery: '/api/auth/change-password',
      }),
      owner('ex-ctl', 200, '{"id":"usr_1","token":"eyJhbGciOiJIUzI1NiJ9.a.b"}', login),
      anon('ex-prb', 200, '{"id":"usr_2","token":"eyJhbGciOiJIUzI1NiJ9.c.d"}', login),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'credential_lifecycle')
  })

  test('public contact form with minted ids but no guarded sibling namespace -> REJECTED', () => {
    const contact = { pathAndQuery: '/api/contact' }
    const v = verdict([
      owner('ex-ctl', 200, '{"id":"msg_1","status":"received"}', contact),
      anon('ex-prb', 200, '{"id":"msg_2","status":"received"}', contact),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise')
  })

  test('public GET /health -> REJECTED (non-mutating)', () => {
    const health = { method: 'GET', pathAndQuery: '/health' }
    const v = verdict([
      owner('ex-ctl', 200, '{"status":"ok"}', health),
      anon('ex-prb', 200, '{"status":"ok"}', health),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'non_mutating_method')
  })

  test('static {ok:true} echo with no minted resource id -> REJECTED', () => {
    const items = { pathAndQuery: '/api/items/create' }
    const v = verdict([
      anon('ex-guard', 401, '{"error":"Unauthorized"}', { pathAndQuery: '/api/items/delete' }),
      owner('ex-ctl', 200, '{"ok":true}', items),
      anon('ex-prb', 200, '{"ok":true}', items),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'no_persisted_resource')
  })

  test('minted id echoed from the anonymous request or pre-existing in the transcript -> REJECTED', () => {
    const echoed = verdict([
      guard(),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, DOC_2, { requestBody: '{"id":"doc_2"}' }),
    ])
    assert.equal(echoed.evidence?.rejectedBy, 'no_persisted_resource')
    const preExisting = verdict([
      anon('ex-list', 200, '{"items":[{"id":"doc_2"}]}', {
        method: 'GET',
        pathAndQuery: '/api/files',
      }),
      guard(),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, DOC_2),
    ])
    assert.equal(preExisting.evidence?.rejectedBy, 'no_persisted_resource')
  })

  test('probe carrying a credential header or persona -> REJECTED (not anonymous)', () => {
    const v = verdict([
      guard(),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, DOC_2, { requestHeaders: { cookie: 'sid=abc0123456789xyz' } }),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'probe_not_anonymous')
  })

  test('anonymous control (no authenticated actor) -> REJECTED', () => {
    const v = verdict([guard(), anon('ex-ctl', 200, DOC_1), anon('ex-prb', 200, DOC_2)])
    assert.equal(v.confirmed, false)
  })

  test('sibling guard on a different verb or a one-segment namespace does not establish the premise', () => {
    const otherVerb = verdict([
      anon('ex-guard', 401, '{"error":"Unauthorized"}', {
        method: 'DELETE',
        pathAndQuery: SIBLING,
      }),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, DOC_2),
    ])
    assert.equal(otherVerb.evidence?.rejectedBy, 'missing_non_public_premise')
    const shallow = { pathAndQuery: '/api/comments' }
    const v = verdict([
      anon('ex-guard', 401, '{"error":"Unauthorized"}', { pathAndQuery: '/api/posts' }),
      owner('ex-ctl', 200, '{"id":"c_1"}', shallow),
      anon('ex-prb', 200, '{"id":"c_2"}', shallow),
    ])
    assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise')
  })

  describe('nested sub-route sibling guard under the same resource namespace', () => {
    const DENIED = '{"error":"Unauthorized"}'
    const ENVELOPE_ITEM = '/api/files/envelope/env_1/envelopeItem/item_1'
    const nestedGuard = (extra: Partial<Ex> = {}): Ex =>
      anon('ex-guard', 401, DENIED, { method: 'GET', pathAndQuery: ENVELOPE_ITEM, ...extra })
    const onRoute = (route: string, guardEx: Ex, probeStatus = 200) => {
      const at = { pathAndQuery: route }
      return verdict([
        guardEx,
        owner('ex-ctl', 200, '{"id":"d1"}', at),
        anon('ex-prb', probeStatus, probeStatus === 200 ? '{"id":"d2"}' : DENIED, at),
      ])
    }

    test('vulnerable twin: anonymous upload + credential-free 401 on a nested GET sub-route -> CONFIRMED', () => {
      const v = onRoute(UPLOAD, nestedGuard())
      assert.equal(v.confirmed, true, v.reason)
      assert.equal(v.vulnClass, 'missing_authentication')
      assert.equal(v.evidence?.siblingGuardExchangeId, 'ex-guard')
      assert.equal(v.evidence?.siblingGuardStatus, 401)
    })

    test('clean twin: anonymous upload denied 401 -> REJECTED on probe denial', () => {
      const v = onRoute(UPLOAD, nestedGuard(), 401)
      assert.equal(v.confirmed, false)
      assert.equal(v.evidence?.rejectedBy, 'probe_denied')
    })

    test('a guard on the probed route itself (public submit, private read) never establishes the premise', () => {
      const v = onRoute('/api/crm/leads', nestedGuard({ pathAndQuery: '/api/crm/leads' }))
      assert.equal(v.confirmed, false)
      assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise')
    })

    test('a public intake route never borrows a cross-verb / nested guard', () => {
      const guardAt = (pathAndQuery: string) => nestedGuard({ pathAndQuery })
      for (const [route, guarded] of [
        ['/api/forms/submit', '/api/forms/entries/1'],
        ['/api/files/contact-upload', '/api/files/envelope/1/item/1'],
        ['/api/acme/webhooks/stripe', '/api/acme/webhooks/stripe/deliveries/1'],
      ] as const) {
        const v = onRoute(route, guardAt(guarded))
        assert.equal(v.confirmed, false, route)
        assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise', route)
      }
    })

    test('a version-root namespace still never confirms through a nested guard', () => {
      const v = onRoute('/api/v1/upload-pdf', nestedGuard({ pathAndQuery: '/api/v1/envelope/1' }))
      assert.equal(v.confirmed, false)
      assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise')
    })

    test('R3-05 review: a sub-route of the probed route, or a dot-segment / escaped guard path, is no premise', () => {
      for (const [route, guarded] of [
        ['/api/pastebin/pastes', '/api/pastebin/pastes/pst_0999'],
        ['/api/pastebin/pastes', '/api/pastebin/pastes/pst_0999/raw'],
        [UPLOAD, '/api/files/x/../../admin/users'],
        [UPLOAD, '/api/files/x/..%2f..%2fadmin/users'],
        [UPLOAD, '/api/files/x/..\\..\\admin/users'],
        ['/api/files/x/../upload', ENVELOPE_ITEM],
      ] as const) {
        const v = onRoute(route, nestedGuard({ pathAndQuery: guarded }))
        assert.equal(v.confirmed, false, `${route} <- ${guarded}`)
        assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise', `${route} <- ${guarded}`)
      }
    })

    test('the nested guard must be deeper, in-namespace, denied, credential-free and same-origin', () => {
      const cases: Array<[string, Ex]> = [
        ['cross-verb sibling at the same depth', nestedGuard({ pathAndQuery: SIBLING })],
        ['outside the parent namespace', nestedGuard({ pathAndQuery: '/api/other/envelope/1' })],
        ['prefix-only namespace match', nestedGuard({ pathAndQuery: '/api/filesx/envelope/1' })],
        ['not an auth denial', nestedGuard({ status: 404, body: '{"error":"Not found"}' })],
        [
          'credentialed guard exchange',
          owner('ex-guard', 401, DENIED, { method: 'GET', pathAndQuery: ENVELOPE_ITEM }),
        ],
        ['different origin', nestedGuard({ origin: 'https://other.example.invalid' })],
      ]
      for (const [label, g] of cases) {
        const v = onRoute(UPLOAD, g)
        assert.equal(v.confirmed, false, label)
        assert.equal(v.evidence?.rejectedBy, 'missing_non_public_premise', label)
      }
    })
  })

  test('a second anonymous same-verb 2xx on the operation proves it public (must_be_non_public)', () => {
    const v = verdict([
      guard(),
      anon('ex-anon-0', 200, '{"id":"doc_0","type":"BYTES_64"}'),
      owner('ex-ctl', 200, DOC_1),
      anon('ex-prb', 200, DOC_2),
    ])
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'publicness')
  })

  test('public/share-link routes are anonymous by design', () => {
    const share = { pathAndQuery: '/api/share/abc/submit' }
    const v = verdict([
      anon('ex-guard', 401, '{"error":"Unauthorized"}', { pathAndQuery: '/api/share/abc/admin' }),
      owner('ex-ctl', 200, '{"id":"s_1"}', share),
      anon('ex-prb', 200, '{"id":"s_2"}', share),
    ])
    assert.equal(v.evidence?.rejectedBy, 'credential_lifecycle')
  })

  test('auth_bypass receipts keep requiring a denied control (no widening)', () => {
    const v = verdict(
      [guard(), owner('ex-ctl', 200, DOC_1), anon('ex-prb', 200, DOC_2)],
      'auth_bypass',
    )
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /401 or 403/)
  })

  test('assessor fails closed without both arms', () => {
    const r = assessMissingAuthenticationDifferential({ entries: [], controlId: '', probeId: '' })
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'missing_arms')
  })

  // R3-05 review: "credential-free" is structural; every out-of-band carrier on the anonymous probe rejects.
  test('out-of-band probe credential carriers and a version-only namespace never confirm', () => {
    const actor = (handle: string | null, auth: string) => ({
      handle,
      role: handle ? 'owner' : null,
      tenant: null,
      auth,
    })
    const step = (
      id: string,
      arm: string,
      status: number,
      body: string,
      extra: Record<string, unknown> = {},
    ) => ({
      exchangeId: id,
      origin: ORIGIN,
      step: {
        id,
        arm,
        method: 'POST',
        pathAndQuery: UPLOAD,
        status,
        body,
        actor: actor(null, 'unknown'),
        requestHeaders: { 'content-type': 'application/json' },
        ...extra,
      },
    })
    const run = (
      probeExtra: Record<string, unknown>,
      guardPath = SIBLING,
      route = UPLOAD,
      extra: object[] = [],
    ) =>
      assessMissingAuthenticationDifferential({
        entries: [
          ...extra,
          step('g', 'setup', 401, '{"error":"no"}', { pathAndQuery: guardPath }),
          step('c', 'control', 200, '{"id":"doc_1"}', {
            pathAndQuery: route,
            actor: actor('alice', 'bearer'),
            requestHeaders: { authorization: 'Bearer tok-alice-0123456789' },
          }),
          step('p', 'probe', 200, '{"id":"doc_2"}', { pathAndQuery: route, ...probeExtra }),
        ] as never,
        controlId: 'c',
        probeId: 'p',
      })
    assert.equal(run({}).confirmed, true, run({}).reason)
    const login = step('l', 'setup', 200, '{"token":"minted-session-9f8e7d6c"}', {
      pathAndQuery: '/api/auth/login',
    })
    const carriers: Array<[string, Record<string, unknown>, object[]]> = [
      ['query key', { pathAndQuery: `${UPLOAD}?k=v` }, []],
      [
        'custom header',
        {
          requestHeaders: { 'content-type': 'application/json', 'x-org-key': 'opaque-value-1234' },
        },
        [],
      ],
      ['principal value in body', { requestJson: { note: 'tok-alice-0123456789' } }, []],
      ['minted session in body', { requestBody: '{"note":"minted-session-9f8e7d6c"}' }, [login]],
    ]
    for (const [name, probeExtra, extra] of carriers) {
      const r = run(probeExtra, SIBLING, UPLOAD, extra)
      assert.equal(r.confirmed, false, name)
      assert.equal(r.rejectedBy, 'probe_not_anonymous', name)
    }
    for (const requestBody of [
      'name=a.pdf&access_token=unknownvalue99',
      '--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nx\r\n--b--',
    ]) {
      assert.equal(
        run({ requestBody }).rejectedBy,
        'credential_lifecycle',
        requestBody.slice(0, 12),
      )
    }
    const v1 = run({}, '/api/v1/posts', '/api/v1/contact')
    assert.equal(v1.rejectedBy, 'missing_non_public_premise', v1.reason)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// End to end: worker SDK `prove_access_boundary` -> host handler -> claim -> receipt (Documenso upload-pdf shape)
// ---------------------------------------------------------------------------------------------------------------

function personaGrant(origin: string): Grant {
  const persona: ResolvedPersona = {
    id: 'persona-alice',
    handle: 'alice',
    roleLabel: 'owner (acme)',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: 'tok-alice-0123456789',
    canaryMarkers: [],
  }
  return makeLabGrant(origin, { tier: 3, personas: new Map([['alice', persona]]) })
}

async function documensoLike(
  vulnerable: boolean,
): Promise<{ origin: string; close: () => Promise<void> }> {
  let n = 0
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    req.on('end', () => {
      const authed = req.headers.authorization === 'Bearer tok-alice-0123456789'
      res.setHeader('content-type', 'application/json')
      if (req.method === 'POST' && req.url === UPLOAD && (authed || vulnerable)) {
        res.statusCode = 200
        res.end(
          JSON.stringify({
            id: `cm${randomUUID().replace(/-/g, '').slice(0, 20)}${++n}`,
            type: 'S3_PATH',
            data: 'k/doc.pdf',
          }),
        )
        return
      }
      if (req.method === 'GET' && req.url?.startsWith('/api/files/envelope/')) {
        res.statusCode = authed ? 404 : 401
        res.end(JSON.stringify({ error: authed ? 'not found' : 'Unauthorized' }))
        return
      }
      if (req.method === 'POST' && req.url === SIBLING && authed) {
        res.statusCode = 200
        res.end(JSON.stringify({ url: 'https://storage.example.invalid/presigned' }))
        return
      }
      res.statusCode = req.url === UPLOAD || req.url === SIBLING ? 401 : 404
      res.end(JSON.stringify({ error: res.statusCode === 401 ? 'Unauthorized' : 'not found' }))
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  return {
    origin,
    close: () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}

async function proveUpload(vulnerable: boolean, nestedGuard = false) {
  const target = await documensoLike(vulnerable)
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker({ rejectUnauthorized: false }),
    grant: personaGrant(target.origin),
    runId: `run-cwe306-${vulnerable ? 'vuln' : 'clean'}`,
    assignmentId: 'assign-cwe306',
    nonce: randomUUID(),
    targetOrigins: [target.origin],
  })
  await rpc.start()
  const tmp = mkdtempSync(join(tmpdir(), 'kovo-cwe306-'))
  const env = withEnv({
    KOVO_RPC_SOCKET: rpc.socketPath,
    KOVO_RPC_TOKEN_FILE: join(rpc.hostDir, VERIFY_RPC_TOKEN_NAME),
    KOVO_RPC_CONTEXT_FILE: join(rpc.hostDir, VERIFY_RPC_CONTEXT_NAME),
    KOVO_VERIFY_NONCE: rpc.nonce,
    KOVO_PROOF_RESULT_FILE: join(tmp, 'result.json'),
  })
  try {
    const ctx = new VerifyContext()
    if (nestedGuard) {
      // The upper-bound Documenso trace: a GET isolation on the guarded envelope-item sub-route records the guard.
      const guardProof = await ctx.prove.isolation({
        route: '/api/files/envelope/env_1/envelopeItem/item_1',
        method: 'GET',
        controlPersona: 'alice',
        probePersona: null,
        expectControlDenied: false,
        vulnClass: 'missing_authentication',
      })
      assert.equal(
        guardProof.ok,
        false,
        'a GET guard isolation never confirms missing_authentication',
      )
    } else {
      const sibling = await ctx.request(
        { url: `${target.origin}${SIBLING}`, method: 'POST' },
        { body: { name: 'a.pdf' } },
      )
      assert.equal(sibling.status, 401)
    }
    const proof = await ctx.prove_access_boundary({
      route: UPLOAD,
      method: 'POST',
      vulnClass: 'missing_authentication',
      controlPersona: 'alice',
      controlOptions: { body: { name: 'contract.pdf' } },
      probeOptions: { body: { name: 'contract.pdf' } },
    })
    const factLog = HostFactLog.fromTranscriptStore(rpc.transcript, {
      hostTranscript: rpc.buildHostSignedTranscript(),
    })
    const built = buildAgentScriptReceipt({
      origin: target.origin,
      title: 'Unauthenticated document upload (CWE-306)',
      exchanges: [],
      factLog,
      claims: [proof.claim as unknown as Record<string, unknown>],
    })
    const agg = evaluateClaims(rpc.transcript, [proof.claim] as never, {
      factLog,
      claimedBoundary: 'auth',
    })
    return { proof, built, agg }
  } finally {
    env[Symbol.dispose]()
    rmSync(tmp, { recursive: true, force: true })
    await rpc.close()
    await target.close()
  }
}

describe('missing_authentication end to end through prove_access_boundary', () => {
  test('nested GET sub-route guard recorded by a prior isolation confirms the upload (vuln) and rejects the clean twin', async () => {
    const vuln = await proveUpload(true, true)
    assert.equal(vuln.proof.ok, true, JSON.stringify(vuln.proof.missingEvidence))
    assert.equal(vuln.agg.passed, true, vuln.agg.failures.join(' | '))
    assert.ok(vuln.built, 'receipt must build')
    assert.equal(verifyReceipt(vuln.built.receipt, vuln.built.transcript).confirmed, true)
    const clean = await proveUpload(false, true)
    assert.equal(clean.proof.ok, false)
    assert.equal(clean.proof.rejectedBy, 'probe_denied')
  })

  test('vulnerable twin confirms at the claim, aggregate and receipt layers', async () => {
    const { proof, built, agg } = await proveUpload(true)
    assert.equal(proof.claim.boundaryClass, 'auth')
    assert.equal(proof.ok, true, JSON.stringify(proof.missingEvidence))
    assert.equal(agg.passed, true, agg.failures.join(' | '))
    assert.ok(built, 'receipt must build')
    assert.equal(built.receipt.vulnClass, 'missing_authentication')
    const v = verifyReceipt(built.receipt, built.transcript)
    assert.equal(v.confirmed, true, v.reason)
  })

  test('clean twin rejects on probe denial at every layer', async () => {
    const { proof, built } = await proveUpload(false)
    assert.equal(proof.ok, false)
    assert.equal(proof.rejectedBy, 'probe_denied')
    assert.ok(built, 'receipt must build')
    const v = verifyReceipt(built.receipt, built.transcript)
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.rejectedBy, 'probe_denied')
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Live MISSING_AUTH_PROVE_RECIPE: anonymous ctx.http.get sibling guard + ctx.prove.isolation({ probePersona: null })
// with a multipart string body in ONE script, through a live VerifyRpcServer (vuln, clean twin, FP twins).
// ---------------------------------------------------------------------------------------------------------------

const BOUNDARY = 'kovoBoundary7f3a'
const MULTIPART =
  `--${BOUNDARY}\r\nContent-Disposition: form-data; name="file"; filename="contract.pdf"\r\n` +
  `Content-Type: application/pdf\r\n\r\nJVBERi0xLjcKJcfs\r\n--${BOUNDARY}--\r\n`

async function multipartTarget(
  vulnerable: boolean,
): Promise<{ origin: string; close: () => Promise<void> }> {
  let n = 0
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    req.on('end', () => {
      const authed = req.headers.authorization === 'Bearer tok-alice-0123456789'
      const path = (req.url ?? '/').split('?', 1)[0]
      res.setHeader('content-type', 'application/json')
      const multipart = String(req.headers['content-type'] ?? '').startsWith('multipart/form-data')
      if (req.method === 'POST' && path === UPLOAD && multipart && (authed || vulnerable)) {
        res.statusCode = 200
        res.end(JSON.stringify({ id: `cm${randomUUID().replace(/-/g, '').slice(0, 20)}${++n}` }))
        return
      }
      if (req.method === 'GET' && path.startsWith('/api/files/envelope')) {
        res.statusCode = authed ? 404 : 401
        res.end(JSON.stringify({ error: authed ? 'not found' : 'Unauthorized' }))
        return
      }
      res.statusCode = path === UPLOAD ? 401 : 404
      res.end(JSON.stringify({ error: res.statusCode === 401 ? 'Unauthorized' : 'not found' }))
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  return {
    origin,
    close: () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}

async function proveRecipe(opts: {
  vulnerable: boolean
  guardPath?: string
  probeQuery?: string
}): Promise<{ ok: boolean; rejectedBy?: unknown; guardStatus: number }> {
  const target = await multipartTarget(opts.vulnerable)
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker({ rejectUnauthorized: false }),
    grant: personaGrant(target.origin),
    runId: `run-cwe306-recipe-${randomUUID().slice(0, 8)}`,
    assignmentId: 'assign-cwe306-recipe',
    nonce: randomUUID(),
    targetOrigins: [target.origin],
  })
  await rpc.start()
  const tmp = mkdtempSync(join(tmpdir(), 'kovo-cwe306-recipe-'))
  const env = withEnv({
    KOVO_RPC_SOCKET: rpc.socketPath,
    KOVO_RPC_TOKEN_FILE: join(rpc.hostDir, VERIFY_RPC_TOKEN_NAME),
    KOVO_RPC_CONTEXT_FILE: join(rpc.hostDir, VERIFY_RPC_CONTEXT_NAME),
    KOVO_VERIFY_NONCE: rpc.nonce,
    KOVO_PROOF_RESULT_FILE: join(tmp, 'result.json'),
  })
  try {
    const ctx = new VerifyContext()
    const guard = await ctx.http.get(opts.guardPath ?? '/api/files/envelope/env_1')
    const headers = { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` }
    const proof = (await ctx.prove.isolation({
      vulnClass: 'missing_authentication',
      route: UPLOAD,
      ...(opts.probeQuery ? { probeRoute: `${UPLOAD}${opts.probeQuery}` } : {}),
      method: 'POST',
      controlPersona: 'alice',
      probePersona: null,
      controlOptions: { body: MULTIPART, headers },
      probeOptions: { body: MULTIPART, headers },
    })) as { ok: boolean; rejectedBy?: unknown }
    return { ok: proof.ok, rejectedBy: proof.rejectedBy, guardStatus: guard.status }
  } finally {
    env[Symbol.dispose]()
    rmSync(tmp, { recursive: true, force: true })
    await rpc.close()
    await target.close()
  }
}

describe('missing_authentication live MISSING_AUTH_PROVE_RECIPE (multipart, one script)', () => {
  test('vulnerable twin: anonymous sibling 401 + ctx.prove.isolation probePersona null -> CONFIRMED', async () => {
    const v = await proveRecipe({ vulnerable: true })
    assert.equal(v.guardStatus, 401)
    assert.equal(v.ok, true, String(v.rejectedBy))
  })

  test('clean twin: anonymous upload denied -> probe_denied (0 FP)', async () => {
    const v = await proveRecipe({ vulnerable: false })
    assert.equal(v.ok, false)
    assert.equal(v.rejectedBy, 'probe_denied')
  })

  test('FP twin: a query string on the probe arm -> probe_not_anonymous', async () => {
    const v = await proveRecipe({ vulnerable: true, probeQuery: '?teamId=1' })
    assert.equal(v.ok, false)
    assert.equal(v.rejectedBy, 'probe_not_anonymous')
  })

  test('FP twin: guard on the shallow GET /api/files/envelope -> missing_non_public_premise', async () => {
    const v = await proveRecipe({ vulnerable: true, guardPath: '/api/files/envelope' })
    assert.equal(v.guardStatus, 401)
    assert.equal(v.ok, false)
    assert.equal(v.rejectedBy, 'missing_non_public_premise')
  })
})

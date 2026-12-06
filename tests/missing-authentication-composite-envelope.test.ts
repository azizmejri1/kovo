/**
 * `missing_authentication` (CWE-306) through the production Mode-D single-hop composite envelope (<5s, loopback only).
 *
 * `verifyReceipt` alone is not acceptance: agent-script proofs settle through `evaluateSingleHopReceipt` (1-node
 * composite envelope), which needs a terminal contract for the label and must not mistake the minted-id upload ack
 * for an intermediate handle stub. These tests drive the Documenso `upload-pdf` shape (`CVE-2026-82472`) end to end with
 * a cookie member persona as the authenticated control and pin that:
 *   - the vulnerable twin confirms and the clean twin rejects on `probe_denied`;
 *   - the same transcript labeled `auth_bypass` keeps the denied-control / R4-H-7 contract (never confirms);
 *   - missing sibling guard, a static ack with no minted id, or an out-of-band probe credential never confirms.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { resolveCompositeTerminalContract, isAuthBypassLabel } from '../src/server/oracle-spec.ts'
import { buildAgentScriptReceipt, verifyReceipt } from '../src/server/proof-receipt.ts'
import { resolveTerminalContract } from '../src/server/v8-oracle-hydrate.ts'
import {
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_TOKEN_NAME,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const UPLOAD = '/api/files/upload-pdf'
const GUARD = '/api/files/envelope/e1/envelopeItem/i1'
const MEMBER = 'org_a_member'
const MEMBER_COOKIE = 'session=member-cookie-0123456789abcdef'

interface TwinShape {
  readonly vulnerable: boolean
  /** Upload answers a static ack instead of a freshly minted document id. */
  readonly staticAck?: boolean
}

function memberGrant(origin: string): Grant {
  const persona: ResolvedPersona = {
    id: 'persona-member',
    handle: MEMBER,
    roleLabel: 'member (org_a)',
    originAllowlist: [origin],
    authKind: 'cookie',
    headerName: null,
    secret: MEMBER_COOKIE,
    canaryMarkers: [],
  }
  return makeLabGrant(origin, { tier: 3, personas: new Map([[MEMBER, persona]]) })
}

async function documensoTwin(
  shape: TwinShape,
): Promise<{ origin: string; close: () => Promise<void> }> {
  let n = 0
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    req.on('end', () => {
      const authed = (req.headers.cookie ?? '').includes(MEMBER_COOKIE)
      res.setHeader('content-type', 'application/json')
      if (req.method === 'POST' && req.url === UPLOAD && (authed || shape.vulnerable)) {
        res.statusCode = 200
        const minted = `cm${randomUUID().replace(/-/g, '').slice(0, 20)}${++n}`
        res.end(
          JSON.stringify(
            shape.staticAck ? { ok: true } : { id: minted, type: 'S3_PATH', data: 'k/doc.pdf' },
          ),
        )
        return
      }
      if (req.method === 'GET' && req.url?.startsWith('/api/files/envelope/')) {
        res.statusCode = authed ? 404 : 401
        res.end(JSON.stringify({ error: authed ? 'not found' : 'Unauthorized' }))
        return
      }
      res.statusCode = req.url === UPLOAD ? 401 : 404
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

interface DriveOptions {
  readonly shape: TwinShape
  readonly recordGuard?: boolean
  readonly probeHeaders?: Record<string, string>
  readonly label?: string
}

/** Drive guard + `prove_access_boundary`, then settle through `verifyReceipt` and the production envelope. */
async function drive(opts: DriveOptions) {
  const target = await documensoTwin(opts.shape)
  const rpc = new VerifyRpcServer({
    broker: new RequestBroker({ rejectUnauthorized: false }),
    grant: memberGrant(target.origin),
    runId: `run-cwe306-envelope-${randomUUID().slice(0, 8)}`,
    assignmentId: 'assign-cwe306-envelope',
    nonce: randomUUID(),
    targetOrigins: [target.origin],
  })
  await rpc.start()
  const tmp = mkdtempSync(join(tmpdir(), 'kovo-cwe306-env-'))
  const env = withEnv({
    KOVO_RPC_SOCKET: rpc.socketPath,
    KOVO_RPC_TOKEN_FILE: join(rpc.hostDir, VERIFY_RPC_TOKEN_NAME),
    KOVO_RPC_CONTEXT_FILE: join(rpc.hostDir, VERIFY_RPC_CONTEXT_NAME),
    KOVO_VERIFY_NONCE: rpc.nonce,
    KOVO_PROOF_RESULT_FILE: join(tmp, 'result.json'),
  })
  try {
    const ctx = new VerifyContext()
    if (opts.recordGuard !== false) {
      const guard = await ctx.request({ url: `${target.origin}${GUARD}`, method: 'GET' })
      assert.equal(guard.status, 401, 'anonymous sibling guard must be denied')
    }
    const proof = await ctx.prove_access_boundary({
      route: UPLOAD,
      method: 'POST',
      vulnClass: 'missing_authentication',
      controlPersona: MEMBER,
      controlOptions: { body: { name: 'contract.pdf' } },
      probeOptions: {
        body: { name: 'contract.pdf' },
        ...(opts.probeHeaders ? { headers: opts.probeHeaders } : {}),
      },
    })
    const factLog = HostFactLog.fromTranscriptStore(rpc.transcript, {
      hostTranscript: rpc.buildHostSignedTranscript(),
    })
    const claim = { ...(proof.claim as unknown as Record<string, unknown>) }
    if (opts.label) claim.vulnClass = opts.label
    const built = buildAgentScriptReceipt({
      origin: target.origin,
      title: 'Unauthenticated document upload (CWE-306)',
      exchanges: [],
      factLog,
      claims: [claim],
    })
    assert.ok(built, 'the boundary claim must build a ProofReceipt')
    const receipt = verifyReceipt(built.receipt, built.transcript)
    const envelope = rpc.evaluateSingleHopReceipt(factLog, built)
    return { proof, built, receipt, envelope }
  } finally {
    env[Symbol.dispose]()
    rmSync(tmp, { recursive: true, force: true })
    await rpc.close()
    await target.close()
  }
}

describe('missing_authentication terminal contract registration', () => {
  test('resolves to auth_or_logic while staying distinct from auth_bypass labels', () => {
    assert.equal(resolveTerminalContract('missing_authentication'), 'auth_or_logic')
    assert.equal(resolveCompositeTerminalContract('missing_authentication'), 'auth_or_logic')
    assert.equal(isAuthBypassLabel('missing_authentication'), false)
    assert.equal(isAuthBypassLabel('auth_bypass'), true)
  })
})

describe('missing_authentication through the production single-hop composite envelope', () => {
  test('vulnerable twin (CVE-2026-82472 shape): member cookie control + anonymous upload -> CONFIRMED', async () => {
    const { proof, receipt, envelope } = await drive({ shape: { vulnerable: true } })
    assert.equal(proof.ok, true, JSON.stringify(proof.missingEvidence))
    assert.equal(receipt.confirmed, true, receipt.reason)
    assert.equal(envelope.confirmed, true, envelope.reason)
    assert.equal(envelope.singleHop?.vulnClass, 'missing_authentication')
  })

  test('clean twin: anonymous upload denied 401 -> REJECTED on probe_denied', async () => {
    const { envelope } = await drive({ shape: { vulnerable: false } })
    assert.equal(envelope.confirmed, false)
    assert.match(envelope.reason, /probe_denied/)
  })

  test('R4-H-7 guard: the same transcript labeled auth_bypass never confirms', async () => {
    const { receipt, envelope } = await drive({ shape: { vulnerable: true }, label: 'auth_bypass' })
    assert.equal(receipt.confirmed, false, receipt.reason)
    assert.equal(envelope.confirmed, false, envelope.reason)
    assert.match(envelope.reason, /R4-H-7/)
  })

  test('FP guards: no sibling guard, static ack, or out-of-band probe credential -> REJECTED', async () => {
    const noGuard = await drive({ shape: { vulnerable: true }, recordGuard: false })
    assert.equal(noGuard.envelope.confirmed, false, 'missing sibling guard')
    assert.match(noGuard.envelope.reason, /missing_non_public_premise/)
    const ack = await drive({ shape: { vulnerable: true, staticAck: true } })
    assert.equal(ack.envelope.confirmed, false, 'static ack without a minted id')
    assert.match(ack.envelope.reason, /no_persisted_resource/)
    const oob = await drive({
      shape: { vulnerable: true },
      probeHeaders: { 'x-org-key': 'opaque-org-key-0123456789' },
    })
    assert.equal(oob.envelope.confirmed, false, 'out-of-band probe credential header')
    assert.match(oob.envelope.reason, /probe_not_anonymous/)
  })
})

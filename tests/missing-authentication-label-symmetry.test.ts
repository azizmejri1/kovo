/**
 * `missing_authentication` (CWE-306) composite label symmetry (<5s, loopback only).
 *
 * `missing_authentication` and the `auth_bypass` family both resolve to the `auth_or_logic` terminal contract, so the
 * contract check alone is one-directional. A CWE-306 kernel proof has no denied control and no R4-H-7 control
 * legitimacy stage, so it may ONLY settle a composite whose terminal label is itself `missing_authentication`. These
 * tests record one real vulnerable-twin CWE-306 proof and pin that:
 *   - the same proof embedded under `jwt_forgery` / `auth_bypass` / other auth-family composite labels rejects as
 *     `terminal_proof_class_mismatch` (0 FP);
 *   - the `missing_authentication` composite carrying that proof still confirms (production envelope and composite).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { singleReceiptToComposite } from '../src/server/composite-receipt.ts'
import type { CompositeReceiptVerification } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { buildAgentScriptReceipt } from '../src/server/proof-receipt.ts'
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

/** Vulnerable twin: the upload mints a fresh id for anonymous callers; a sibling namespace route denies them. */
async function vulnerableTwin(): Promise<{ origin: string; close: () => Promise<void> }> {
  let n = 0
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    req.on('end', () => {
      const authed = (req.headers.cookie ?? '').includes(MEMBER_COOKIE)
      res.setHeader('content-type', 'application/json')
      if (req.method === 'POST' && req.url === UPLOAD) {
        const minted = `cm${randomUUID().replace(/-/g, '').slice(0, 20)}${++n}`
        // Resource-shaped body (not a handle/ack stub): pre-fix, the jwt_forgery relabel confirmed on this shape.
        const doc = {
          id: minted,
          title: 'contract.pdf',
          status: 'DRAFT',
          pageCount: 3,
          createdAt: '2026-12-01T00:00:00Z',
        }
        res.end(JSON.stringify(doc))
        return
      }
      res.statusCode = authed ? 404 : 401
      res.end(JSON.stringify({ error: authed ? 'not found' : 'Unauthorized' }))
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`
  const close = () =>
    new Promise<void>(resolve => {
      server.closeAllConnections()
      server.close(() => resolve())
    })
  return { origin, close }
}

describe('missing_authentication composite label symmetry', () => {
  let target: Awaited<ReturnType<typeof vulnerableTwin>>
  let rpc: VerifyRpcServer
  let factLog: HostFactLog
  let built: NonNullable<ReturnType<typeof buildAgentScriptReceipt>>

  before(async () => {
    target = await vulnerableTwin()
    const persona: ResolvedPersona = {
      id: 'persona-member',
      handle: MEMBER,
      roleLabel: 'member (org_a)',
      originAllowlist: [target.origin],
      authKind: 'cookie',
      headerName: null,
      secret: MEMBER_COOKIE,
      canaryMarkers: [],
    }
    rpc = new VerifyRpcServer({
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant: makeLabGrant(target.origin, { tier: 3, personas: new Map([[MEMBER, persona]]) }),
      runId: `run-ma-symmetry-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assign-ma-symmetry',
      nonce: randomUUID(),
      targetOrigins: [target.origin],
    })
    await rpc.start()
    const tmp = mkdtempSync(join(tmpdir(), 'kovo-ma-sym-'))
    const env = withEnv({
      KOVO_RPC_SOCKET: rpc.socketPath,
      KOVO_RPC_TOKEN_FILE: join(rpc.hostDir, VERIFY_RPC_TOKEN_NAME),
      KOVO_RPC_CONTEXT_FILE: join(rpc.hostDir, VERIFY_RPC_CONTEXT_NAME),
      KOVO_VERIFY_NONCE: rpc.nonce,
      KOVO_PROOF_RESULT_FILE: join(tmp, 'result.json'),
    })
    try {
      const ctx = new VerifyContext()
      const guard = await ctx.request({ url: `${target.origin}${GUARD}`, method: 'GET' })
      assert.equal(guard.status, 401, 'anonymous sibling guard must be denied')
      const proof = await ctx.prove_access_boundary({
        route: UPLOAD,
        method: 'POST',
        vulnClass: 'missing_authentication',
        controlPersona: MEMBER,
        controlOptions: { body: { name: 'contract.pdf' } },
        probeOptions: { body: { name: 'contract.pdf' } },
      })
      assert.equal(proof.ok, true, JSON.stringify(proof.missingEvidence))
      factLog = HostFactLog.fromTranscriptStore(rpc.transcript, {
        hostTranscript: rpc.buildHostSignedTranscript(),
      })
      const b = buildAgentScriptReceipt({
        origin: target.origin,
        title: 'Unauthenticated document upload (CWE-306)',
        exchanges: [],
        factLog,
        claims: [{ ...(proof.claim as unknown as Record<string, unknown>) }],
      })
      assert.ok(b, 'the boundary claim must build a ProofReceipt')
      built = b
    } finally {
      env[Symbol.dispose]()
      rmSync(tmp, { recursive: true, force: true })
    }
  })

  after(async () => {
    await rpc?.close()
    await target?.close()
  })

  /** The real CWE-306 proof, embedded in a 1-hop composite under `terminalVulnClass: label`. */
  const relabeled = (label: string): CompositeReceiptVerification => {
    assert.equal(built.receipt.vulnClass, 'missing_authentication')
    const composite = singleReceiptToComposite(built.receipt)
    return rpc.verifyComposite({ ...composite, terminalVulnClass: label })
  }

  test('positive control: missing_authentication composite + missing_authentication proof -> CONFIRMED', () => {
    const envelope = rpc.evaluateSingleHopReceipt(factLog, built)
    assert.equal(envelope.confirmed, true, envelope.reason)
    assert.equal(envelope.singleHop?.vulnClass, 'missing_authentication')
    const composite = relabeled('missing_authentication')
    assert.equal(composite.confirmed, true, composite.reason)
  })

  test('0 FP pin #1: jwt_forgery composite embedding a missing_authentication proof -> REJECTED', () => {
    const v = relabeled('jwt_forgery')
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'terminal_proof_class_mismatch', v.reason)
  })

  test('0 FP pin #2: auth_bypass composite embedding a missing_authentication proof -> REJECTED', () => {
    const v = relabeled('auth_bypass')
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'terminal_proof_class_mismatch', v.reason)
  })

  test('R3-05 review: case-drifted proof labels and hop-only placement never settle an auth-family composite', () => {
    const composite = singleReceiptToComposite(built.receipt)
    const drifted = {
      ...built.receipt,
      vulnClass: ' MISSING_AUTHENTICATION ' as typeof built.receipt.vulnClass,
    }
    const viaDrift = rpc.verifyComposite({
      ...composite,
      terminalVulnClass: 'jwt_forgery',
      hops: composite.hops.map(h => ({ ...h, proofReceipt: drifted })),
      terminalImpact: { ...composite.terminalImpact, proofReceipt: drifted },
    })
    assert.equal(viaDrift.confirmed, false, viaDrift.reason)
    assert.equal(viaDrift.rejectedBy, 'terminal_proof_class_mismatch', viaDrift.reason)
    const { proofReceipt: _omit, ...hopOnlyImpact } = composite.terminalImpact
    for (const label of ['jwt_forgery', 'auth_bypass']) {
      const v = rpc.verifyComposite({
        ...composite,
        terminalVulnClass: label,
        terminalImpact: hopOnlyImpact,
      })
      assert.equal(v.confirmed, false, `${label} hop-only: ${v.reason}`)
    }
  })

  test('class-level: every auth_or_logic sibling label rejects a missing_authentication proof', () => {
    for (const label of [
      'broken_auth',
      'token_forgery',
      'session_fixation',
      'oauth',
      'sso',
      'authentication_bypass',
    ]) {
      const v = relabeled(label)
      assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
      assert.equal(v.rejectedBy, 'terminal_proof_class_mismatch', `${label}: ${v.reason}`)
    }
  })
})

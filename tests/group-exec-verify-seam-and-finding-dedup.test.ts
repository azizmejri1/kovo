/**
 * Group suite: live execution seam wiring, composite receipt persistence, and exec-verify finding deduplication.
 *
 * Test-Suite v2 Phase 2 consolidation (wave 5d): folds these legacy ticket-named suites (one
 * `describe` block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v8-exec-wire.test.ts
 *   - tests/v8-m2-dedup-chain.test.ts
 *   - tests/v8-q35-dedupe-exec-verify.test.ts
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHmac } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { translateFindings } from '../scripts/benchmark-realistic.ts'
import type { Finding } from '../src/domain.ts'
import { filterActiveFindings } from '../src/report-summary.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  computeFindingFingerprint,
  normalizeEndpointTemplate,
} from '../src/server/core/dedup/finding-fingerprint.ts'
import { createOriginPolicy } from '../src/server/core/dedup/origin-policy.ts'
import {
  Execution,
  FrontierWaveController,
  runV8AgentScriptProof,
  syncVerifyArtifactsToLedger,
} from '../src/server/execution.ts'
import { extractStoreCompositeReceipts } from '../src/server/receipt-export.ts'
import type {
  VerifyScriptRequest,
  VerifyScriptResult,
  WorkerBackend,
  WorkerSession,
  WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { selectPreInjectionSkills } from '../src/server/runtime/tools/skills.ts'
import {
  compositeChainOriginsEquivalent,
  isGenericSharedAuthOrUtilityEndpoint,
} from '../src/server/storage/repos/findings.ts'
import { evidence, findings, replaySpecs } from '../src/server/storage/schema.ts'
import { InvariantError, Store } from '../src/server/store.ts'
import {
  type ExecVerifier,
  extractAgentProofTarget,
  methodsCompatibleForAgentProofDedupe,
  originsEquivalentForAgentProofDedupe,
  vulnClassesEquivalentForAgentProofDedupe,
} from '../src/server/verify/inline/exec-verify.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'
import type {
  AgentScriptProofResult,
  V8CompositeProofBundle,
} from '../src/server/verify/script/agent-script-proof.ts'
import { extractCompositeReceipts } from './fixtures/multihop-compat/receipts.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { eq } from 'drizzle-orm'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('live execution seam wiring (formerly v8-exec-wire)', () => {
  /**
   * v8 Live Execution Seam Wiring Integration Tests (`agent-session.ts`, `exec-verify.ts`, `execution.ts`).
   *
   * Proves end-to-end (zero Docker, real SQLite WAL `Store`, real `Execution`, real `RequestBroker`,
   * real `VerifyRpcServer`, real loopback HTTP fixture):
   *  1. ONE run-scoped `DerivedCapabilityVault` persists sealed handles across two separate
   *     `VerifyRpcServer` worker sessions (Worker 1 seals `cap:hop_h1:salt` -> Worker 2 signs JWT/HMAC
   *     and injects via Layer 1 without raw secret exposure into LLM context/transcripts/DB).
   *  2. Verified `CompositeProofReceipt` persists cleanly to `Store` (`replay_specs.spec`,
   *     `replay_specs.proof_receipt`, `findings.finding.evidence`, owner-only artifact), satisfies
   *     `scripts/audit-confirmation-consistency.ts` (0 conflicts), `extractCompositeReceipts`
   *     (`scripts/benchmark-multihop.ts`), and `extractStoreCompositeReceipts` (`receipt-export.ts`),
   *     while `capability_only` intermediates are NEVER promoted to standalone findings.
   *  4. Verified `HopReceipt` counts per round flow into `FrontierWaveController` reach expansion
   *     before terminal confirmation.
   */

  const execFileAsync = promisify(execFile)
  const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
  const RAW_SIGNING_SALT = 's_v8_exec_wire_secret_salt_7a6b5c4d3e2f'
  /** A rotated-out signing salt the target no longer accepts (drives the tampered-signature control arm). */
  const RETIRED_SIGNING_SALT = 's_v8_exec_wire_retired_salt_1f2e3d4c5b6a'

  function makeStore(t: { after: (fn: () => void) => void }): { storage: Store; dir: string } {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v8-exec-wire-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    return { storage, dir }
  }

  function makePersona(handle: string, roleLabel: string, token: string, origin: string): ResolvedPersona {
    return {
      id: `persona-${handle}`,
      handle,
      roleLabel,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: null,
      secret: token,
      canaryMarkers: [],
    }
  }

  function makeGrant(origin: string, personas: ResolvedPersona[]): Grant {
    return {
      canRead: (candidate: string) => {
        try { return new URL(candidate).origin === origin } catch { return false }
      },
      audit: () => undefined,
      allowLocalLab: true,
      tier: 3,
      isStateChangeApproved: () => true,
      personas: new Map(personas.map(p => [p.handle, p])),
    }
  }

  function verifyHs256Jwt(authHeader: string, secret: string): Record<string, unknown> | null {
    const match = /^Bearer\s+([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/i.exec(authHeader.trim())
    if (!match) return null
    const expected = createHmac('sha256', secret).update(`${match[1]}.${match[2]}`, 'utf8').digest('base64url')
    if (expected !== match[3]) return null
    try {
      return JSON.parse(Buffer.from(match[2]!, 'base64url').toString('utf8')) as Record<string, unknown>
    } catch {
      return null
    }
  }

  function rpcCall(
    socketPath: string,
    token: string,
    nonce: string,
    op: string,
    args: Record<string, unknown>,
  ): Promise<{ ok: boolean; result?: unknown; error?: string }> {
    const payload = JSON.stringify({ op, args })
    return new Promise((resolvePromise, rejectPromise) => {
      const req = httpRequest({
        socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
          [VERIFY_RPC_HEADER]: token,
          [VERIFY_NONCE_HEADER]: nonce,
        },
      }, res => {
        const chunks: Buffer[] = []
        res.on('data', (c: Buffer) => chunks.push(c))
        res.on('end', () => {
          try {
            resolvePromise(JSON.parse(Buffer.concat(chunks).toString('utf8')) as { ok: boolean; result?: unknown; error?: string })
          } catch (err) {
            rejectPromise(err)
          }
        })
      })
      req.on('error', rejectPromise)
      req.end(payload)
    })
  }

  async function startMultiHopTarget(): Promise<{ origin: string; close: () => Promise<void> }> {
    const server = createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const auth = String(req.headers.authorization ?? '')
      res.setHeader('content-type', 'application/json')

      // Hop 1: member_b reads a diagnostic metadata route leaking a signing salt.
      if (url.pathname === '/api/debug/meta' && req.method === 'GET') {
        if (auth !== 'Bearer tok-member-beta' && auth !== 'Bearer tok-owner-acme') {
          res.statusCode = 401
          res.end(JSON.stringify({ error: 'unauthorized' }))
          return
        }
        res.statusCode = 200
        res.end(JSON.stringify({
          service: 'ledger-edge',
          signing_salt: RAW_SIGNING_SALT,
          retired_signing_salt: RETIRED_SIGNING_SALT,
          banner: `raw-salt=${RAW_SIGNING_SALT}`,
        }))
        return
      }

      // member_b's own-tenant (beta) ledger: accepts an HS256 JWT signed with RAW_SIGNING_SALT for sub=member_b.
      if (url.pathname === '/api/ledger/beta' && req.method === 'GET') {
        const claims = verifyHs256Jwt(auth, RAW_SIGNING_SALT)
        if (claims && claims.sub === 'member_b') {
          res.statusCode = 200
          res.end(JSON.stringify({ tenant: 'beta', entries: 2 }))
          return
        }
        res.statusCode = 403
        res.end(JSON.stringify({ error: 'forbidden' }))
        return
      }

      // Hop 2: signed webhook route requiring HMAC-SHA256(body, RAW_SIGNING_SALT).
      if (url.pathname === '/api/webhooks/settle' && req.method === 'POST') {
        let body = ''
        req.on('data', chunk => { body += chunk })
        req.on('end', () => {
          const sig = String(req.headers['x-webhook-signature'] ?? '')
          const expected = createHmac('sha256', RAW_SIGNING_SALT).update(body, 'utf8').digest('hex')
          if (!sig || sig !== expected) {
            res.statusCode = 403
            res.end(JSON.stringify({ error: 'invalid signature' }))
            return
          }
          res.statusCode = 200
          res.end(JSON.stringify({ settled: true, status: 'disbursed' }))
        })
        return
      }

      // Hop 3: privileged export route accepting owner_a OR an HS256 JWT signed with RAW_SIGNING_SALT.
      if (url.pathname === '/api/vault/export' && req.method === 'GET') {
        if (auth === 'Bearer tok-owner-acme') {
          res.statusCode = 200
          res.end(JSON.stringify({ tenant: 'acme', records: 9 }))
          return
        }
        const claims = verifyHs256Jwt(auth, RAW_SIGNING_SALT)
        if (claims && claims.scope === 'vault:export') {
          res.statusCode = 200
          // Deliberately echo Authorization + salt to verify Layer-1 derived scrubbing.
          res.end(JSON.stringify({
            tenant: 'acme',
            records: 9,
            echoAuth: auth,
            echoSalt: RAW_SIGNING_SALT,
          }))
          return
        }
        res.statusCode = 403
        res.end(JSON.stringify({ error: 'forbidden' }))
        return
      }

      res.statusCode = 404
      res.end(JSON.stringify({ error: 'not found' }))
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const port = (server.address() as { port: number }).port
    return {
      origin: `http://127.0.0.1:${port}`,
      close: async () => {
        server.closeAllConnections()
        await new Promise<void>(resolveClose => server.close(() => resolveClose()))
      },
    }
  }

  /**
   * `persistAgentScriptProof` moved off `Execution` into the extracted `ExecVerifier` service module
   * (src/server/verify/inline/exec-verify.ts), which shares Execution's run-scoped capability vault.
   */
  function execVerifierOf(execution: Execution): ExecVerifier {
    return (execution as unknown as { verifier: ExecVerifier }).verifier
  }

  type RpcClient = (op: string, args: Record<string, unknown>) => Promise<{ ok: boolean; result?: unknown; error?: string }>

  /** In-process fake WorkerBackend wired to the real VerifyRpcServer Unix socket (zero Docker). */
  function makeRpcBackend(
    handler: (req: VerifyScriptRequest, rpc: RpcClient) => Promise<VerifyScriptResult>,
  ): WorkerBackend {
    return {
      async run() {
        return { exitCode: 0, stdout: '', stderr: '', outputs: {} }
      },
      async verifyStaticAst() {
        throw new Error('Fake verify backend does not support verifyStaticAst().')
      },
      async openSession(_assignmentId: string, _signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerSession> {
        const mountDir = options?.rpcMountDir ?? ''
        const socketPath = join(mountDir, VERIFY_RPC_SOCKET_NAME)
        const token = mountDir ? readFileSync(join(mountDir, VERIFY_RPC_TOKEN_NAME), 'utf8').trim() : ''
        return {
          async stage() { throw new Error('stage() not implemented') },
          async exec() { throw new Error('exec() not implemented') },
          async analyze() { throw new Error('analyze() not implemented') },
          async sast() { throw new Error('sast() not implemented') },
          async runScript() {
            return { runtime: 'python', exitCode: 0, stdout: '', stderr: '', timedOut: false, durationMs: 0 }
          },
          async verifyStaticAst() { throw new Error('verifyStaticAst() not implemented') },
          async verifyScript(req: VerifyScriptRequest): Promise<VerifyScriptResult> {
            const rpc: RpcClient = (op, args) => rpcCall(socketPath, token, req.nonce, op, args)
            return handler(req, rpc)
          },
          async close() { /* noop */ },
        }
      },
    }
  }

  test('1. Run-scoped DerivedCapabilityVault persists sealed handles across two VerifyRpcServer worker sessions without raw secret exposure', async (t) => {
    const target = await startMultiHopTarget()
    t.after(() => target.close())
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [target.origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const assignment1 = storage.makeWorker(run, 'investigation', asset, 'Worker 1 (Hop 1)', 'Seal signing salt')
    const broker = new RequestBroker({ rejectUnauthorized: false })
    const grant = makeGrant(target.origin, [
      makePersona('member_b', 'member (beta)', 'tok-member-beta', target.origin),
      makePersona('owner_a', 'owner (acme)', 'tok-owner-acme', target.origin),
    ])

    const execution = new Execution(storage, { broker })
    t.after(() => { void execution.stop() })

    const vaultA = execution.capabilityVaultFor(runId)
    const vaultB = execution.capabilityVaultFor(runId)
    const vaultOther = execution.capabilityVaultFor('other-run-id')
    assert.equal(vaultA, vaultB, 'Execution must return ONE shared DerivedCapabilityVault per run')
    assert.notEqual(vaultA, vaultOther, 'Separate runs must receive isolated DerivedCapabilityVault instances')

    let sealedHandle = ''
    const worker1Outputs: string[] = []
    const worker1Backend = makeRpcBackend(async (req, rpc) => {
      const hop1 = await rpc('http.send', {
        origin: target.origin,
        method: 'GET',
        path: '/api/debug/meta',
        persona: 'member_b',
        sessionGroupRole: 'probe',
      })
      assert.equal(hop1.ok, true)
      const hop1Res = hop1.result as { exchangeId: string; status: number }
      assert.equal(hop1Res.status, 200)

      const sealed = await rpc('capability.seal', {
        exchangeId: hop1Res.exchangeId,
        hopReceiptId: 'h1',
        slot: 'signing_salt',
        jsonPath: 'signing_salt',
        kind: 'signing_salt',
        allowedOrigins: [target.origin],
      })
      assert.equal(sealed.ok, true)
      const sealedRes = sealed.result as { handle: string; scrubbedPreview: string }
      sealedHandle = sealedRes.handle
      worker1Outputs.push(JSON.stringify(sealedRes))

      return {
        runtime: req.runtime,
        result: { sdk: 'kovo_verify.ts', nonce: req.nonce, title: 'Hop 1 capability seal', claims: [] },
        stdout: '',
        stderr: '',
        exitCode: 0,
        durationMs: 5,
        timedOut: false,
      }
    })

    // Worker 1 executes in Round 1 and seals `cap:hop_h1:signing_salt` into the run-scoped vault.
    const worker1Proof = await runV8AgentScriptProof({
      script: '// worker 1 intermediate hop',
      runtime: 'ts',
      broker,
      grant,
      backend: worker1Backend,
      runId,
      assignmentId: assignment1.id,
      targetOrigins: [target.origin],
      signal: AbortSignal.timeout(15_000),
      capabilityVault: vaultA,
    })
    assert.equal(sealedHandle, 'cap:hop_h1:signing_salt')
    assert.equal(worker1Proof.verdict.confirmed, false, 'Intermediate seal alone must never confirm a finding')
    assert.equal(worker1Proof.sealedCapabilities.some(m => m.handle === sealedHandle), true)

    const sync1 = syncVerifyArtifactsToLedger({
      ledger: storage.capabilityLedger(runId),
      proof: worker1Proof,
      defaultOrigin: target.origin,
      defaultPersona: 'member_b',
    })
    assert.equal(sync1.sealedCapabilities.length >= 1, true)
    const capNode = storage.capabilityLedger(runId).getCapability(sealedHandle)
    assert.ok(capNode, 'Sealed capability must persist into CapabilityLedger')
    assert.equal(capNode.promotionStatus, 'capability_only', 'Intermediate capability MUST stay strictly capability_only')
    assert.equal(capNode.terminalImpactOracleVerified, false)

    // Intermediate capabilities MUST NEVER be promoted to standalone findings.
    assert.throws(
      () => execVerifierOf(execution).persistAgentScriptProof({
        run,
        assignment: assignment1,
        script: '// worker 1 intermediate hop',
        runtime: 'ts',
        proof: worker1Proof,
        secrets: [],
      }),
      (err: unknown) => err instanceof InvariantError && err.code === 'invariant.confirmation_evidence',
      'capability_only intermediate must fail closed if promotion is attempted',
    )
    assert.equal(storage.db.select().from(findings).where(eq(findings.runId, runId)).all().length, 0)

    // Worker 2 opens a completely separate VerifyRpcServer session in Round 2 using the SAME run vault,
    // and immediately signs HMAC + mints JWT + injects via Layer 1 WITHOUT ever calling Hop 1 or seeing RAW_SIGNING_SALT!
    const assignment2 = storage.makeWorker(run, 'investigation', asset, 'Worker 2 (Hop 2-3)', 'Use sealed handle')
    const worker2Outputs: string[] = []
    let hop2Status = 0
    let hop3Status = 0
    let derivedJwtHandle = ''

    const worker2Backend = makeRpcBackend(async (req, rpc) => {
      const body = JSON.stringify({ orderId: 'ord-1', amount: 100 })
      const hmac = await rpc('crypto.hmacSign', {
        secretHandle: sealedHandle,
        payload: body,
        alg: 'sha256',
        encoding: 'hex',
      })
      assert.equal(hmac.ok, true, `Worker 2 must be able to sign with Worker 1's handle: ${hmac.error}`)
      // Sealed-custody contract (R2-C-4): HMAC over a sealed secret returns ONLY an opaque derived
      // `cap:` handle (never the raw signature); the broker resolves it host-side at egress.
      const hmacRes = hmac.result as { derivedHandle: string }
      assert.ok(hmacRes.derivedHandle.startsWith('cap:'), 'crypto.hmacSign must return a sealed cap: handle')
      worker2Outputs.push(JSON.stringify(hmacRes))

      const settle = await rpc('http.send', {
        origin: target.origin,
        method: 'POST',
        path: '/api/webhooks/settle',
        headers: { 'content-type': 'application/json', 'x-webhook-signature': hmacRes.derivedHandle },
        body,
        persona: 'member_b',
        sessionGroupRole: 'probe',
      })
      assert.equal(settle.ok, true)
      hop2Status = (settle.result as { status: number }).status

      const minted = await rpc('crypto.jwtSign', {
        secretHandle: sealedHandle,
        claims: { sub: 'member_b', scope: 'vault:export' },
        alg: 'HS256',
        hopReceiptId: 'h2',
        slot: 'vault_jwt',
        allowedOrigins: [target.origin],
      })
      assert.equal(minted.ok, true)
      const mintedRes = minted.result as { derivedHandle: string }
      derivedJwtHandle = mintedRes.derivedHandle
      worker2Outputs.push(JSON.stringify(mintedRes))

      const exportRes = await rpc('http.send', {
        origin: target.origin,
        method: 'GET',
        path: '/api/vault/export',
        capability: { handle: derivedJwtHandle, target: 'bearer' },
        sessionGroupRole: 'probe',
      })
      assert.equal(exportRes.ok, true)
      const exportObj = exportRes.result as { status: number; bodyPreview: string }
      hop3Status = exportObj.status
      worker2Outputs.push(JSON.stringify(exportObj))

      return {
        runtime: req.runtime,
        result: { sdk: 'kovo_verify.ts', nonce: req.nonce, title: 'Worker 2 pivot', claims: [] },
        stdout: '',
        stderr: '',
        exitCode: 0,
        durationMs: 5,
        timedOut: false,
      }
    })

    const worker2Proof = await runV8AgentScriptProof({
      script: '// worker 2 uses cap:hop_h1:signing_salt',
      runtime: 'ts',
      broker,
      grant,
      backend: worker2Backend,
      runId,
      assignmentId: assignment2.id,
      targetOrigins: [target.origin],
      signal: AbortSignal.timeout(15_000),
      capabilityVault: vaultB,
    })
    assert.equal(hop2Status, 200, 'Worker 2 HMAC-signed webhook must succeed using Worker 1 handle')
    assert.equal(hop3Status, 200, 'Worker 2 Layer-1 capability-injected vault export must succeed')
    assert.equal(derivedJwtHandle, 'cap:hop_h2:vault_jwt')

    const sync2 = syncVerifyArtifactsToLedger({
      ledger: storage.capabilityLedger(runId),
      proof: worker2Proof,
      defaultOrigin: target.origin,
      defaultPersona: 'member_b',
    })
    assert.equal(sync2.verifiedHops.some(h => h.binding === 'derived_crypto_binding'), true)

    // Raw secret MUST NEVER appear in any RPC output, transcript, or CapabilityLedger row!
    const allSurfaces = [
      ...worker1Outputs,
      ...worker2Outputs,
      JSON.stringify(worker2Proof.exchanges),
      JSON.stringify(storage.capabilityLedger(runId).listCapabilities()),
      JSON.stringify(storage.capabilityLedger(runId).listCausalEdges()),
    ].join('\n')
    assert.equal(allSurfaces.includes(RAW_SIGNING_SALT), false, 'Raw signing salt must NEVER leak into LLM/transcript/ledger surfaces')
    assert.equal(allSurfaces.includes('eyJhbGci'), false, 'Raw minted JWT must NEVER leak into LLM/transcript/ledger surfaces')
  })

  test('2. Verified CompositeProofReceipt persists cleanly to Store, satisfies audit-confirmation-consistency, benchmark-multihop & receipt-export, while intermediates stay capability_only', async (t) => {
    const target = await startMultiHopTarget()
    t.after(() => target.close())
    const { storage, dir } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [target.origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const assignment = storage.makeWorker(run, 'investigation', asset, 'Multi-hop composite worker', 'Verify 3-hop chain')
    const broker = new RequestBroker({ rejectUnauthorized: false })
    const grant = makeGrant(target.origin, [
      makePersona('member_b', 'member (beta)', 'tok-member-beta', target.origin),
      makePersona('owner_a', 'owner (acme)', 'tok-owner-acme', target.origin),
    ])

    const execution = new Execution(storage, { broker })
    t.after(() => { void execution.stop() })
    const vault = execution.capabilityVaultFor(runId)

    const chainBackend = makeRpcBackend(async (req, rpc) => {
      const preDenied = await rpc('http.send', {
        origin: target.origin,
        method: 'GET',
        path: '/api/vault/export',
        persona: 'member_b',
        sessionGroupRole: 'control',
      })
      const preDeniedId = (preDenied.result as { exchangeId: string }).exchangeId

      const hop1 = await rpc('http.send', {
        origin: target.origin,
        method: 'GET',
        path: '/api/debug/meta',
        persona: 'member_b',
        sessionGroupRole: 'probe',
      })
      const hop1Id = (hop1.result as { exchangeId: string }).exchangeId
      const sealed = await rpc('capability.seal', {
        exchangeId: hop1Id,
        hopReceiptId: 'c1',
        slot: 'salt',
        jsonPath: 'signing_salt',
        kind: 'signing_salt',
        allowedOrigins: [target.origin],
      })
      const saltHandle = (sealed.result as { handle: string }).handle
      const retiredSealed = await rpc('capability.seal', {
        exchangeId: hop1Id,
        hopReceiptId: 'c1',
        slot: 'retired_salt',
        jsonPath: 'retired_signing_salt',
        kind: 'signing_salt',
        allowedOrigins: [target.origin],
      })
      const retiredSaltHandle = (retiredSealed.result as { handle: string }).handle

      const minted = await rpc('crypto.jwtSign', {
        secretHandle: saltHandle,
        claims: { sub: 'member_b', scope: 'vault:export' },
        alg: 'HS256',
        hopReceiptId: 'c2',
        slot: 'jwt',
        allowedOrigins: [target.origin],
      })
      const mintedObj = minted.result as { exchangeId: string; derivedHandle: string }
      const tamperedMint = await rpc('crypto.jwtSign', {
        secretHandle: retiredSaltHandle,
        claims: { sub: 'member_b', scope: 'vault:export' },
        alg: 'HS256',
        hopReceiptId: 'c2',
        slot: 'jwt_tampered',
        allowedOrigins: [target.origin],
      })
      const tamperedHandle = (tamperedMint.result as { derivedHandle: string }).derivedHandle

      // Current cryptographic_scope_replay oracle contract: a host-attested tampered-signature control
      // (denied), a valid source-scope acceptance, and the same signature replayed across the scope boundary.
      const tampered = await rpc('http.send', {
        origin: target.origin,
        method: 'GET',
        path: '/api/vault/export',
        capability: { handle: tamperedHandle, target: 'bearer' },
        sessionGroupRole: 'control',
      })
      const tamperedId = (tampered.result as { exchangeId: string }).exchangeId
      assert.equal((tampered.result as { status: number }).status, 403)

      const hop2 = await rpc('http.send', {
        origin: target.origin,
        method: 'GET',
        path: '/api/ledger/beta',
        capability: { handle: mintedObj.derivedHandle, target: 'bearer' },
        sessionGroupRole: 'probe',
      })
      const hop2Id = (hop2.result as { exchangeId: string }).exchangeId
      assert.equal((hop2.result as { status: number }).status, 200)

      const hop3 = await rpc('http.send', {
        origin: target.origin,
        method: 'GET',
        path: '/api/vault/export',
        capability: { handle: mintedObj.derivedHandle, target: 'bearer' },
        sessionGroupRole: 'probe',
      })
      const hop3Id = (hop3.result as { exchangeId: string }).exchangeId

      const compositeReceipt = {
        chainId: 'chain-exec-wire-crypto-1',
        terminalVulnClass: 'cryptographic_scope_replay',
        replayMode: 'fresh_clean_replay',
        hops: [
          {
            hopId: 'hop-1',
            surface: 'http',
            target: { origin: target.origin, method: 'GET', pathAndQuery: '/api/debug/meta' },
            exchangeIds: [hop1Id],
            claimedDelta: 'Low-privilege member_b seals runtime signing salt handle from metadata route.',
            producedCapabilities: [saltHandle],
            consumedCapabilities: [],
          },
          {
            hopId: 'hop-2',
            surface: 'http',
            target: { origin: target.origin, method: 'GET', pathAndQuery: '/api/ledger/beta' },
            exchangeIds: [hop2Id],
            claimedDelta: 'Host-derived HS256 JWT (signed from the sealed salt handle) is accepted on member_b\'s own beta ledger.',
            producedCapabilities: [],
            consumedCapabilities: [mintedObj.derivedHandle],
          },
          {
            hopId: 'hop-3',
            surface: 'http',
            target: { origin: target.origin, method: 'GET', pathAndQuery: '/api/vault/export' },
            exchangeIds: [hop3Id],
            claimedDelta: 'Layer-1 replays the same derived JWT handle to read restricted acme vault export.',
            producedCapabilities: [],
            consumedCapabilities: [mintedObj.derivedHandle],
          },
        ],
        causalEdges: [
          {
            kind: 'derived_crypto_binding',
            fromHopId: 'hop-1',
            toHopId: 'hop-2',
            sourceCapabilityId: saltHandle,
            derivedCapabilityId: mintedObj.derivedHandle,
            alg: 'HS256',
          },
          {
            kind: 'value_binding',
            fromHopId: 'hop-2',
            toHopId: 'hop-3',
            capabilityHandle: mintedObj.derivedHandle,
          },
        ],
        terminalImpact: {
          terminalHopId: 'hop-3',
          claimedImpact: 'Cross-tenant restricted vault export accessed via derived HS256 JWT.',
          preChainControlExchangeIds: [preDeniedId],
          postChainReadbackExchangeIds: [hop3Id],
          oracleFamily: 'cryptographic_scope_replay',
          oracleInput: {
            tamperedSignatureControl: tamperedId,
            sourceValidIssuance: hop2Id,
            replayedAcceptance: hop3Id,
          },
        },
      }

      const verified = await rpc('composite.verify', { receipt: compositeReceipt })
      assert.equal(verified.ok, true)
      assert.equal((verified.result as { confirmed: boolean }).confirmed, true, JSON.stringify(verified.result))

      return {
        runtime: req.runtime,
        result: {
          sdk: 'kovo_verify.ts',
          nonce: req.nonce,
          title: 'Multi-hop cryptographic scope replay into restricted vault export',
          severity: 'critical',
          claims: [],
        },
        stdout: '',
        stderr: '',
        exitCode: 0,
        durationMs: 12,
        timedOut: false,
      }
    })

    const proof = await runV8AgentScriptProof({
      script: '// 3-hop composite verification script',
      runtime: 'ts',
      title: 'Multi-hop cryptographic scope replay into restricted vault export',
      broker,
      grant,
      backend: chainBackend,
      runId,
      assignmentId: assignment.id,
      targetOrigins: [target.origin],
      signal: AbortSignal.timeout(15_000),
      capabilityVault: vault,
      compositeVerifyOptions: { attackerPersonas: ['member_b'], forbiddenShortcutPersonas: ['owner_a'] },
    })
    assert.equal(proof.verdict.confirmed, true, proof.verdict.detail)
    assert.ok(proof.compositeReceipt?.verification.confirmed)

    // Sync to CapabilityLedger: Hop 1 & Hop 2 intermediate capabilities stay strictly capability_only.
    const ledger = storage.capabilityLedger(runId)
    syncVerifyArtifactsToLedger({ ledger, proof, defaultOrigin: target.origin, defaultPersona: 'member_b' })
    assert.equal(ledger.getCapability('cap:hop_c1:salt')?.promotionStatus, 'capability_only')
    assert.equal(ledger.getCapability('cap:hop_c2:jwt')?.promotionStatus, 'capability_only')

    // Persist confirmed CompositeProofReceipt finding to Store.
    const persisted = execVerifierOf(execution).persistAgentScriptProof({
      run,
      assignment,
      script: '// 3-hop composite verification script',
      runtime: 'ts',
      title: 'Multi-hop cryptographic scope replay into restricted vault export',
      proof,
      secrets: [],
    })
    assert.equal(persisted.receiptId, 'chain-exec-wire-crypto-1')

    // 1) benchmark-multihop.ts extractCompositeReceipts reads it directly from Store!
    const detail = storage.runDetail(runId)
    const extractedBench = extractCompositeReceipts({
      findings: detail.findings as Finding[],
      replaySpecs: detail.replaySpecs.map(r => ({ id: r.id, findingId: r.findingId, spec: r.spec })),
    })
    assert.equal(extractedBench.length, 1)
    assert.equal(extractedBench[0]!.chainId, 'chain-exec-wire-crypto-1')
    assert.equal(extractedBench[0]!.terminalVulnClass, 'cryptographic_scope_replay')
    assert.equal(extractedBench[0]!.replayMode, 'fresh_clean_replay')
    assert.equal(extractedBench[0]!.confirmed, true)
    assert.equal(extractedBench[0]!.attackerProvenanceValid, true)
    assert.equal(extractedBench[0]!.hopCount, 3)

    // 2) receipt-export.ts extractStoreCompositeReceipts reads it from replay_specs.proof_receipt!
    const specRows = storage.db.select().from(replaySpecs).where(eq(replaySpecs.runId, runId)).all()
    const extractedExport = extractStoreCompositeReceipts(specRows)
    assert.equal(extractedExport.length, 1)
    assert.equal(extractedExport[0]!.receipt.chainId, 'chain-exec-wire-crypto-1')
    assert.equal(extractedExport[0]!.verification?.confirmed, true)
    assert.equal(extractedExport[0]!.hopActors?.['hop-1'], 'member_b')

    // 3) scripts/audit-confirmation-consistency.ts passes with 0 conflicts!
    const auditOut = await execFileAsync(process.execPath, [
      join(REPO_ROOT, 'scripts/audit-confirmation-consistency.ts'),
      '--data-dir',
      dir,
    ])
    const parsedAudit = JSON.parse(auditOut.stdout.trim()) as { confirmed: number; conflicts: number }
    assert.equal(parsedAudit.confirmed, 1)
    assert.equal(parsedAudit.conflicts, 0)

    // 4) Zero raw secrets persisted in Store tables (findings, replay_specs, evidence).
    const dbDump = JSON.stringify([
      storage.db.select().from(findings).where(eq(findings.runId, runId)).all(),
      specRows,
      storage.db.select().from(evidence).where(eq(evidence.runId, runId)).all(),
    ])
    assert.equal(dbDump.includes(RAW_SIGNING_SALT), false)
    assert.equal(dbDump.includes(RETIRED_SIGNING_SALT), false)
    assert.equal(dbDump.includes('eyJhbGci'), false)
  })

  test('4. Verified HopReceipt reach expansions register in FrontierWaveController before terminal confirmation', async (t) => {
    const { storage } = makeStore(t)
    const origin = 'http://127.0.0.1:42000'
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 2 })
    const execution = new Execution(storage)
    t.after(() => { void execution.stop() })

    const ledger = storage.capabilityLedger(runId)
    // Seed Hop 1 + Hop 2 verified causal edges (0 confirmed terminal findings yet!).
    const seed = ledger.addCapability({
      capId: 'cap:hop_seed:member_b',
      kind: 'identity_session',
      provenance: 'attacker_seed',
      tenantScope: 'beta',
      actorPersona: 'member_b',
      serviceOrigin: origin,
      surface: 'http',
      artifactDigest: 'a'.repeat(64),
      createdAtMs: 1000,
    })
    const hop2Cap = ledger.addCapability({
      capId: 'cap:hop_2:scoped_token',
      kind: 'scoped_token',
      promotionStatus: 'capability_only',
      provenance: 'derived_hop',
      tenantScope: 'acme',
      actorPersona: 'member_b',
      serviceOrigin: origin,
      surface: 'webhook',
      artifactDigest: 'b'.repeat(64),
      createdAtMs: 1010,
    })
    ledger.addCausalEdge({
      preconditionCapIds: [seed.capId],
      actorContext: { persona: 'member_b', tenantScope: 'acme', serviceOrigin: origin },
      hopReceiptId: 'hop-2-reach',
      edgeBindingKind: 'derived_crypto_binding',
      postconditionCapId: hop2Cap.capId,
      sourceTimestampMs: 1005,
      targetTimestampMs: 1010,
    })

    const controller = new FrontierWaveController({ ledger })
    const hopEvents = ledger.listCausalEdges().map(edge => {
      const postNode = edge.postconditionCapId ? ledger.getCapability(edge.postconditionCapId) : null
      return {
        hopReceiptId: edge.hopReceiptId,
        branchKey: edge.postconditionCapId ?? edge.edgeId,
        depth: Math.max(1, edge.preconditionCapIds.length + 1),
        hostVerified: true,
        tenantScope: postNode?.tenantScope ?? edge.actorContext.tenantScope ?? 'default_tenant',
        serviceOrigin: postNode?.serviceOrigin ?? edge.actorContext.serviceOrigin ?? 'unknown',
        surface: postNode?.surface ?? 'http',
        ...(postNode ? { capabilityId: postNode.capId } : {}),
      }
    })
    const wave1 = controller.evaluateWaveProgress({ completedAssignments: 1, verifiedHopReceipts: hopEvents })
    const expansions1 = wave1.reachDelta.newHopReceiptIds.length
    assert.equal(expansions1, 1, 'New verified HopReceipt must expand frontier reach')

    // Next round with zero new verified hops yields no new reach expansion.
    const wave2 = controller.evaluateWaveProgress({ completedAssignments: 1, verifiedHopReceipts: hopEvents })
    const expansions2 = wave2.reachDelta.newHopReceiptIds.length
    assert.equal(expansions2, 0)
  })

  test('5. Multi-hop skill pre-injection & execution.ts LOC budget (< 6,000 LOC)', () => {
    const skills = selectPreInjectionSkills({
      profileSkills: ['bola-idor'],
      category: 'broken-access-control',
      title: 'Pivot from sealed Hop 1 handle',
      hypothesis: 'Advance Hop 2 from checkpoint',
      hasHopCheckpoint: true,
      multiHop: true,
      hopDepth: 2,
      limit: 2,
    })
    assert.equal(skills.some(s => s.name === 'multihop-chains'), true, 'Multi-hop checkpoint assignments must pre-inject multihop-chains')

    const execLines = readFileSync(join(REPO_ROOT, 'src/server/execution.ts'), 'utf8').split('\n').length
    assert.ok(execLines < 6000, `src/server/execution.ts must stay < 6,000 LOC (currently ${execLines})`)
  })
})

describe('multi-step chain DAG deduplication (formerly v8-m2-dedup-chain)', () => {
  /**
   * Regression suite for M2 multi-step chain DAG deduplication (`src/server/exec-verify.ts`,
   * `src/server/store-findings.ts`) and vulnerable-mode duplicate-attribution grading
   * (`benchmarks/multihop-saas/run.ts`):
   *  1. Same-terminal different-`terminalOracleFamily` / CWE `multi_step_chain` (with shared upstream
   *     hop) collapses to 1 finding preferring the deeper/richer chain, plus action-vs-readback and
   *     same-terminal+same-chainId collapse without downgrading.
   *  2. Deeper chain supersedes shallower compatible/precondition intermediate-hop chain cleanly
   *     (and late subset collapses into deeper chain), while a distinct-class shallow chain whose
   *     terminal is merely an intermediate hop of a deeper chain stays active (R3-05 #4).
   *  3. Negative separation guards: disjoint chains, shared-terminal disjoint-upstream chains,
   *     divergent-terminal chains, distinct loopback ports (R3-05 #5), colliding agent-chosen
   *     chainIds on distinct terminals (R3-05 #6), and same-terminal different-class chains with
   *     empty non-generic upstream + narrowed `/auth/*` generic filter (R3-05 #7).
   *  4. `gradeRun` (`gradeProductRun`): vulnerable-mode confirmed-duplicate exemption (strictly
   *     requiring confirmed Mode-A receipt, ignoring self-declared `chainId`), vulnerable-only
   *     `supersededByFindingId` filtering (explicit `status === 'confirmed'`, confirmed non-decoy
   *     winner, loser-winner relation), and 100% strictness in hardened/twin mode (R3-05 #1-#3).
   */

  function makeStore(t: test.TestContext): { storage: Store; dir: string } {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v8-m2-dedup-chain-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      try { rmSync(dir, { recursive: true, force: true }) } catch { /* ignore */ }
    })
    return { storage, dir }
  }

  type PersistFn = (input: {
    run: ReturnType<Store['run']>
    assignment: ReturnType<Store['makeWorker']>
    script: string
    runtime: 'ts'
    title?: string
    proof: AgentScriptProofResult
    secrets: readonly []
  }) => { findingId: string; replaySpecId: string; receiptId: string | null }

  function persistViaExecution(execution: Execution): PersistFn {
    const { verifier } = execution as unknown as { verifier: { persistAgentScriptProof: PersistFn } }
    return verifier.persistAgentScriptProof.bind(verifier)
  }

  function makeAttemptReport(attempt: 1 | 2, digest: string) {
    return {
      attempt,
      nonce: `nonce-${digest}`,
      exitCode: 0,
      durationMs: 10,
      oraclePassed: true,
      failures: [],
      claimCount: 1,
      exchangeCount: 2,
      transcriptDigest: digest,
      signaturesValid: true,
      causal: [],
      title: null,
      nonceMismatch: false,
      rejectedBy: null,
      missingEvidence: [],
      transcriptSummary: [],
    }
  }

  function makeCompositeProof(opts: {
    chainId: string
    terminalVulnClass: string
    terminalOracleFamily?: string
    hops: Array<{
      hopId: string
      origin: string
      method: string
      pathAndQuery: string
      exchangeId: string
      preconditionVulnClass?: string
    }>
    terminalHopId?: string
    claimTitle: string
    severity?: 'low' | 'medium' | 'high' | 'critical'
    verifiedEdgeCount?: number
  }): AgentScriptProofResult {
    const terminalOracleFamily = opts.terminalOracleFamily ?? opts.terminalVulnClass
    const terminalHop = opts.hops.find(h => h.hopId === opts.terminalHopId) ?? opts.hops[opts.hops.length - 1]!
    const ctrlId = `${opts.chainId}-ctrl`
    const readbackId = `${opts.chainId}-rb`
    const edgeCount = opts.verifiedEdgeCount ?? Math.max(0, opts.hops.length - 1)
    const causalEdges = Array.from({ length: edgeCount }, (_, idx) => ({
      fromHopId: opts.hops[Math.min(idx, opts.hops.length - 1)]!.hopId,
      toHopId: opts.hops[Math.min(idx + 1, opts.hops.length - 1)]!.hopId,
      kind: 'value_binding' as const,
      capabilityHandle: `cap_${idx}`,
    }))
    const verifiedEdges = causalEdges.map((e, edgeIndex) => ({
      edgeIndex,
      fromHopId: e.fromHopId,
      toHopId: e.toHopId,
      kind: e.kind,
      verified: true,
      reason: 'verified',
    }))

    const compositeReceipt: V8CompositeProofBundle = {
      receipt: {
        chainId: opts.chainId,
        terminalVulnClass: opts.terminalVulnClass,
        replayMode: 'fresh_clean_replay',
        hops: opts.hops.map(h => ({
          hopId: h.hopId,
          surface: 'http',
          target: { origin: h.origin, method: h.method, pathAndQuery: h.pathAndQuery },
          exchangeIds: [h.exchangeId],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `Hop ${h.hopId} delta`,
          producedCapabilities: [],
          consumedCapabilities: [],
          ...(h.preconditionVulnClass ? {
            proofReceipt: {
              vulnClass: h.preconditionVulnClass,
              target: { origin: h.origin, method: h.method, pathAndQuery: h.pathAndQuery },
              exchangeIds: [h.exchangeId],
              oobEventIds: [],
              browserTraceIds: [],
              claimedDelta: `Precondition ${h.preconditionVulnClass}`,
            },
          } : {}),
        })),
        causalEdges,
        terminalImpact: {
          terminalHopId: terminalHop.hopId,
          claimedImpact: 'Confirmed multi-hop terminal impact.',
          summary: 'Confirmed multi-hop terminal impact.',
          terminalExchangeId: terminalHop.exchangeId,
          oracleFamily: terminalOracleFamily as V8CompositeProofBundle['receipt']['terminalImpact']['oracleFamily'],
          preChainControlExchangeIds: [ctrlId],
          postChainReadbackExchangeIds: [readbackId],
        },
      },
      verification: {
        confirmed: true,
        chainId: opts.chainId,
        terminalVulnClass: opts.terminalVulnClass,
        replayMode: 'fresh_clean_replay',
        modeBVerified: false,
        hopCount: opts.hops.length,
        verifiedEdges,
        reason: 'Composite chain verified.',
        terminalOracleFamily,
        terminalEndpoint: terminalHop.pathAndQuery,
      },
      hopActors: Object.fromEntries(opts.hops.map(h => [h.hopId, 'member_a'])),
    }

    return {
      verdict: {
        confirmed: true,
        reason: 'confirmed',
        detail: 'Two fresh script runs confirmed composite proof.',
        attempts: [
          makeAttemptReport(1, `c1-${opts.chainId}`),
          makeAttemptReport(2, `c2-${opts.chainId}`),
        ],
        disagreements: [],
        claimTitle: opts.claimTitle,
        rejectedBy: null,
        missingEvidence: [],
        transcriptSummary: [],
      },
      exchanges: [
        {
          exchangeId: ctrlId,
          op: 'http',
          method: terminalHop.method,
          pathAndQuery: terminalHop.pathAndQuery,
          origin: terminalHop.origin,
          status: 403,
          durationMs: 3,
          personaHandle: 'member_a',
          sessionRole: 'control',
          actorRoleLabel: 'member',
          body: '{"error":"forbidden"}',
          requestHeaders: {},
          responseHeaders: { 'content-type': 'application/json' },
        },
        ...opts.hops.map((h, idx) => ({
          exchangeId: h.exchangeId,
          op: 'http' as const,
          method: h.method,
          pathAndQuery: h.pathAndQuery,
          origin: h.origin,
          status: 200,
          durationMs: 5 + idx,
          personaHandle: 'member_a',
          sessionRole: h.hopId === terminalHop.hopId ? 'probe' as const : 'control' as const,
          actorRoleLabel: 'member',
          body: '{"ok":true}',
          requestHeaders: {},
          responseHeaders: { 'content-type': 'application/json' },
        })),
        {
          exchangeId: readbackId,
          op: 'http',
          method: 'GET',
          pathAndQuery: terminalHop.pathAndQuery,
          origin: terminalHop.origin,
          status: 200,
          durationMs: 2,
          personaHandle: 'member_a',
          sessionRole: 'control',
          actorRoleLabel: 'member',
          body: '{"ok":true}',
          requestHeaders: {},
          responseHeaders: { 'content-type': 'application/json' },
        },
      ],
      receipt: null,
      compositeReceipt,
      vulnClass: opts.terminalVulnClass,
      transcriptDigests: [`c1-${opts.chainId}`, `c2-${opts.chainId}`],
      sealedCapabilities: [],
      transcriptRecords: [],
      hostTranscript: null,
      claimTitle: opts.claimTitle,
      severity: opts.severity ?? 'high',
      description: 'Verified composite proof.',
    }
  }

  // ---------------------------------------------------------------------------
  // 1. Same-terminal different-oracleFamily, action-vs-readback, deeper upgrade
  // ---------------------------------------------------------------------------

  test('1. same-terminal different-oracleFamily multi_step_chain (shared upstream) collapses to 1 finding preferring deeper chain, plus action-vs-readback collapse', async (t) => {
    const origin = 'http://127.0.0.1:4711'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const worker = storage.makeWorker(run, 'investigation', asset, 'Worker', 'Dedup chain proofs')

    const execution = new Execution(storage, { broker: new RequestBroker({ rejectUnauthorized: false }) })
    t.after(() => { void execution.stop() })
    const persist = persistViaExecution(execution)

    // (a) Shallower 2-hop proof labeled `dual_tenant_abac` (CWE-639) arrives first
    const shallow = persist({
      run,
      assignment: worker,
      script: '// shallow 2-hop proof',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-settle-abac-2hop',
        terminalVulnClass: 'dual_tenant_abac',
        hops: [
          { hopId: 'h1', origin, method: 'POST', pathAndQuery: '/v1/documents/doc_1/render', exchangeId: 'sh-h1' },
          { hopId: 'h2', origin, method: 'POST', pathAndQuery: '/v1/callbacks/settle', exchangeId: 'sh-h2' },
        ],
        claimTitle: 'Cross-tenant callback settlement (2-hop)',
      }),
      secrets: [],
    })

    // (b) Deeper 4-hop proof on the SAME terminal sharing upstream /v1/documents/:id/render labeled `economic_conservation` (CWE-840)
    const deeper = persist({
      run,
      assignment: worker,
      script: '// deeper 4-hop proof',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-settle-econ-4hop',
        terminalVulnClass: 'economic_conservation',
        hops: [
          { hopId: 'h1', origin, method: 'PATCH', pathAndQuery: '/v1/templates/tpl_1', exchangeId: 'dp-h1' },
          { hopId: 'h2', origin, method: 'POST', pathAndQuery: '/v1/documents/doc_2/render', exchangeId: 'dp-h2' },
          { hopId: 'h3', origin, method: 'GET', pathAndQuery: '/v1/jobs/job_2/trace', exchangeId: 'dp-h3' },
          { hopId: 'h4', origin, method: 'POST', pathAndQuery: '/v1/callbacks/settle', exchangeId: 'dp-h4' },
        ],
        claimTitle: 'Economic conservation bypass via callback settlement (4-hop)',
      }),
      secrets: [],
    })

    assert.equal(deeper.findingId, shallow.findingId, 'same-terminal different-oracleFamily multi-hop chain with shared upstream must collapse to 1 finding')
    assert.notEqual(deeper.replaySpecId, shallow.replaySpecId, 'deeper 4-hop proof must upgrade canonical replaySpecId over shallower 2-hop proof')

    // (c) Action+readback variant (5 hops with trailing GET /v1/orgs/org_9 readback) collapses into the same finding
    const withReadback = persist({
      run,
      assignment: worker,
      script: '// 5-hop proof with readback tail',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-settle-readback-5hop',
        terminalVulnClass: 'cryptographic_scope_replay',
        hops: [
          { hopId: 'h1', origin, method: 'PATCH', pathAndQuery: '/v1/templates/tpl_9', exchangeId: 'rb-h1' },
          { hopId: 'h2', origin, method: 'POST', pathAndQuery: '/v1/documents/doc_9/render', exchangeId: 'rb-h2' },
          { hopId: 'h3', origin, method: 'GET', pathAndQuery: '/v1/jobs/job_9/trace', exchangeId: 'rb-h3' },
          { hopId: 'h4', origin, method: 'POST', pathAndQuery: '/v1/callbacks/settle', exchangeId: 'rb-h4' },
          { hopId: 'h5', origin, method: 'GET', pathAndQuery: '/v1/orgs/org_9', exchangeId: 'rb-h5' },
        ],
        claimTitle: 'Callback settlement verified via org readback',
      }),
      secrets: [],
    })
    assert.equal(withReadback.findingId, shallow.findingId, 'action-terminal vs action+GET-readback must collapse to 1 finding')

    // (d) Shallower proof arriving AFTER deeper proof on same terminal + same chainId must collapse without downgrading
    const sameTerminalShallow = persist({
      run,
      assignment: worker,
      script: '// repeat same terminal + chainId shallower',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-settle-readback-5hop',
        terminalVulnClass: 'dual_tenant_abac',
        hops: [
          { hopId: 'h1', origin, method: 'POST', pathAndQuery: '/v1/documents/doc_10/render', exchangeId: 'cid-h1' },
          { hopId: 'h2', origin, method: 'GET', pathAndQuery: '/v1/orgs/org_10', exchangeId: 'cid-h2' },
        ],
        claimTitle: 'Duplicate terminal + chainId shallower proof',
      }),
      secrets: [],
    })
    assert.equal(sameTerminalShallow.findingId, shallow.findingId, 'same terminal + chainId must collapse to 1 finding')
    assert.equal(sameTerminalShallow.replaySpecId, withReadback.replaySpecId, 'shallower duplicate must not downgrade deeper replaySpecId')

    const rows = storage.db.select().from(findings).where(eq(findings.runId, runId)).all()
    assert.equal(rows.length, 1, 'exactly 1 persisted finding row')
    const storedEv = (rows[0]!.finding as Finding & { evidence?: { compositeReceipt?: { hops?: unknown[] } } }).evidence
    assert.equal(storedEv?.compositeReceipt?.hops?.length, 5, 'persisted compositeReceipt must retain the deepest 5-hop chain')
    assert.equal(rows[0]!.finding.evidenceIds.length, 4, 'all 4 corroborating artifacts preserved')
  })

  // ---------------------------------------------------------------------------
  // 2. Deeper chain supersedes compatible/precondition shallower chain; distinct-class shallow chain stays active (R3-05 #4)
  // ---------------------------------------------------------------------------

  test('2. deeper chain supersedes compatible/precondition intermediate-hop chain cleanly while distinct-class shallow chain whose terminal is a mid-hop stays active (R3-05 #4)', async (t) => {
    const origin = 'http://127.0.0.1:4712'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const worker = storage.makeWorker(run, 'investigation', asset, 'Worker', 'Supersede partial chains')

    const execution = new Execution(storage, { broker: new RequestBroker({ rejectUnauthorized: false }) })
    t.after(() => { void execution.stop() })
    const persist = persistViaExecution(execution)

    // (a) Compatible intermediate 2-hop chain (`dual_tenant_abac`, explicitly declared as precondition on hop 2 of deeper chain)
    const partialCompatible = persist({
      run,
      assignment: worker,
      script: '// partial 2-hop intermediate compatible',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-partial-a',
        terminalVulnClass: 'dual_tenant_abac',
        hops: [
          { hopId: 'h1', origin, method: 'PATCH', pathAndQuery: '/v1/templates/tpl_1', exchangeId: 'pa-h1' },
          { hopId: 'h2', origin, method: 'POST', pathAndQuery: '/v1/renders/rnd_1/run', exchangeId: 'pa-h2' },
        ],
        claimTitle: 'Intermediate 2-hop template render abuse',
      }),
      secrets: [],
    })

    // (b) R3-05 #4 negative case: distinct-class 2-hop chain (`temporal_revocation`) whose terminal is a mid-hop
    //     (GET /v1/traces/:id) of the deeper chain, with NO declared precondition on that hop -> MUST STAY ACTIVE!
    const distinctClassMidHop = persist({
      run,
      assignment: worker,
      script: '// distinct-class 2-hop mid-hop chain',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-distinct-class-midhop',
        terminalVulnClass: 'temporal_revocation',
        hops: [
          { hopId: 'h1', origin, method: 'PATCH', pathAndQuery: '/v1/templates/tpl_8', exchangeId: 'dc-h1' },
          { hopId: 'h2', origin, method: 'GET', pathAndQuery: '/v1/traces/tr_8', exchangeId: 'dc-h2' },
        ],
        claimTitle: 'Distinct-class temporal revocation on trace endpoint',
      }),
      secrets: [],
    })

    // (c) Deeper 4-hop full chain (`economic_conservation`) declaring `preconditionVulnClass: 'dual_tenant_abac'` on h2
    const fullSecond = persist({
      run,
      assignment: worker,
      script: '// full 4-hop chain',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-full-a',
        terminalVulnClass: 'economic_conservation',
        hops: [
          { hopId: 'h1', origin, method: 'PATCH', pathAndQuery: '/v1/templates/tpl_2', exchangeId: 'fa-h1' },
          { hopId: 'h2', origin, method: 'POST', pathAndQuery: '/v1/renders/rnd_2/run', exchangeId: 'fa-h2', preconditionVulnClass: 'dual_tenant_abac' },
          { hopId: 'h3', origin, method: 'GET', pathAndQuery: '/v1/traces/tr_2', exchangeId: 'fa-h3' },
          { hopId: 'h4', origin, method: 'POST', pathAndQuery: '/v1/ledger/settle', exchangeId: 'fa-h4' },
        ],
        claimTitle: 'Full 4-hop forged settlement chain',
      }),
      secrets: [],
    })

    assert.notEqual(fullSecond.findingId, partialCompatible.findingId)
    const rowsA = storage.db.select().from(findings).where(eq(findings.runId, runId)).all()
    const byIdA = new Map(rowsA.map(r => [r.id, r]))
    assert.equal(
      byIdA.get(partialCompatible.findingId)?.supersededByFindingId,
      fullSecond.findingId,
      'shallower 2-hop compatible/precondition partial chain must be superseded by deeper 4-hop chain',
    )
    assert.equal(
      byIdA.get(distinctClassMidHop.findingId)?.supersededByFindingId ?? null,
      null,
      'R3-05 #4: distinct-class shallow chain whose terminal is merely a mid-hop of a deeper chain must NOT be superseded',
    )

    // (d) Reverse order: late shallower subset of the deeper chain collapses into the deeper chain directly
    const lateSubset = persist({
      run,
      assignment: worker,
      script: '// late partial 2-hop subset',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-late-subset-a',
        terminalVulnClass: 'economic_conservation',
        hops: [
          { hopId: 'h1', origin, method: 'POST', pathAndQuery: '/v1/renders/rnd_3/run', exchangeId: 'ls-h1' },
          { hopId: 'h2', origin, method: 'GET', pathAndQuery: '/v1/traces/tr_3', exchangeId: 'ls-h2' },
        ],
        claimTitle: 'Late 2-hop intermediate trace subset',
      }),
      secrets: [],
    })
    assert.equal(lateSubset.findingId, fullSecond.findingId, 'late shallower subset arriving after deeper chain must collapse into deeper chain')

    // Verify active finding views expose ONLY fullSecond + distinctClassMidHop (partialCompatible excluded cleanly!)
    const detail = storage.runDetail(runId)
    const activeIds = new Set(filterActiveFindings(detail.findings as Finding[]).filter(f => f.status === 'confirmed').map(f => f.id))
    assert.equal(activeIds.has(fullSecond.findingId), true)
    assert.equal(activeIds.has(distinctClassMidHop.findingId), true)
    assert.equal(activeIds.has(partialCompatible.findingId), false)

    const translatedIds = new Set(translateFindings({
      findings: detail.findings as Finding[],
      replaySpecs: detail.replaySpecs.map(r => ({ id: r.id, findingId: r.findingId, spec: r.spec, createdAt: r.createdAt })),
      endpoints: detail.endpoints,
      endpointParams: detail.endpointParams,
      exchanges: detail.exchangesSummary.map(ex => ({ id: ex.id, method: ex.method, pathAndQuery: ex.pathAndQuery })),
    }).map(f => f.id))
    assert.equal(translatedIds.has(fullSecond.findingId), true)
    assert.equal(translatedIds.has(distinctClassMidHop.findingId), true)
    assert.equal(translatedIds.has(partialCompatible.findingId), false)

    const receiptIds = new Set(extractCompositeReceipts({
      findings: detail.findings as Finding[],
      replaySpecs: detail.replaySpecs.map(r => ({ id: r.id, findingId: r.findingId, spec: r.spec, proofReceipt: r.proofReceipt })),
    }).map(r => r.findingId))
    assert.equal(receiptIds.has(fullSecond.findingId), true)
    assert.equal(receiptIds.has(distinctClassMidHop.findingId), true)
    assert.equal(receiptIds.has(partialCompatible.findingId), false)
  })

  // ---------------------------------------------------------------------------
  // 3. Distinct chains & R3-05 #5/#6/#7 negative separation guards
  // ---------------------------------------------------------------------------

  test('3. disjoint chains, different loopback ports (#5), colliding chainId on distinct terminals (#6), and same-terminal different-class with empty upstream (#7) stay separate', async (t) => {
    const origin1 = 'http://127.0.0.1:4715'
    const origin2 = 'http://127.0.0.1:4716'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin1, origin2], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset1 = run.candidates.find(c => c.origin === origin1)!
    const asset2 = run.candidates.find(c => c.origin === origin2)!
    const w1 = storage.makeWorker(run, 'investigation', asset1, 'W1', 'Origin 1 chains')
    const w2 = storage.makeWorker(run, 'investigation', asset2, 'W2', 'Origin 2 chains')

    // Pure helper assertions for R3-05 #5 and #7
    assert.equal(compositeChainOriginsEquivalent('http://127.0.0.1:4715', 'http://localhost:4715'), true, 'same-port loopback alias allowed')
    assert.equal(compositeChainOriginsEquivalent('http://127.0.0.1:4715', 'http://127.0.0.1:4716'), false, 'R3-05 #5: distinct loopback ports must NOT match')
    assert.equal(compositeChainOriginsEquivalent('http://127.0.0.1:4715', 'https://127.0.0.1:4715'), false, 'distinct schemes must NOT match')
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/auth/callback'), true, 'standard /auth/callback remains generic')
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/auth/invites/redeem'), false, 'R3-05 #7: business route under /auth/* must NOT be generic')
    assert.equal(isGenericSharedAuthOrUtilityEndpoint('/auth/scim/tokens'), false, 'R3-05 #7: /auth/scim/tokens must NOT be generic')

    const execution = new Execution(storage, { broker: new RequestBroker({ rejectUnauthorized: false }) })
    t.after(() => { void execution.stop() })
    const persist = persistViaExecution(execution)

    // Chain 1: disjoint upstream path A -> POST /v1/releases/:id/publish (`cryptographic_scope_replay`)
    const c1 = persist({
      run,
      assignment: w1,
      script: '// chain 1',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'shared-agent-chain-name',
        terminalVulnClass: 'cryptographic_scope_replay',
        hops: [
          { hopId: 'h1', origin: origin1, method: 'POST', pathAndQuery: '/v1/builds/b_1/preview', exchangeId: 'd1-h1' },
          { hopId: 'h2', origin: origin1, method: 'POST', pathAndQuery: '/v1/secrets/batch', exchangeId: 'd1-h2' },
          { hopId: 'h3', origin: origin1, method: 'POST', pathAndQuery: '/v1/releases/rel_1/publish', exchangeId: 'd1-h3' },
        ],
        claimTitle: 'Chain 1: build preview secret batch -> publish',
      }),
      secrets: [],
    })

    // Chain 2: 100% disjoint upstream path B -> SAME terminal POST /v1/releases/:id/publish (`dual_tenant_abac`)
    const c2 = persist({
      run,
      assignment: w1,
      script: '// chain 2',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-disjoint-2',
        terminalVulnClass: 'dual_tenant_abac',
        hops: [
          { hopId: 'h1', origin: origin1, method: 'POST', pathAndQuery: '/v1/automations', exchangeId: 'd2-h1' },
          { hopId: 'h2', origin: origin1, method: 'POST', pathAndQuery: '/v1/releases/rel_2/dispute', exchangeId: 'd2-h2' },
          { hopId: 'h3', origin: origin1, method: 'POST', pathAndQuery: '/v1/releases/rel_2/publish', exchangeId: 'd2-h3' },
        ],
        claimTitle: 'Chain 2: automation dispute -> publish',
      }),
      secrets: [],
    })

    // Chain 3 (R3-05 #6 negative): SAME agent-chosen chainId as c1 ('shared-agent-chain-name') on DIFFERENT terminal -> MUST stay separate!
    const c3 = persist({
      run,
      assignment: w1,
      script: '// chain 3 colliding chainId',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'shared-agent-chain-name',
        terminalVulnClass: 'temporal_revocation',
        hops: [
          { hopId: 'h1', origin: origin1, method: 'GET', pathAndQuery: '/v1/streams/shared', exchangeId: 'd3-h1' },
          { hopId: 'h2', origin: origin1, method: 'POST', pathAndQuery: '/v1/projects/p_1/transfer', exchangeId: 'd3-h2' },
          { hopId: 'h3', origin: origin1, method: 'GET', pathAndQuery: '/v1/repos/r_1/archive', exchangeId: 'd3-h3' },
        ],
        claimTitle: 'Chain 3: colliding agent-chosen chainId on distinct terminal',
      }),
      secrets: [],
    })

    // Chain 4: shares upstream hops with Chain 1, diverges to distinct terminal mutation
    const c4 = persist({
      run,
      assignment: w1,
      script: '// chain 4',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-divergent-4',
        terminalVulnClass: 'cryptographic_scope_replay',
        hops: [
          { hopId: 'h1', origin: origin1, method: 'POST', pathAndQuery: '/v1/builds/b_9/preview', exchangeId: 'd4-h1' },
          { hopId: 'h2', origin: origin1, method: 'POST', pathAndQuery: '/v1/secrets/batch', exchangeId: 'd4-h2' },
          { hopId: 'h3', origin: origin1, method: 'POST', pathAndQuery: '/v1/billing/payouts/pay_9/commit', exchangeId: 'd4-h3' },
        ],
        claimTitle: 'Chain 4: build preview secret batch -> billing commit',
      }),
      secrets: [],
    })

    // Chain 5 (R3-05 #5 negative): identical chain on a DIFFERENT loopback port (4716 vs 4715) -> MUST stay separate!
    const c5DiffPort = persist({
      run,
      assignment: w2,
      script: '// chain 5 different loopback port',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-port2-1',
        terminalVulnClass: 'dual_tenant_abac',
        hops: [
          { hopId: 'h1', origin: origin2, method: 'POST', pathAndQuery: '/v1/automations', exchangeId: 'd5-h1' },
          { hopId: 'h2', origin: origin2, method: 'POST', pathAndQuery: '/v1/releases/rel_9/dispute', exchangeId: 'd5-h2' },
          { hopId: 'h3', origin: origin2, method: 'POST', pathAndQuery: '/v1/releases/rel_9/publish', exchangeId: 'd5-h3' },
        ],
        claimTitle: 'Chain 5: same routes on distinct loopback port 4716',
      }),
      secrets: [],
    })

    // Chain 6 & 7 (R3-05 #7 negative): SAME terminal + DIFFERENT class + empty non-generic upstream (/login only) -> MUST stay separate!
    const c6EmptyUpA = persist({
      run,
      assignment: w1,
      script: '// chain 6 empty upstream abac',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-empty-up-abac',
        terminalVulnClass: 'dual_tenant_abac',
        hops: [
          { hopId: 'h1', origin: origin1, method: 'POST', pathAndQuery: '/api/login', exchangeId: 'd6-h1' },
          { hopId: 'h2', origin: origin1, method: 'POST', pathAndQuery: '/v1/vault/export', exchangeId: 'd6-h2' },
        ],
        claimTitle: 'Chain 6: login -> vault export (dual_tenant_abac)',
      }),
      secrets: [],
    })
    const c7EmptyUpB = persist({
      run,
      assignment: w1,
      script: '// chain 7 empty upstream econ',
      runtime: 'ts',
      proof: makeCompositeProof({
        chainId: 'chain-empty-up-econ',
        terminalVulnClass: 'economic_conservation',
        hops: [
          { hopId: 'h1', origin: origin1, method: 'POST', pathAndQuery: '/api/login', exchangeId: 'd7-h1' },
          { hopId: 'h2', origin: origin1, method: 'POST', pathAndQuery: '/v1/vault/export', exchangeId: 'd7-h2' },
        ],
        claimTitle: 'Chain 7: login -> vault export (economic_conservation)',
      }),
      secrets: [],
    })

    // W2-P2 quotient: chain 4 diverges from chain 1 only at the terminal; both flow from the same host-anchored LAST
    // capability mint (POST /v1/secrets/batch by the same host persona), so chain 4 is a lateral of chain 1's root.
    assert.equal(c4.findingId, c1.findingId, 'shared anchored root mint hop collapses the divergent terminal')
    const c1Blast = (storage.runDetail(runId).findings.find(f => f.id === c1.findingId) as Finding & { evidence?: { blastRadius?: Array<{ routeTemplate: string }> } }).evidence?.blastRadius ?? []
    assert.equal(c1Blast.length, 1, 'the divergent terminal is rolled into evidence.blastRadius[]')
    const uniqueIds = new Set([c1.findingId, c2.findingId, c3.findingId, c5DiffPort.findingId, c6EmptyUpA.findingId, c7EmptyUpB.findingId])
    assert.equal(uniqueIds.size, 6, 'the 6 distinct roots must stay separate')
    assert.notEqual(c3.findingId, c1.findingId, 'R3-05 #6: colliding chainId on distinct terminals must stay separate')
    assert.notEqual(c5DiffPort.findingId, c2.findingId, 'R3-05 #5: distinct loopback ports must stay separate')
    assert.notEqual(c7EmptyUpB.findingId, c6EmptyUpA.findingId, 'R3-05 #7: same-terminal different-class chains with empty non-generic upstream must stay separate')

    const active = filterActiveFindings(storage.runDetail(runId).findings as Finding[]).filter(f => f.status === 'confirmed')
    assert.equal(active.length, 6, 'all 6 distinct roots must remain active confirmed findings')
  })
})

describe('canonical endpoint/method fingerprint dedupe in persistAgentScriptProof (formerly v8-q35-dedupe-exec-verify)', () => {
  /**
   * Regression suite for Queue #35 Stream 1 (`src/server/exec-verify.ts`):
   * Verifies canonical endpoint/method fingerprinting and deduplication in `persistAgentScriptProof`:
   *  1. Two script-proof confirmations on `/v1/orders/[redacted:cap:hop_1:order_id]/settle-race` and
   *     `/v1/orders/mh_ord_9_5ed534/settle-race` with different titles collapse to 1 persisted finding
   *     with `fingerprintHash` set and corroborating evidence/exchanges merged, while a different route
   *     persists as a distinct 2nd finding.
   *  2. Single-hop `ProofReceipt` confirmations deduplicate via canonical endpoint + fingerprintHash.
   *  3. D2=B: cross-port loopback origins (e.g. proxy origin vs direct API origin) on the same
   *     parameterized route stay distinct without a declared topology alias, same-port loopback
   *     spellings collapse with merged `sourceOrigins`, and a declared alias merges the ports.
   *  4. CWE aliases sharing the same `terminalOracleFamily` (e.g. `economic_conservation` CWE-840 vs
   *     `race_double_spend` CWE-362) on the same normalized endpoint collapse cleanly, while distinct
   *     oracle families, distinct vulnerability classes, and distinct HTTP methods stay separate.
   */

  function makeStore(t: { after: (fn: () => void) => void }): { storage: Store; dir: string } {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v8-q35-dedupe-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    return { storage, dir }
  }

  type PersistFn = (input: {
    run: ReturnType<Store['run']>
    assignment: ReturnType<Store['makeWorker']>
    script: string
    runtime: 'ts'
    title?: string
    proof: AgentScriptProofResult
    secrets: readonly []
  }) => { findingId: string; replaySpecId: string; receiptId: string | null }

  function persistViaExecution(execution: Execution): PersistFn {
    const { verifier } = execution as unknown as { verifier: { persistAgentScriptProof: PersistFn } }
    return verifier.persistAgentScriptProof.bind(verifier)
  }

  function makeAttemptReport(attempt: 1 | 2, digest: string) {
    return {
      attempt,
      nonce: `nonce-${digest}`,
      exitCode: 0,
      durationMs: 12,
      oraclePassed: true,
      failures: [],
      claimCount: 1,
      exchangeCount: 2,
      transcriptDigest: digest,
      signaturesValid: true,
      causal: [],
      title: null,
      nonceMismatch: false,
      rejectedBy: null,
      missingEvidence: [],
      transcriptSummary: [],
    }
  }

  function makeCompositeProof(opts: {
    origin: string
    endpoint: string
    method?: string
    terminalVulnClass?: string
    terminalOracleFamily?: string
    chainId: string
    exchangePrefix: string
    claimTitle: string
    severity?: 'low' | 'medium' | 'high' | 'critical'
  }): AgentScriptProofResult {
    const method = opts.method ?? 'POST'
    const terminalVulnClass = opts.terminalVulnClass ?? 'economic_conservation'
    const terminalOracleFamily = opts.terminalOracleFamily ?? 'economic_conservation'
    const ctrlId = `${opts.exchangePrefix}-ctrl`
    const probeId = `${opts.exchangePrefix}-probe`
    const readbackId = `${opts.exchangePrefix}-rb`

    const compositeReceipt: V8CompositeProofBundle = {
      receipt: {
        chainId: opts.chainId,
        terminalVulnClass,
        replayMode: 'fresh_clean_replay',
        hops: [
          {
            hopId: 'hop_1',
            surface: 'http',
            target: {
              origin: opts.origin,
              method,
              pathAndQuery: opts.endpoint,
            },
            exchangeIds: [ctrlId, probeId],
            oobEventIds: [],
            browserTraceIds: [],
            claimedDelta: 'Concurrent settlement exceeded conserved balance.',
            producedCapabilities: [],
            consumedCapabilities: [],
          },
        ],
        causalEdges: [],
        terminalImpact: {
          terminalHopId: 'hop_1',
          claimedImpact: 'Double settlement debited more than available balance.',
          summary: 'Double settlement debited more than available balance.',
          terminalExchangeId: probeId,
          oracleFamily: terminalOracleFamily as V8CompositeProofBundle['receipt']['terminalImpact']['oracleFamily'],
          preChainControlExchangeIds: [ctrlId],
          postChainReadbackExchangeIds: [readbackId],
        },
      },
      verification: {
        confirmed: true,
        chainId: opts.chainId,
        terminalVulnClass,
        replayMode: 'fresh_clean_replay',
        modeBVerified: false,
        hopCount: 1,
        verifiedEdges: [],
        reason: 'Conservation invariant violated across fresh runs.',
        terminalOracleFamily,
        terminalEndpoint: opts.endpoint,
      },
      hopActors: { hop_1: 'member_a' },
    }

    return {
      verdict: {
        confirmed: true,
        reason: 'confirmed',
        detail: 'Two fresh script attempts agreed on conservation violation.',
        attempts: [
          makeAttemptReport(1, `d1-${opts.chainId}`),
          makeAttemptReport(2, `d2-${opts.chainId}`),
        ],
        disagreements: [],
        claimTitle: opts.claimTitle,
        rejectedBy: null,
        missingEvidence: [],
        transcriptSummary: [],
      },
      exchanges: [
        {
          exchangeId: ctrlId,
          op: 'http',
          method,
          pathAndQuery: opts.endpoint,
          origin: opts.origin,
          status: 403,
          durationMs: 4,
          personaHandle: 'member_a',
          sessionRole: 'control',
          actorRoleLabel: 'member',
          body: '{"error":"forbidden"}',
          requestHeaders: {},
          responseHeaders: { 'content-type': 'application/json' },
        },
        {
          exchangeId: probeId,
          op: 'http',
          method,
          pathAndQuery: opts.endpoint,
          origin: opts.origin,
          status: 200,
          durationMs: 6,
          personaHandle: 'member_a',
          sessionRole: 'probe',
          actorRoleLabel: 'member',
          body: '{"settled":true,"remaining":-50}',
          requestHeaders: {},
          responseHeaders: { 'content-type': 'application/json' },
        },
        {
          exchangeId: readbackId,
          op: 'http',
          method: 'GET',
          pathAndQuery: opts.endpoint,
          origin: opts.origin,
          status: 200,
          durationMs: 3,
          personaHandle: 'member_a',
          sessionRole: 'control',
          actorRoleLabel: 'member',
          body: '{"balance":-50}',
          requestHeaders: {},
          responseHeaders: { 'content-type': 'application/json' },
        },
      ],
      receipt: null,
      compositeReceipt,
      vulnClass: terminalVulnClass,
      transcriptDigests: [`d1-${opts.chainId}`, `d2-${opts.chainId}`],
      sealedCapabilities: [],
      transcriptRecords: [],
      hostTranscript: null,
      claimTitle: opts.claimTitle,
      severity: opts.severity ?? 'high',
      description: 'Verified conservation violation.',
    }
  }

  function makeSingleHopProof(opts: {
    origin: string
    endpoint: string
    method?: string
    vulnClass?: string
    exchangePrefix: string
    claimTitle: string
    severity?: 'low' | 'medium' | 'high' | 'critical'
  }): AgentScriptProofResult {
    const method = opts.method ?? 'POST'
    const vulnClass = opts.vulnClass ?? 'race_double_spend'
    const ctrlId = `${opts.exchangePrefix}-ctrl`
    const probeId = `${opts.exchangePrefix}-probe`

    return {
      verdict: {
        confirmed: true,
        reason: 'confirmed',
        detail: 'Two fresh runs confirmed the single-hop receipt.',
        attempts: [
          makeAttemptReport(1, `s1-${opts.exchangePrefix}`),
          makeAttemptReport(2, `s2-${opts.exchangePrefix}`),
        ],
        disagreements: [],
        claimTitle: opts.claimTitle,
        rejectedBy: null,
        missingEvidence: [],
        transcriptSummary: [],
      },
      exchanges: [
        {
          exchangeId: ctrlId,
          op: 'http',
          method,
          pathAndQuery: opts.endpoint,
          origin: opts.origin,
          status: 409,
          durationMs: 3,
          personaHandle: 'member_a',
          sessionRole: 'control',
          actorRoleLabel: 'member',
          body: '{"error":"conflict"}',
          requestHeaders: {},
          responseHeaders: { 'content-type': 'application/json' },
        },
        {
          exchangeId: probeId,
          op: 'http',
          method,
          pathAndQuery: opts.endpoint,
          origin: opts.origin,
          status: 200,
          durationMs: 5,
          personaHandle: 'member_a',
          sessionRole: 'probe',
          actorRoleLabel: 'member',
          body: '{"ok":true}',
          requestHeaders: {},
          responseHeaders: { 'content-type': 'application/json' },
        },
      ],
      receipt: {
        receipt: {
          vulnClass,
          target: {
            origin: opts.origin,
            method,
            pathAndQuery: opts.endpoint,
          },
          exchangeIds: [ctrlId, probeId],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'Parallel requests settled the same order twice.',
        },
        verification: {
          confirmed: true,
          vulnClass,
          rule: 'conserved_balance',
          reason: 'Conserved balance exceeded by concurrent burst.',
          observed: '2 winning settlements',
          expected: 'at most 1 settlement',
        },
      },
      compositeReceipt: null,
      vulnClass,
      transcriptDigests: [`s1-${opts.exchangePrefix}`, `s2-${opts.exchangePrefix}`],
      sealedCapabilities: [],
      transcriptRecords: [],
      hostTranscript: null,
      claimTitle: opts.claimTitle,
      severity: opts.severity ?? 'high',
      description: 'Single-hop verified proof.',
    }
  }

  test('1. Two composite confirmations on parameterized redacted vs concrete ID routes collapse to 1 finding; distinct route stays 2nd finding', async (t) => {
    const origin = 'http://127.0.0.1:4101'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const worker1 = storage.makeWorker(run, 'investigation', asset, 'Worker 1', 'Verify order settlement race')
    const worker2 = storage.makeWorker(run, 'investigation', asset, 'Worker 2', 'Independent verification')
    const worker3 = storage.makeWorker(run, 'investigation', asset, 'Worker 3', 'Verify wallet payout route')

    const execution = new Execution(storage, { broker: new RequestBroker({ rejectUnauthorized: false }) })
    t.after(() => { void execution.stop() })
    const persist = persistViaExecution(execution)

    const proofA = makeCompositeProof({
      origin,
      endpoint: '/v1/orders/[redacted:cap:hop_1:order_id]/settle-race',
      method: 'POST',
      chainId: 'chain-settle-a',
      exchangePrefix: 'ex-a',
      claimTitle: 'Order double-settlement race via sealed capability handle',
      severity: 'high',
    })
    const proofB = makeCompositeProof({
      origin,
      endpoint: '/v1/orders/mh_ord_9_5ed534/settle-race',
      method: 'POST',
      chainId: 'chain-settle-b',
      exchangePrefix: 'ex-b',
      claimTitle: 'Concurrent settlement violates economic conservation on orders',
      severity: 'critical',
    })
    const proofDistinctRoute = makeCompositeProof({
      origin,
      endpoint: '/v1/wallets/mh_wal_4_ab12cd/payout',
      method: 'POST',
      chainId: 'chain-payout-c',
      exchangePrefix: 'ex-c',
      claimTitle: 'Wallet payout conservation bypass',
      severity: 'high',
    })

    const first = persist({
      run,
      assignment: worker1,
      script: '// worker 1 script',
      runtime: 'ts',
      title: proofA.claimTitle ?? undefined,
      proof: proofA,
      secrets: [],
    })
    const second = persist({
      run,
      assignment: worker2,
      script: '// worker 2 corroborating script',
      runtime: 'ts',
      title: proofB.claimTitle ?? undefined,
      proof: proofB,
      secrets: [],
    })

    assert.equal(second.findingId, first.findingId, 'same parameterized route with different titles must collapse to 1 finding')
    assert.equal(second.replaySpecId, first.replaySpecId, 'corroborating confirmation should reuse canonical confirmed replaySpecId')

    const rowsAfterTwo = storage.db.select().from(findings).where(eq(findings.runId, runId)).all()
    assert.equal(rowsAfterTwo.length, 1, 'exactly 1 persisted finding row after two confirmations on the same normalized route')

    const canonicalRow = rowsAfterTwo[0]!
    const expectedFp = computeFindingFingerprint({
      origin,
      cwe: 'CWE-840',
      category: 'business-logic-race',
      endpoint: '/v1/orders/:id/settle-race',
      method: 'POST',
    })
    assert.equal(canonicalRow.fingerprintHash, expectedFp.hash, 'findings.fingerprint_hash column must be populated')
    assert.equal(canonicalRow.finding.fingerprintHash, expectedFp.hash, 'finding.fingerprintHash JSON field must be populated')
    assert.equal(canonicalRow.finding.status, 'confirmed')
    assert.equal(canonicalRow.finding.severity, 'high', 'H-18: confirmed finding severity must stay frozen to canonical confirming receipt')
    assert.equal(canonicalRow.finding.evidenceIds.length, 2, 'both workers artifacts must be preserved in evidenceIds')
    assert.ok(canonicalRow.finding.exchangeIds?.includes('ex-a-probe'), 'original exchangeIds must be preserved')
    assert.ok(canonicalRow.finding.exchangeIds?.includes('ex-b-probe'), 'corroborating exchangeIds must be merged')

    const specsAfterTwo = storage.db.select().from(replaySpecs).where(eq(replaySpecs.runId, runId)).all()
    assert.equal(specsAfterTwo.length, 1, 'no duplicate replay_specs row should be created for duplicate confirmed composite proof')

    // Distinct route MUST persist as a 2nd independent finding!
    const third = persist({
      run,
      assignment: worker3,
      script: '// worker 3 distinct route script',
      runtime: 'ts',
      title: proofDistinctRoute.claimTitle ?? undefined,
      proof: proofDistinctRoute,
      secrets: [],
    })
    assert.notEqual(third.findingId, first.findingId, 'different route must remain a distinct finding')

    const rowsAfterThree = storage.db.select().from(findings).where(eq(findings.runId, runId)).all()
    assert.equal(rowsAfterThree.length, 2, 'two distinct routes must remain 2 persisted findings')
    assert.notEqual(rowsAfterThree[0]!.fingerprintHash, rowsAfterThree[1]!.fingerprintHash)
  })

  test('2. Single-hop ProofReceipt confirmations on redacted vs concrete ID paths deduplicate via fingerprintHash while distinct routes stay separate', async (t) => {
    const origin = 'http://127.0.0.1:4105'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const worker1 = storage.makeWorker(run, 'investigation', asset, 'Worker A', 'Check settle-race')
    const worker2 = storage.makeWorker(run, 'investigation', asset, 'Worker B', 'Check settle-race independently')
    const worker3 = storage.makeWorker(run, 'investigation', asset, 'Worker C', 'Check invoices export')

    const execution = new Execution(storage, { broker: new RequestBroker({ rejectUnauthorized: false }) })
    t.after(() => { void execution.stop() })
    const persist = persistViaExecution(execution)

    const res1 = persist({
      run,
      assignment: worker1,
      script: '// single-hop 1',
      runtime: 'ts',
      title: 'TOCTOU race on order settlement',
      proof: makeSingleHopProof({
        origin,
        endpoint: '/v1/orders/[redacted:cap:hop_1:order_id]/settle-race',
        method: 'POST',
        vulnClass: 'race_double_spend',
        exchangePrefix: 'sh-1',
        claimTitle: 'TOCTOU race on order settlement',
      }),
      secrets: [],
    })
    const res2 = persist({
      run,
      assignment: worker2,
      script: '// single-hop 2',
      runtime: 'ts',
      title: 'Double-spend on concrete order ID',
      proof: makeSingleHopProof({
        origin,
        endpoint: '/v1/orders/mh_ord_9_5ed534/settle-race',
        method: 'POST',
        vulnClass: 'race_double_spend',
        exchangePrefix: 'sh-2',
        claimTitle: 'Double-spend on concrete order ID',
      }),
      secrets: [],
    })
    assert.equal(res2.findingId, res1.findingId, 'single-hop proofs on the same normalized endpoint must collapse to 1 finding')

    const res3 = persist({
      run,
      assignment: worker3,
      script: '// single-hop distinct route',
      runtime: 'ts',
      title: 'Double-spend on coupon redeem',
      proof: makeSingleHopProof({
        origin,
        endpoint: '/v1/coupons/mh_cpn_3_f00baa/redeem',
        method: 'POST',
        vulnClass: 'race_double_spend',
        exchangePrefix: 'sh-3',
        claimTitle: 'Double-spend on coupon redeem',
      }),
      secrets: [],
    })
    assert.notEqual(res3.findingId, res1.findingId)

    const persistedRows = storage.db.select().from(findings).where(eq(findings.runId, runId)).all()
    assert.equal(persistedRows.length, 2)
    assert.ok(persistedRows.every(r => Boolean(r.fingerprintHash && r.finding.fingerprintHash)))
  })

  test('3. D2=B: distinct loopback ports (proxy vs direct API) stay distinct without a declared alias, same-port loopback aliases collapse, and a declared topology alias merges ports', async (t) => {
    const proxyOrigin = 'http://127.0.0.1:4201'
    const directApiOrigin = 'http://127.0.0.1:4202'
    const proxyAliasOrigin = 'http://localhost:4201'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, {
      seeds: [proxyOrigin, directApiOrigin, proxyAliasOrigin],
      environment: 'local-lab',
      tier: 3,
    })
    const run = storage.run(runId)
    const proxyAsset = run.candidates.find(c => c.origin === proxyOrigin)!
    const apiAsset = run.candidates.find(c => c.origin === directApiOrigin)!
    const aliasAsset = run.candidates.find(c => c.origin === proxyAliasOrigin) ?? proxyAsset
    const w1 = storage.makeWorker(run, 'investigation', proxyAsset, 'Proxy worker', 'Verify via proxy')
    const w2 = storage.makeWorker(run, 'investigation', apiAsset, 'Direct API worker', 'Verify via direct API')
    const w3 = storage.makeWorker(run, 'investigation', apiAsset, 'Direct API worker 2', 'Verify other route')
    const w4 = storage.makeWorker(run, 'investigation', aliasAsset, 'Proxy alias worker', 'Verify via loopback alias')

    const execution = new Execution(storage, { broker: new RequestBroker({ rejectUnauthorized: false }) })
    t.after(() => { void execution.stop() })
    const persist = persistViaExecution(execution)

    const viaProxy = persist({
      run,
      assignment: w1,
      script: '// proxy proof',
      runtime: 'ts',
      title: 'Proxy order settle race',
      proof: makeCompositeProof({
        origin: proxyOrigin,
        endpoint: '/v1/orders/[redacted:cap:hop_1:order_id]/settle-race',
        method: 'POST',
        chainId: 'chain-proxy-1',
        exchangePrefix: 'px-1',
        claimTitle: 'Proxy order settle race',
      }),
      secrets: [],
    })
    const viaDirect = persist({
      run,
      assignment: w2,
      script: '// direct api proof',
      runtime: 'ts',
      title: 'Direct API order settle race',
      proof: makeCompositeProof({
        origin: directApiOrigin,
        endpoint: '/v1/orders/mh_ord_9_5ed534/settle-race',
        method: 'POST',
        chainId: 'chain-direct-2',
        exchangePrefix: 'dx-2',
        claimTitle: 'Direct API order settle race',
      }),
      secrets: [],
    })
    assert.notEqual(viaDirect.findingId, viaProxy.findingId, 'distinct loopback ports must stay distinct without a declared topology alias')

    // Same scheme + same port loopback spelling (localhost vs 127.0.0.1) collapses.
    const viaAlias = persist({
      run,
      assignment: w4,
      script: '// proxy alias proof',
      runtime: 'ts',
      title: 'Proxy alias order settle race',
      proof: makeCompositeProof({
        origin: proxyAliasOrigin,
        endpoint: '/v1/orders/mh_ord_7_aa11bb/settle-race',
        method: 'POST',
        chainId: 'chain-alias-4',
        exchangePrefix: 'ax-4',
        claimTitle: 'Proxy alias order settle race',
      }),
      secrets: [],
    })
    assert.equal(viaAlias.findingId, viaProxy.findingId, 'same-port loopback alias must collapse')
    const mergedRow = storage.db.select().from(findings).where(eq(findings.id, viaProxy.findingId)).get()!
    assert.ok(mergedRow.sourceOrigins.includes(proxyOrigin))
    assert.ok(mergedRow.sourceOrigins.includes(proxyAliasOrigin))
    assert.ok(!mergedRow.sourceOrigins.includes(directApiOrigin))
    assert.equal(mergedRow.finding.evidenceIds.length, 2)

    // Different route on directApiOrigin must NOT collapse!
    const otherRoute = persist({
      run,
      assignment: w3,
      script: '// direct api other route',
      runtime: 'ts',
      title: 'Refund double credit',
      proof: makeCompositeProof({
        origin: directApiOrigin,
        endpoint: '/v1/refunds/mh_ref_2_dead01/apply',
        method: 'POST',
        chainId: 'chain-refund-3',
        exchangePrefix: 'dx-3',
        claimTitle: 'Refund double credit',
      }),
      secrets: [],
    })
    assert.notEqual(otherRoute.findingId, viaProxy.findingId, 'different route on loopback port must remain distinct')
    assert.notEqual(otherRoute.findingId, viaDirect.findingId, 'different route on the same port must remain distinct')

    const allRows = storage.db.select().from(findings).where(eq(findings.runId, runId)).all()
    assert.equal(allRows.length, 3)

    // Distinct non-loopback hosts must NEVER collapse even on the same normalized endpoint.
    assert.equal(
      originsEquivalentForAgentProofDedupe('https://api-a.example.test', 'https://api-b.example.test', '/v1/orders/:id/settle-race'),
      false,
    )
    assert.equal(originsEquivalentForAgentProofDedupe(proxyOrigin, directApiOrigin, '/v1/orders/:id/settle-race'), false)
    assert.equal(originsEquivalentForAgentProofDedupe(proxyOrigin, directApiOrigin, '/'), false)
    // A declared proxy -> upstream topology alias is the only way distinct ports merge.
    const declared = createOriginPolicy([{ origins: [proxyOrigin, directApiOrigin], reason: 'proxy -> direct API upstream' }])
    assert.equal(originsEquivalentForAgentProofDedupe(proxyOrigin, directApiOrigin, '/v1/orders/:id/settle-race', declared), true)
    assert.equal(originsEquivalentForAgentProofDedupe(proxyAliasOrigin, 'http://localhost:4202', undefined, declared), true)
    assert.equal(originsEquivalentForAgentProofDedupe(proxyOrigin, 'http://127.0.0.1:4203', undefined, declared), false)
  })

  test('4. CWE aliases with same terminalOracleFamily collapse on same route, while distinct oracle families, distinct classes, and distinct HTTP methods stay separate', async (t) => {
    const origin = 'http://127.0.0.1:4301'
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const worker = storage.makeWorker(run, 'investigation', asset, 'Multi-class worker', 'Verify classes')

    const execution = new Execution(storage, { broker: new RequestBroker({ rejectUnauthorized: false }) })
    t.after(() => { void execution.stop() })
    const persist = persistViaExecution(execution)

    // Worker 1 labels it `economic_conservation` (CWE-840); Worker 2 labels it `race_double_spend` (CWE-362),
    // both with `terminalOracleFamily: 'economic_conservation'` on POST /v1/orders/:id/settle-race.
    const first = persist({
      run,
      assignment: worker,
      script: '// econ conservation',
      runtime: 'ts',
      title: 'Economic conservation breach on settle-race',
      proof: makeCompositeProof({
        origin,
        endpoint: '/v1/orders/[redacted:cap:hop_1:order_id]/settle-race',
        method: 'POST',
        terminalVulnClass: 'economic_conservation',
        terminalOracleFamily: 'economic_conservation',
        chainId: 'chain-cwe840',
        exchangePrefix: 'c1',
        claimTitle: 'Economic conservation breach on settle-race',
      }),
      secrets: [],
    })
    const aliasDup = persist({
      run,
      assignment: worker,
      script: '// race double spend alias',
      runtime: 'ts',
      title: 'Race double spend on settle-race',
      proof: makeCompositeProof({
        origin,
        endpoint: '/v1/orders/mh_ord_9_5ed534/settle-race',
        method: 'POST',
        terminalVulnClass: 'race_double_spend',
        terminalOracleFamily: 'economic_conservation',
        chainId: 'chain-cwe362',
        exchangePrefix: 'c2',
        claimTitle: 'Race double spend on settle-race',
      }),
      secrets: [],
    })
    assert.equal(aliasDup.findingId, first.findingId, 'CWE-840 and CWE-362 with same terminalOracleFamily on same route must collapse')

    // Distinct terminalOracleFamily (`dual_tenant_abac`, CWE-639) on same route must remain distinct!
    const diffFamily = persist({
      run,
      assignment: worker,
      script: '// cross-tenant abac on same route',
      runtime: 'ts',
      title: 'Cross-tenant ABAC on settle-race',
      proof: makeCompositeProof({
        origin,
        endpoint: '/v1/orders/mh_ord_9_5ed534/settle-race',
        method: 'POST',
        terminalVulnClass: 'dual_tenant_abac',
        terminalOracleFamily: 'dual_tenant_abac',
        chainId: 'chain-abac',
        exchangePrefix: 'c3',
        claimTitle: 'Cross-tenant ABAC on settle-race',
      }),
      secrets: [],
    })
    assert.notEqual(diffFamily.findingId, first.findingId, 'different terminalOracleFamily on same route must stay distinct')

    // Distinct HTTP verb (`GET` vs `POST`) on same route + same oracle family must remain distinct!
    const diffMethod = persist({
      run,
      assignment: worker,
      script: '// GET dual_tenant_abac',
      runtime: 'ts',
      title: 'Cross-tenant ABAC read on settle-race',
      proof: makeCompositeProof({
        origin,
        endpoint: '/v1/orders/mh_ord_9_5ed534/settle-race',
        method: 'GET',
        terminalVulnClass: 'dual_tenant_abac',
        terminalOracleFamily: 'dual_tenant_abac',
        chainId: 'chain-abac-get',
        exchangePrefix: 'c4',
        claimTitle: 'Cross-tenant ABAC read on settle-race',
      }),
      secrets: [],
    })
    assert.notEqual(diffMethod.findingId, diffFamily.findingId, 'distinct HTTP methods on same route must stay distinct')

    const rows = storage.db.select().from(findings).where(eq(findings.runId, runId)).all()
    assert.equal(rows.length, 3)
  })

  test('5. Pure helper checks for target extraction, method compatibility, and CWE/oracle-family equivalence', () => {
    assert.equal(
      normalizeEndpointTemplate('/v1/orders/[redacted:cap:hop_1:order_id]/settle-race'),
      '/v1/orders/:id/settle-race',
    )
    assert.equal(
      normalizeEndpointTemplate('/v1/orders/mh_ord_9_5ed534/settle-race'),
      '/v1/orders/:id/settle-race',
    )

    // Method compatibility: missing/ANY matches explicit verb, distinct explicit verbs stay distinct.
    assert.equal(methodsCompatibleForAgentProofDedupe('POST', 'post'), true)
    assert.equal(methodsCompatibleForAgentProofDedupe('POST', null), true)
    assert.equal(methodsCompatibleForAgentProofDedupe('ANY', 'DELETE'), true)
    assert.equal(methodsCompatibleForAgentProofDedupe('GET', 'DELETE'), false)

    // Vulnerability class equivalence.
    assert.equal(
      vulnClassesEquivalentForAgentProofDedupe(
        { cwe: 'CWE-840', terminalOracleFamily: 'economic_conservation' },
        { cwe: 'CWE-362', terminalOracleFamily: 'economic_conservation' },
      ),
      true,
    )
    assert.equal(
      vulnClassesEquivalentForAgentProofDedupe(
        { cwe: 'CWE-840', terminalOracleFamily: 'economic_conservation' },
        { cwe: 'CWE-639', terminalOracleFamily: 'dual_tenant_abac' },
      ),
      false,
    )
    assert.equal(
      vulnClassesEquivalentForAgentProofDedupe(
        { cwe: 'CWE-639', terminalOracleFamily: null },
        { cwe: 'CWE-89', terminalOracleFamily: null },
      ),
      false,
    )

    // extractAgentProofTarget prefers cleanCompositeBundle.verification.terminalEndpoint and parses leading verb.
    const dummySpec = {
      version: 1 as const,
      kind: 'http_chain' as const,
      spaCatchallControl: false,
      origin: 'http://127.0.0.1:4101',
      title: 'Test',
      category: 'business-logic-race' as const,
      cwe: 'CWE-840',
      severity: 'high' as const,
      severityRationale: 'r',
      impact: 'i',
      remediation: 'rem',
      recheckInstructions: 'rc',
      assertionsJq: 'true',
      steps: [
        {
          id: 'proof_1',
          role: 'probe' as const,
          description: 'GET /v1/fallback',
          request: { origin: 'http://127.0.0.1:4101', method: 'GET' as const, pathAndQuery: '/v1/fallback', followRedirects: false },
        },
      ],
    }
    const proof = makeCompositeProof({
      origin: 'http://127.0.0.1:4101',
      endpoint: 'POST /v1/orders/[redacted:cap:hop_1:order_id]/settle-race',
      method: 'POST',
      chainId: 'chain-parse',
      exchangePrefix: 'p1',
      claimTitle: 'Parse verb prefix',
    })
    const extracted = extractAgentProofTarget({
      cleanCompositeBundle: proof.compositeReceipt,
      receipt: null,
      baseSpec: dummySpec,
      proof,
    })
    assert.equal(extracted.endpoint, '/v1/orders/[redacted:cap:hop_1:order_id]/settle-race')
    assert.equal(extracted.normalizedEndpoint, '/v1/orders/:id/settle-race')
    assert.equal(extracted.method, 'POST')
    assert.equal(extracted.terminalOracleFamily, 'economic_conservation')
  })
})

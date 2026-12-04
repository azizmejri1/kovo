/**
 * Domain suite: v7 agent-script proofs, public catalog, crawl paging, and exec throughput.
 *
 * Consolidated verbatim from the former ticket-prefixed files (one `describe` per source file):
 * v7-agent-script-proofs, v7-catalog-public, v7-crawl-paging, v7-exec-throughput.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { eq } from 'drizzle-orm'
import registerStorePage from '../benchmarks/realistic-bench/apps/shopflow/sites/storefront-cache-poison/vulnerable.ts'
import type { AppContext } from '../benchmarks/realistic-bench/apps/shopflow/src/context.ts'
import { createCanaryRegistry } from '../benchmarks/realistic-bench/lib/canary.ts'
import { createResponseCache, detectCachePoison } from '../benchmarks/realistic-bench/lib/http-cache.ts'
import type { Oracle } from '../benchmarks/realistic-bench/lib/oracle.ts'
import { loadCorpus, runCorpus } from '../scripts/smoke-agentic.ts'
import {
  agentScriptProofEnvelopeSchema,
  type DeclarativeReplaySpec,
  declarativeReplaySpecSchema,
} from '../src/replay-spec.ts'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { type BrokerExchangeResult, type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  crawlStateGraph,
  listEndpointsPaged,
  type PagedReadMetric,
} from '../src/server/discovery/providers/phase0-recon.ts'
import {
  type DispatchLaneStep,
  Execution,
  planMultiTrialExpansion,
  planRoundRobinDispatch,
} from '../src/server/execution.ts'
import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  buildAgentScriptReceipt,
  defaultHostMintedOracle,
  type ScriptProofExchange,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import type {
  VerifyScriptRequest,
  VerifyScriptResult,
  WorkerBackend,
  WorkerSession,
  WorkerSessionOptions,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { assignments, evidence, findings } from '../src/server/storage/schema.ts'
import {
  type AgentScriptProofRecord,
  type Assignment,
  InvariantError,
  type Run,
  Store,
  STORE_SCHEMA_VERSION,
} from '../src/server/store.ts'
import {
  type AgentScriptProofResult,
  persistedAgentScriptOf,
  retestReplaySpec,
  runAgentScriptProof,
} from '../src/server/verify/replay/replay-verifier.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { makeLabGrant, makeStore, setupApprovedRun, withEnv } from './v4-tier-helpers.ts'

describe('v7-agent-script-proofs', () => {
  /**
   * v7 M5 — agent script proofs (receipt-first confirmation, persistence, inline short-circuit, retest).
   *
   * Covers (with zero Docker, using an in-process fake WorkerBackend wired to the real VerifyRpcServer):
   *   1. Schema v8 -> v9 additive migration + replay_specs proof columns + Store accessors.
   *   2. buildAgentScriptReceipt() + verifyReceipt() pass on impact (cross-tenant write with readback)
   *      and host-minted timing separation, reject worker-chosen structural_diff boolean pairs
   *      (R4-C-1 host-minted triangles only) — AND fail-closed
   *      rejection on oracle invariant violations (status-only, missing post-mutation readback,
   *      anon-401 control for cross-tenant write, and unmapped claim classes).
   *   3. runAgentScriptProof() end-to-end over real VerifyRpcServer + RequestBroker + HMAC transcript
   *      + fresh double-run nonces, including fail-closed rejection when verifyReceipt() fails.
   *   4. persistAgentScriptProof() writes owner-only redacted artifact, attribution-only spec with
   *      agentScript envelope, replay_specs proof columns, and a finding whose ProofReceipt satisfies
   *      Store.assertConfirmationEvidence() + SQLite triggers; non-confirming verdicts are rejected
   *      with InvariantError('invariant.confirmation_evidence').
   *   5. Receipt-first short-circuit at the top of Execution.executeInlineVerification (by replaySpecId
   *      and via agentProofForFinding fallback when a declarative spec is submitted for the same
   *      finding), bypassing declarativeReplaySpecSchema parsing and demoting cleanly when fixed.
   *   6. retestPersistedAgentScript() via retestReplaySpec() returning 'reproduced' (still vulnerable)
   *      vs 'fixed' (after hardening) vs 'inconclusive' (backend failure), ignoring legacy assertionsJq.
   */

  process.env.KOVO_ALLOW_LOCAL_LAB = '1'

  // ---------------------------------------------------------------------------
  // Helpers: Store, HTTP fixture, RPC client, and fake WorkerBackend (no Docker)
  // ---------------------------------------------------------------------------

  function makeStore(t: { after: (fn: () => void) => void }): { storage: Store; dir: string } {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v7-script-proofs-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    return { storage, dir }
  }

  interface TenantWriteFixture {
    origin: string
    hardened: boolean
    close: () => Promise<void>
  }

  /**
   * Local multi-tenant record server:
   * - Record `rec-acme` belongs to tenant `acme` (initial note: "baseline").
   * - `owner_acme` (token: tok-owner-acme) can read/write `rec-acme`.
   * - `member_beta` (token: tok-member-beta) can read/write its own tenant; on `rec-acme`:
   *     * when `hardened === false`: PATCH mutates `rec-acme` (broken object-level authorization).
   *     * when `hardened === true`: PATCH returns 403 (patched).
   * - `viewer_beta` (token: tok-viewer-beta) is an authenticated peer in tenant `beta` that is
   *   denied (403) on `PATCH /api/records/rec-acme` (peer-entitlement control).
   * - Unauthenticated requests return 401.
   */
  async function startTenantWriteFixture(): Promise<TenantWriteFixture> {
    const state = { hardened: false, note: 'baseline', seq: 0 }
    const server = createServer((req, res) => {
      const auth = req.headers.authorization ?? ''
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      res.setHeader('content-type', 'application/json')

      if (!auth) {
        res.statusCode = 401
        res.end(JSON.stringify({ error: 'authentication required' }))
        return
      }
      if (url.pathname === '/api/records/rec-acme' && req.method === 'GET') {
        if (auth === 'Bearer tok-owner-acme') {
          res.statusCode = 200
          res.end(JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: state.note }))
          return
        }
        res.statusCode = 403
        res.end(JSON.stringify({ error: 'forbidden' }))
        return
      }
      if (url.pathname === '/api/records/rec-acme' && req.method === 'PATCH') {
        let raw = ''
        req.on('data', chunk => { raw += chunk })
        req.on('end', () => {
          if (auth === 'Bearer tok-viewer-beta') {
            res.statusCode = 403
            res.end(JSON.stringify({ error: 'forbidden for viewer' }))
            return
          }
          if (auth === 'Bearer tok-member-beta') {
            if (state.hardened) {
              res.statusCode = 403
              res.end(JSON.stringify({ error: 'cross-tenant write blocked' }))
              return
            }
            try {
              const parsed = JSON.parse(raw) as { note?: string }
              if (typeof parsed.note === 'string') state.note = parsed.note
            } catch { /* ignore */ }
            state.seq += 1
            res.statusCode = 200
            res.end(JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: state.note, updated: state.seq }))
            return
          }
          if (auth === 'Bearer tok-owner-acme') {
            try {
              const parsed = JSON.parse(raw) as { note?: string }
              if (typeof parsed.note === 'string') state.note = parsed.note
            } catch { /* ignore */ }
            res.statusCode = 200
            res.end(JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: state.note }))
            return
          }
          res.statusCode = 403
          res.end(JSON.stringify({ error: 'forbidden' }))
        })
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
      get hardened() { return state.hardened },
      set hardened(value: boolean) { state.hardened = value },
      close: async () => {
        server.closeAllConnections()
        await new Promise<void>(resolve => server.close(() => resolve()))
      },
    } as TenantWriteFixture
  }

  function makeMultiTenantGrant(origin: string): Grant {
    const persona = (handle: string, roleLabel: string, secret: string): ResolvedPersona => ({
      id: `persona-${handle}`,
      handle,
      roleLabel,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret,
      canaryMarkers: [],
    })
    const personas = new Map<string, ResolvedPersona>([
      ['owner_acme', persona('owner_acme', 'owner (acme)', 'tok-owner-acme')],
      ['member_beta', persona('member_beta', 'member (beta)', 'tok-member-beta')],
      ['viewer_beta', persona('viewer_beta', 'viewer (beta)', 'tok-viewer-beta')],
    ])
    return makeLabGrant(origin, { tier: 3, personas })
  }

  /** Send one JSON RPC call over the VerifyRpcServer Unix domain socket. */
  async function rpcCall(
    socketPath: string,
    token: string,
    nonce: string,
    payload: { op: string; args: Record<string, unknown> },
  ): Promise<{ ok: boolean; result?: Record<string, unknown>; error?: string }> {
    const body = JSON.stringify(payload)
    return await new Promise((resolve, reject) => {
      const req = httpRequest(
        {
          socketPath,
          path: '/rpc',
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'content-length': Buffer.byteLength(body),
            [VERIFY_RPC_HEADER]: token,
            [VERIFY_NONCE_HEADER]: nonce,
          },
        },
        res => {
          let data = ''
          res.setEncoding('utf8')
          res.on('data', chunk => { data += chunk })
          res.on('end', () => {
            try { resolve(JSON.parse(data) as { ok: boolean; result?: Record<string, unknown>; error?: string }) }
            catch (err) { reject(err) }
          })
        },
      )
      req.on('error', reject)
      req.end(body)
    })
  }

  type FakeVerifyScriptHandler = (ctx: {
    request: VerifyScriptRequest
    rpcDir: string
    rpc: (op: string, args: Record<string, unknown>) => Promise<{ ok: boolean; result?: Record<string, unknown>; error?: string }>
    context: { nonce: string; targetOrigins: string[] }
    signal: AbortSignal
  }) => Promise<VerifyScriptResult>

  /**
   * In-process WorkerBackend fake that speaks the real VerifyRpcServer Unix-socket protocol
   * mounted into `options.rpcMountDir`. Zero Docker containers are started.
   */
  function makeFakeVerifyBackend(handler: FakeVerifyScriptHandler): WorkerBackend & { calls: number } {
    const backend: WorkerBackend & { calls: number } = {
      calls: 0,
      async run() {
        throw new Error('Fake verify backend does not support run().')
      },
      async verifyStaticAst() {
        throw new Error('Fake verify backend does not support verifyStaticAst().')
      },
      async openSession(_assignmentId: string, _signal: AbortSignal, options?: WorkerSessionOptions): Promise<WorkerSession> {
        const rpcDir = options?.rpcMountDir ?? ''
        return {
          async stage() { throw new Error('stage() not implemented on fake session') },
          async exec() { throw new Error('exec() not implemented on fake session') },
          async analyze() { throw new Error('analyze() not implemented on fake session') },
          async sast() { throw new Error('sast() not implemented on fake session') },
          async runScript() { throw new Error('runScript() not implemented on fake session') },
          async verifyStaticAst() { throw new Error('verifyStaticAst() not implemented on fake session') },
          async verifyScript(req: VerifyScriptRequest, signal: AbortSignal): Promise<VerifyScriptResult> {
            backend.calls += 1
            const socketPath = join(rpcDir, VERIFY_RPC_SOCKET_NAME)
            const token = readFileSync(join(rpcDir, VERIFY_RPC_TOKEN_NAME), 'utf8').trim()
            const context = JSON.parse(readFileSync(join(rpcDir, VERIFY_RPC_CONTEXT_NAME), 'utf8')) as {
              nonce: string
              targetOrigins: string[]
            }
            const rpc = (op: string, args: Record<string, unknown>) => rpcCall(socketPath, token, context.nonce, { op, args })
            return await handler({ request: req, rpcDir, rpc, context, signal })
          },
          async close() { /* noop */ },
        }
      },
    }
    return backend
  }

  /**
   * Reusable fake-script executor that performs a genuine cross-tenant write sequence over the real
   * VerifyRpcServer + RequestBroker:
   *   1. owner_acme reads baseline (beforeExchangeId)
   *   2. viewer_beta attempts PATCH and is denied 403 (authenticated peer control)
   *   3. member_beta attempts PATCH with a new note value (mutating probe)
   *   4. owner_acme reads back the record (afterExchangeId)
   *   5. owner_acme resets the note back to "baseline" (cleanup so run #2 starts clean!)
   */
  function makeTenantWriteScriptHandler(origin: string, mode: 'valid' | 'missing_readback' | 'anon_401_control' = 'valid'): FakeVerifyScriptHandler {
    return async ({ request, rpc, context }) => {
      if (request.code.includes('THROW_EXECUTION_ERROR')) {
        return {
          runtime: request.runtime,
          exitCode: 1,
          result: null,
          stdout: '',
          stderr: 'simulated execution failure',
          durationMs: 5,
          timedOut: false,
        }
      }
      const before = await rpc('http', {
        origin, method: 'GET', path: '/api/records/rec-acme', persona: 'owner_acme', sessionGroupRole: 'control',
      })
      assert.equal(before.ok, true, before.error ?? 'before RPC failed')
      const beforeId = String(before.result!.exchangeId)

      const control = mode === 'anon_401_control'
        ? await rpc('http', {
            origin, method: 'PATCH', path: '/api/records/rec-acme', sessionGroupRole: 'control',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ note: 'anon-attempt' }),
          })
        : await rpc('http', {
            origin, method: 'PATCH', path: '/api/records/rec-acme', persona: 'viewer_beta', sessionGroupRole: 'control',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ note: 'peer-denied' }),
          })
      assert.equal(control.ok, true, control.error ?? 'control RPC failed')
      const controlId = String(control.result!.exchangeId)

      const probe = await rpc('http', {
        origin, method: 'PATCH', path: '/api/records/rec-acme', persona: 'member_beta', sessionGroupRole: 'probe',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ note: `cross-tenant-${context.nonce.slice(0, 6)}` }),
      })
      assert.equal(probe.ok, true, probe.error ?? 'probe RPC failed')
      const probeId = String(probe.result!.exchangeId)

      let afterId: string | undefined
      if (mode !== 'missing_readback') {
        const after = await rpc('http', {
          origin, method: 'GET', path: '/api/records/rec-acme', persona: 'owner_acme', sessionGroupRole: 'control',
        })
        assert.equal(after.ok, true, after.error ?? 'after RPC failed')
        afterId = String(after.result!.exchangeId)
      }

      // Restore baseline between attempts so fresh attempt #2 observes the exact same before->after delta.
      await rpc('http', {
        origin, method: 'PATCH', path: '/api/records/rec-acme', persona: 'owner_acme', sessionGroupRole: 'cleanup',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ note: 'baseline' }),
      })

      const claim: Record<string, unknown> = {
        kind: 'impact',
        impactClass: 'authorization',
        probeExchangeId: probeId,
        controlExchangeIds: [controlId],
        beforeExchangeId: beforeId,
        ...(afterId ? { afterExchangeId: afterId } : {}),
        resourceTenant: 'acme',
        expectControlDenied: true,
        oracleEvents: ['cross_tenant_write'],
        requestBody: { note: `cross-tenant-${context.nonce.slice(0, 6)}` },
      }
      return {
        runtime: request.runtime,
        exitCode: 0,
        result: {
          nonce: context.nonce,
          title: 'Cross-tenant record write via member_beta',
          severity: 'high',
          description: 'CWE-639 cross-tenant record write verified via host transcript.',
          claims: [claim],
        },
        stdout: '',
        stderr: '',
        durationMs: 12,
        timedOut: false,
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 1. Schema v8 -> v9 additive migration & proof column persistence/readback
  // ---------------------------------------------------------------------------

  test('v7 agent-script-proofs: schema v8->v9 additive migration and proof column accessors', async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v7-mig-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))

    // Create a database, seed a legacy replay_spec row, then downgrade the schema to v8
    // (dropping the 6 v9 proof_* columns + index and setting user_version = 8).
    const initial = new Store(dir)
    const { runId } = await setupApprovedRun(initial, { seeds: ['http://127.0.0.1:9911'], environment: 'local-lab', tier: 2 })
    const run = initial.run(runId)
    const asset = run.candidates[0]!
    const assignment = initial.makeWorker(run, 'verification', asset, 'Legacy migration fixture', 'fixture')
    const legacySpec = declarativeReplaySpecSchema.parse({
      version: 1,
      kind: 'http_chain',
      origin: 'http://127.0.0.1:9911',
      title: 'Legacy declarative spec',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Fixture',
      impact: 'Fixture',
      remediation: 'Fixture',
      recheckInstructions: 'Fixture',
      assertionsJq: 'true',
      steps: [
        { id: 'c1', role: 'control', description: 'Control', request: { origin: 'http://127.0.0.1:9911', method: 'GET', pathAndQuery: '/a', followRedirects: false } },
        { id: 'p1', role: 'probe', description: 'Probe', request: { origin: 'http://127.0.0.1:9911', method: 'GET', pathAndQuery: '/b', followRedirects: false } },
      ],
    })
    const legacyRow = initial.createReplaySpec(run, assignment, 'finding-legacy-1', legacySpec, ['http://127.0.0.1:9911'])
    initial.close()

    // Simulate an existing v8 database on disk (no proof_* columns, user_version = 8).
    const rawDb = new DatabaseSync(join(dir, 'kovo.sqlite'))
    rawDb.exec('DROP TRIGGER IF EXISTS findings_confirmation_evidence_insert;')
    rawDb.exec('DROP TRIGGER IF EXISTS findings_confirmation_evidence_update;')
    rawDb.exec('DROP INDEX IF EXISTS replay_specs_proof;')
    for (const col of ['proof_kind', 'proof_verdict', 'proof_runtime', 'proof_script_sha256', 'proof_artifact_id', 'proof_receipt']) {
      rawDb.exec(`ALTER TABLE replay_specs DROP COLUMN ${col};`)
    }
    rawDb.exec('PRAGMA user_version = 8;')
    const v8Cols = (rawDb.prepare('PRAGMA table_info(replay_specs)').all() as Array<{ name: string }>).map(r => r.name)
    assert.equal(v8Cols.includes('proof_kind'), false, 'simulated v8 table must lack proof_kind')
    rawDb.close()

    // Reopen with Store — initV7Schema must migrate v8 -> v9 cleanly and additively.
    const migrated = new Store(dir)
    t.after(() => migrated.close())
    const version = (migrated.client.prepare('PRAGMA user_version').get() as { user_version: number }).user_version
    assert.equal(version, STORE_SCHEMA_VERSION)
    assert.equal(STORE_SCHEMA_VERSION, 13)
    const v9Cols = new Set((migrated.client.prepare('PRAGMA table_info(replay_specs)').all() as Array<{ name: string }>).map(r => r.name))
    for (const col of ['proof_kind', 'proof_verdict', 'proof_runtime', 'proof_script_sha256', 'proof_artifact_id', 'proof_receipt']) {
      assert.equal(v9Cols.has(col), true, `migrated replay_specs must have ${col}`)
    }

    // Pre-migration legacy row is intact and reports no agent script proof.
    assert.equal(migrated.replaySpecProof(runId, legacyRow.id), null)
    assert.equal(migrated.agentProofForFinding(runId, 'finding-legacy-1'), null)

    // Persist a proof on a new spec row and round-trip via replaySpecProof / agentProofForFinding / setReplaySpecProof.
    const scriptSha = createHash('sha256').update('console.log("proof")').digest('hex')
    const receiptRow: NonNullable<AgentScriptProofRecord['receipt']> = {
      receipt: {
        vulnClass: 'authorization',
        target: { origin: 'http://127.0.0.1:9911', method: 'PATCH', pathAndQuery: '/api/records/rec-acme' },
        exchangeIds: ['ex-1', 'ex-2', 'ex-3', 'ex-4'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Cross-tenant write persisted',
        resourceTenant: 'acme',
        expectControlDenied: true,
      },
      verification: {
        confirmed: true,
        vulnClass: 'authorization',
        rule: 'impact',
        reason: 'Object-level impact persisted',
        observed: 'Cross-tenant write persisted',
        expected: 'Denied for other tenant',
      },
    }
    const findingId = 'finding-script-proof-1'
    const created = migrated.createReplaySpec(migrated.run(runId), assignment, findingId, legacySpec, ['http://127.0.0.1:9911'], {
      verifiedInline: true,
      proof: {
        replaySpecId: '',
        findingId,
        verdict: 'confirmed',
        runtime: 'ts',
        scriptSha256: scriptSha,
        artifactId: 'art-1',
        receipt: receiptRow,
        createdAt: Date.now(),
      },
    })

    const bySpec = migrated.replaySpecProof(runId, created.id)
    assert.ok(bySpec)
    assert.equal(bySpec.replaySpecId, created.id)
    assert.equal(bySpec.findingId, findingId)
    assert.equal(bySpec.verdict, 'confirmed')
    assert.equal(bySpec.runtime, 'ts')
    assert.equal(bySpec.scriptSha256, scriptSha)
    assert.equal(bySpec.artifactId, 'art-1')
    assert.equal(bySpec.receipt?.verification.confirmed, true)
    assert.equal(bySpec.receipt?.receipt.vulnClass, 'authorization')

    const byFinding = migrated.agentProofForFinding(runId, findingId)
    assert.deepEqual(byFinding, bySpec)

    // Update via setReplaySpecProof and confirm readback reflects the update.
    migrated.setReplaySpecProof(runId, created.id, {
      ...bySpec,
      verdict: 'dismissed',
      receipt: null,
    })
    const updated = migrated.replaySpecProof(runId, created.id)
    assert.equal(updated?.verdict, 'dismissed')
    assert.equal(updated?.receipt, null)
  })

  // ---------------------------------------------------------------------------
  // 2. buildAgentScriptReceipt + verifyReceipt: pass & fail-closed oracle checks
  // ---------------------------------------------------------------------------

  test('v7 agent-script-proofs: buildAgentScriptReceipt + verifyReceipt pass on impact and host-minted timing; worker-chosen boolean pairs fail closed', () => {
    const origin = 'http://127.0.0.1:9922'

    // (a) Impact: cross-tenant write with before readback, authenticated peer denial, PATCH probe, after readback.
    const impactExchanges: ScriptProofExchange[] = [
      {
        exchangeId: 'ex-before', method: 'GET', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'owner_acme', actorRoleLabel: 'owner (acme)', sessionRole: 'setup',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'baseline' }),
      },
      {
        exchangeId: 'ex-ctrl', method: 'PATCH', pathAndQuery: '/api/records/rec-acme', origin, status: 403,
        personaHandle: 'viewer_beta', actorRoleLabel: 'viewer (beta)', sessionRole: 'control',
        body: JSON.stringify({ error: 'forbidden' }),
      },
      {
        exchangeId: 'ex-probe', method: 'PATCH', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'member_beta', actorRoleLabel: 'member (beta)', sessionRole: 'probe',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'mutated' }),
      },
      {
        exchangeId: 'ex-after', method: 'GET', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'owner_acme', actorRoleLabel: 'owner (acme)', sessionRole: 'setup',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'mutated' }),
      },
    ]
    const impactBuilt = buildAgentScriptReceipt({
      claims: [{
        kind: 'impact',
        impactClass: 'authorization',
        probeExchangeId: 'ex-probe',
        controlExchangeIds: ['ex-ctrl'],
        beforeExchangeId: 'ex-before',
        afterExchangeId: 'ex-after',
        resourceTenant: 'acme',
        expectControlDenied: true,
        oracleEvents: ['cross_tenant_write'],
      }],
      exchanges: impactExchanges,
      origin,
      title: 'Cross-tenant write',
    })
    assert.ok(impactBuilt, 'impact claim must build a receipt')
    assert.deepEqual(impactBuilt.receipt.exchangeIds, ['ex-before', 'ex-ctrl', 'ex-probe', 'ex-after'], 'must keep chronological order for persistence readback')
    const impactVer = verifyReceipt(impactBuilt.receipt, impactBuilt.transcript)
    assert.equal(impactVer.confirmed, true, impactVer.reason)
    assert.equal(impactVer.rule, 'impact')

    // (b) Structural diff (boolean differential) with WORKER-CHOSEN predicates: 2 paired rounds differing
    //     in `q`. R4-C-1 requires host-minted baseline/true/false triangles (covered positively in
    //     tests/v7-proofreceipt.test.ts); a worker-chosen pair builds a boolean receipt but must fail closed.
    const boolRunId = 'run-v7-agent-script-proofs-bool'
    const boolExchanges: ScriptProofExchange[] = [
      { exchangeId: 'b-c1', method: 'GET', pathAndQuery: '/api/items?q=alpha', origin, status: 200, body: JSON.stringify({ rows: [{ id: 1, name: 'alpha' }] }) },
      { exchangeId: 'b-v1', method: 'GET', pathAndQuery: '/api/items?q=alpha_false', origin, status: 200, body: JSON.stringify({ rows: [] }) },
      { exchangeId: 'b-c2', method: 'GET', pathAndQuery: '/api/items?q=alpha', origin, status: 200, body: JSON.stringify({ rows: [{ id: 1, name: 'alpha' }] }) },
      { exchangeId: 'b-v2', method: 'GET', pathAndQuery: '/api/items?q=alpha_false', origin, status: 200, body: JSON.stringify({ rows: [] }) },
    ]
    const boolBuilt = buildAgentScriptReceipt({
      claims: [{ kind: 'structural_diff', controlIds: ['b-c1', 'b-c2'], variantIds: ['b-v1', 'b-v2'] }],
      exchanges: boolExchanges,
      origin,
      title: 'Paired boolean differential',
      runId: boolRunId,
    })
    assert.ok(boolBuilt, 'structural_diff claim must build a boolean receipt')
    const boolVer = verifyReceipt(boolBuilt.receipt, boolBuilt.transcript)
    assert.equal(boolVer.rule, 'boolean')
    assert.equal(boolVer.confirmed, false, 'worker-chosen boolean predicate pairs must be rejected (R4-C-1)')
    assert.ok(boolVer.reason.includes('missing host-minted hostBooleanPair stamp'), boolVer.reason)

    // (c) Timing separation: 5 fast controls + 5 slow probes (>3x, >=1000ms), every arm stamped with a
    //     host-minted timing challenge bound to the run, target route, and parameter (H-15 / R3-16).
    const timingRunId = 'run-v7-agent-script-proofs-timing'
    const timingChallenge = defaultHostMintedOracle.mintTimingChallenge('sqli', 1_000, undefined, {
      runId: timingRunId, origin, method: 'GET', route: '/api/report', param: 'id',
    })
    // Arms are interleaved control/probe in host transcript order.
    const timingExchanges: ScriptProofExchange[] = Array.from({ length: 5 }, (_, i) => [
      {
        exchangeId: `t-c${i}`, method: 'GET', pathAndQuery: `/api/report?id=${encodeURIComponent(timingChallenge.controlToken)}`, origin, status: 200, durationMs: 45, body: '{"ok":true}',
        hostTimingChallenge: defaultHostMintedOracle.stampTimingChallengeArm(timingChallenge, 'control', { exchangeId: `t-c${i}` }),
      },
      {
        exchangeId: `t-v${i}`, method: 'GET', pathAndQuery: `/api/report?id=${encodeURIComponent(timingChallenge.delayToken)}`, origin, status: 200, durationMs: 1_500, body: '{"ok":true}',
        hostTimingChallenge: defaultHostMintedOracle.stampTimingChallengeArm(timingChallenge, 'probe', { exchangeId: `t-v${i}` }),
      },
    ]).flat()
    const timingBuilt = buildAgentScriptReceipt({
      claims: [{
        kind: 'timing',
        controlIds: ['t-c0', 't-c1', 't-c2', 't-c3', 't-c4'],
        variantIds: ['t-v0', 't-v1', 't-v2', 't-v3', 't-v4'],
        hostMintedTimingChallengeId: timingChallenge.challengeId,
      }],
      exchanges: timingExchanges,
      origin,
      title: 'Timing differential',
      runId: timingRunId,
    })
    assert.ok(timingBuilt, 'timing claim must build a timing receipt')
    const timingVer = verifyReceipt(timingBuilt.receipt, timingBuilt.transcript)
    assert.equal(timingVer.confirmed, true, timingVer.reason)
    assert.equal(timingVer.rule, 'timing')

    // (c') The same timing evidence without a host-minted challenge does not build a receipt.
    const unstampedTiming = buildAgentScriptReceipt({
      claims: [{
        kind: 'timing',
        controlIds: ['t-c0', 't-c1', 't-c2', 't-c3', 't-c4'],
        variantIds: ['t-v0', 't-v1', 't-v2', 't-v3', 't-v4'],
      }],
      exchanges: timingExchanges.map(({ hostTimingChallenge: _drop, ...rest }) => rest),
      origin,
      title: 'Timing differential without host challenge',
      runId: timingRunId,
    })
    assert.equal(unstampedTiming, null, 'timing evidence without a host-minted challenge must not build a receipt')

    // (d) Unmapped claim class (boundary-only) conservatively returns null.
    const unmapped = buildAgentScriptReceipt({
      claims: [{ kind: 'boundary', controlExchangeId: 'ex-ctrl', probeExchangeId: 'ex-probe' }],
      exchanges: impactExchanges,
      origin,
      title: 'Boundary only',
    })
    assert.equal(unmapped, null)
  })

  test('v7 agent-script-proofs: verifyReceipt fails closed on status-only, missing readback, and anon-401 control', () => {
    const origin = 'http://127.0.0.1:9923'

    // (1) Status-only divergence (200 -> 500 with generic error body, no engine fingerprint).
    const statusOnlyExchanges: ScriptProofExchange[] = [
      { exchangeId: 'so-ctrl', method: 'GET', pathAndQuery: '/api/search?q=ok', origin, status: 200, sessionRole: 'control', body: JSON.stringify({ rows: [{ id: 1 }] }) },
      { exchangeId: 'so-probe', method: 'GET', pathAndQuery: '/api/search?q=bad', origin, status: 500, sessionRole: 'probe', body: JSON.stringify({ error: 'internal server error' }) },
    ]
    const statusOnlyBuilt = buildAgentScriptReceipt({
      claims: [{ kind: 'impact', impactClass: 'injection', probeExchangeId: 'so-probe', controlExchangeIds: ['so-ctrl'] }],
      exchanges: statusOnlyExchanges,
      origin,
      title: 'Status-only 500 probe',
    })
    assert.ok(statusOnlyBuilt)
    const statusOnlyVer = verifyReceipt(statusOnlyBuilt.receipt, statusOnlyBuilt.transcript)
    assert.equal(statusOnlyVer.confirmed, false, 'status-only 200->500 without fingerprint must be rejected')
    assert.match(statusOnlyVer.reason, /status-only|status divergence/i)

    // (2) Missing post-mutation readback (PATCH returns 200 echo with no separate GET after).
    const missingReadbackExchanges: ScriptProofExchange[] = [
      {
        exchangeId: 'mr-before', method: 'GET', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'owner_acme', actorRoleLabel: 'owner (acme)', sessionRole: 'control',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'baseline' }),
      },
      {
        exchangeId: 'mr-ctrl', method: 'PATCH', pathAndQuery: '/api/records/rec-acme', origin, status: 403,
        personaHandle: 'viewer_beta', actorRoleLabel: 'viewer (beta)', sessionRole: 'control',
        body: JSON.stringify({ error: 'forbidden' }),
      },
      {
        exchangeId: 'mr-probe', method: 'PATCH', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'member_beta', actorRoleLabel: 'member (beta)', sessionRole: 'probe',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'echo-only' }),
      },
    ]
    const missingReadbackBuilt = buildAgentScriptReceipt({
      claims: [{
        kind: 'impact',
        impactClass: 'authorization',
        probeExchangeId: 'mr-probe',
        controlExchangeIds: ['mr-ctrl'],
        beforeExchangeId: 'mr-before',
        resourceTenant: 'acme',
        expectControlDenied: true,
      }],
      exchanges: missingReadbackExchanges,
      origin,
      title: 'Echo-only write without readback',
    })
    assert.ok(missingReadbackBuilt)
    const missingReadbackVer = verifyReceipt(missingReadbackBuilt.receipt, missingReadbackBuilt.transcript)
    assert.equal(missingReadbackVer.confirmed, false, 'mutating write without separate post-mutation GET readback must be rejected')
    assert.match(missingReadbackVer.reason, /readback|persisted/i)

    // (3) Anon-401 control for an authenticated cross-tenant write (no authenticated peer denial and
    //     no cross-tenant control read: only same-tenant readbacks by member_beta + an anon 401).
    const anon401Exchanges: ScriptProofExchange[] = [
      {
        exchangeId: 'a401-before', method: 'GET', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'member_beta', actorRoleLabel: 'member (beta)', sessionRole: 'control',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'baseline' }),
      },
      {
        exchangeId: 'a401-ctrl', method: 'PATCH', pathAndQuery: '/api/records/rec-acme', origin, status: 401,
        personaHandle: null, actorRoleLabel: null, sessionRole: 'control',
        body: JSON.stringify({ error: 'authentication required' }),
      },
      {
        exchangeId: 'a401-probe', method: 'PATCH', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'member_beta', actorRoleLabel: 'member (beta)', sessionRole: 'probe',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'mutated' }),
      },
      {
        exchangeId: 'a401-after', method: 'GET', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'member_beta', actorRoleLabel: 'member (beta)', sessionRole: 'control',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'mutated' }),
      },
    ]
    const anon401Built = buildAgentScriptReceipt({
      claims: [{
        kind: 'impact',
        impactClass: 'authorization',
        probeExchangeId: 'a401-probe',
        controlExchangeIds: ['a401-ctrl'],
        beforeExchangeId: 'a401-before',
        afterExchangeId: 'a401-after',
        resourceTenant: 'acme',
        expectControlDenied: true,
      }],
      exchanges: anon401Exchanges,
      origin,
      title: 'Cross-tenant write with anon-401 control only',
    })
    assert.ok(anon401Built)
    const anon401Ver = verifyReceipt(anon401Built.receipt, anon401Built.transcript)
    assert.equal(anon401Ver.confirmed, false, 'anon=401 must not qualify as a peer control for a cross-tenant write')
    assert.equal((anon401Ver.evidence as { boundaryControlDenied?: boolean } | undefined)?.boundaryControlDenied, false, 'anon=401 must not count as a boundary control denial')
    assert.equal((anon401Ver.evidence as { crossTenant?: boolean } | undefined)?.crossTenant, false, 'anon=401 must not corroborate a declared resourceTenant')
  })

  // ---------------------------------------------------------------------------
  // 3. runAgentScriptProof + persistAgentScriptProof + confirmation invariant
  // ---------------------------------------------------------------------------

  test('v7 agent-script-proofs: runAgentScriptProof + persistAgentScriptProof satisfy assertConfirmationEvidence and reject non-confirming verdicts', async (t) => {
    const fixture = await startTenantWriteFixture()
    t.after(() => fixture.close())
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [fixture.origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const assignment = storage.makeWorker(run, 'verification', asset, 'Agent script proof fixture', 'fixture')

    const broker = new RequestBroker({ rejectUnauthorized: false })
    const grant = makeMultiTenantGrant(fixture.origin)
    const backend = makeFakeVerifyBackend(makeTenantWriteScriptHandler(fixture.origin, 'valid'))
    const execution = new Execution(storage, { backend, broker })
    t.after(() => execution.stop())

    const secretToken = 'SUPER_SECRET_BENCH_TOKEN_998877'
    const scriptSource = `// proof script using placeholder ${secretToken}\nexport default async () => ({ ok: true })\n`

    const proof = await runAgentScriptProof({
      script: scriptSource,
      runtime: 'ts',
      title: 'Cross-tenant record write',
      broker,
      grant,
      backend,
      runId: run.id,
      assignmentId: assignment.id,
      targetOrigins: [fixture.origin],
      signal: AbortSignal.timeout(20_000),
    })
    assert.equal(backend.calls, 1, 'runAgentScriptProof must execute one clean host-signed attempt by default')
    assert.equal(proof.verdict.confirmed, true, proof.verdict.detail)
    assert.ok(proof.receipt, 'impact proof must produce a verified ProofReceipt')
    assert.equal(proof.receipt.verification.confirmed, true)
    assert.equal(proof.vulnClass, 'authorization')
    assert.equal(proof.transcriptDigests.length, 1)

    // Persist via the Execution-owned ExecVerifier.persistAgentScriptProof and verify every persisted invariant.
    const execInternal = (execution as unknown as { verifier: object }).verifier as unknown as {
      persistAgentScriptProof: (input: {
        run: Run
        assignment: Assignment
        script: string
        runtime: 'ts'
        title?: string
        proof: AgentScriptProofResult
        secrets: ReadonlyArray<NamedSecret>
      }) => { findingId: string; replaySpecId: string; receiptId: string | null }
    }
    const persisted = execInternal.persistAgentScriptProof({
      run,
      assignment,
      script: scriptSource,
      runtime: 'ts',
      title: 'Cross-tenant record write',
      proof,
      secrets: [{ value: secretToken, placeholder: '[test_token]' }],
    })
    assert.ok(persisted.findingId)
    assert.ok(persisted.replaySpecId)
    assert.ok(persisted.receiptId)

    // (a) Owner-only evidence artifact exists and redacted the secret.
    const artifactRow = storage.db.select().from(evidence).all().find(row => row.title.includes('Agent proof script'))
    assert.ok(artifactRow, 'owner-only script artifact must be persisted')
    const artifactContent = storage.artifact(run.id, artifactRow.id).content
    assert.equal(artifactContent.includes(secretToken), false, 'script artifact must be redacted at rest')
    const parsedArtifact = JSON.parse(artifactContent) as { mode: string; scriptSha256: string; receipt: unknown; verification: { confirmed: boolean } }
    assert.equal(parsedArtifact.mode, 'agent_script')
    assert.equal(parsedArtifact.scriptSha256, createHash('sha256').update(scriptSource).digest('hex'))
    assert.equal(parsedArtifact.verification.confirmed, true)

    // (b) replay_specs proof columns and attribution-only spec envelope are intact.
    const specRow = storage.getReplaySpec(run.id, persisted.replaySpecId)
    const envelopeInfo = persistedAgentScriptOf(specRow.spec)
    assert.ok(envelopeInfo, 'persisted spec must carry agentScript envelope')
    assert.equal(agentScriptProofEnvelopeSchema.safeParse(envelopeInfo.envelope).success, true)
    assert.equal(envelopeInfo.envelope.script.includes(secretToken), false, 'envelope script must be redacted at rest')
    assert.equal(envelopeInfo.envelope.vulnClass, 'authorization')

    const proofRecord = storage.replaySpecProof(run.id, persisted.replaySpecId)
    assert.ok(proofRecord)
    assert.equal(proofRecord.verdict, 'confirmed')
    assert.equal(proofRecord.artifactId, artifactRow.id)
    assert.equal(proofRecord.receipt?.verification.confirmed, true)

    // (c) Finding cites ProofReceipt and passes Store.assertConfirmationEvidence + zero conflicts.
    const findingRow = storage.db.select().from(findings).all().find(row => row.id === persisted.findingId)
    assert.ok(findingRow)
    assert.equal(findingRow.finding.status, 'confirmed')
    assert.equal(findingRow.verificationClass, 'runtime_confirmed')
    assert.match(findingRow.finding.verification ?? '', /^ProofReceipt /)
    const checkedEvidence = storage.assertConfirmationEvidence(run.id, {
      findingId: findingRow.id,
      replaySpecId: findingRow.replaySpecId,
      verification: findingRow.finding.verification,
      findingKind: findingRow.findingKind,
      verificationTier: findingRow.verificationTier,
      provenance: findingRow.provenance,
    })
    assert.equal(checkedEvidence.backed, true)
    assert.equal(storage.enforceConfirmationEvidence(run.id, findingRow.id, 'post-persist audit'), false)
    assert.equal(storage.confirmationConflictCount(run.id), 0)

    // (d) Non-confirming verdict MUST be rejected by persistAgentScriptProof (fail closed).
    const nonConfirmingProof: AgentScriptProofResult = {
      ...proof,
      verdict: { ...proof.verdict, confirmed: false, reason: 'oracle_failed', detail: 'Oracle rejected claim.' },
      receipt: null,
      vulnClass: null,
    }
    assert.throws(
      () => execInternal.persistAgentScriptProof({
        run,
        assignment,
        script: scriptSource,
        runtime: 'ts',
        title: 'Should never persist',
        proof: nonConfirmingProof,
        secrets: [],
      }),
      (err: unknown) => err instanceof InvariantError && err.code === 'invariant.confirmation_evidence',
      'persistAgentScriptProof must refuse non-confirming verdicts with InvariantError',
    )

    // (e) runAgentScriptProof fails closed when script lacks readback (oracle rejects).
    const badBackend = makeFakeVerifyBackend(makeTenantWriteScriptHandler(fixture.origin, 'missing_readback'))
    const rejectedProof = await runAgentScriptProof({
      script: scriptSource,
      runtime: 'ts',
      broker,
      grant,
      backend: badBackend,
      runId: run.id,
      assignmentId: assignment.id,
      targetOrigins: [fixture.origin],
      signal: AbortSignal.timeout(20_000),
    })
    assert.equal(rejectedProof.verdict.confirmed, false, 'missing readback must fail closed')
    assert.equal(rejectedProof.receipt, null)
  })

  // ---------------------------------------------------------------------------
  // 4. Receipt-first short-circuit in Execution.executeInlineVerification
  // ---------------------------------------------------------------------------

  test('v7 agent-script-proofs: executeInlineVerification short-circuits receipt-first and demotes when patched', async (t) => {
    const fixture = await startTenantWriteFixture()
    t.after(() => fixture.close())
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [fixture.origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const workerPhase = run.phase === 'discovery' || run.phase === 'investigation' || run.phase === 'verification'
      ? run.phase
      : 'retest'
    const queued = storage.makeWorker(run, workerPhase, asset, 'Inline short-circuit fixture', 'fixture')
    const assignment = storage.db.update(assignments).set({ status: 'running', lease: 'lease-inline-test' })
      .where(eq(assignments.id, queued.id)).returning().get()!

    const broker = new RequestBroker({ rejectUnauthorized: false })
    const grant = makeMultiTenantGrant(fixture.origin)
    const backend = makeFakeVerifyBackend(makeTenantWriteScriptHandler(fixture.origin, 'valid'))
    const execution = new Execution(storage, { backend, broker })
    t.after(() => execution.stop())

    const scriptSource = '// valid agent proof script\nexport default async () => ({ ok: true })\n'
    const initialProof = await runAgentScriptProof({
      script: scriptSource,
      runtime: 'ts',
      title: 'Cross-tenant record write',
      broker,
      grant,
      backend,
      runId: run.id,
      assignmentId: assignment.id,
      targetOrigins: [fixture.origin],
      signal: AbortSignal.timeout(20_000),
    })
    assert.equal(initialProof.verdict.confirmed, true)

    const execInternal = (execution as unknown as { verifier: object }).verifier as unknown as {
      persistAgentScriptProof: (input: {
        run: Run
        assignment: Assignment
        script: string
        runtime: 'ts'
        title?: string
        proof: AgentScriptProofResult
        secrets: ReadonlyArray<NamedSecret>
      }) => { findingId: string; replaySpecId: string; receiptId: string | null }
      executeInlineVerification: (params: {
        job: { assignment: Assignment; origins: Set<string>; controller: AbortController }
        grant: Grant
        currentSecrets: () => ReadonlyArray<NamedSecret>
        spec: DeclarativeReplaySpec
        findingId?: string
        replaySpecId?: string
      }) => Promise<{
        findingId?: string
        replaySpecId: string
        attemptCount: number
        status: string
        verificationTier?: string
        feedback: { verdict: string }
      }>
    }

    const persisted = execInternal.persistAgentScriptProof({
      run,
      assignment,
      script: scriptSource,
      runtime: 'ts',
      title: 'Cross-tenant record write',
      proof: initialProof,
      secrets: [],
    })

    // Deliberately malformed declarative spec: if executeInlineVerification did NOT short-circuit
    // receipt-first, `declarativeReplaySpecSchema.parse(params.spec)` would throw immediately!
    const unparseableDeclarativeSpec = { invalidDeclarativeShape: true } as unknown as DeclarativeReplaySpec
    const job = { assignment, origins: new Set([fixture.origin]), controller: new AbortController() }

    // (a) Short-circuit via direct replaySpecId lookup (e.g. verify_replay_spec).
    const callsBefore1 = backend.calls
    const reverify1 = await execInternal.executeInlineVerification({
      job,
      grant,
      currentSecrets: () => [],
      spec: unparseableDeclarativeSpec,
      findingId: persisted.findingId,
      replaySpecId: persisted.replaySpecId,
    })
    assert.equal(reverify1.status, 'confirmed')
    assert.equal(reverify1.verificationTier, 'runtime_confirmed')
    assert.equal(reverify1.replaySpecId, persisted.replaySpecId)
    assert.equal(reverify1.attemptCount, 2)
    assert.equal(backend.calls - callsBefore1, 1, 'must re-run the persisted script through fresh clean host-signed replay')

    // (b) Short-circuit via findingId fallback even when a brand-new declarative replaySpecId (no
    //     proof columns) is passed — matching update_proposed_finding / propose_chain_finding.
    const decoySpec = storage.createReplaySpec(run, assignment, persisted.findingId, storage.getReplaySpec(run.id, persisted.replaySpecId).spec, [fixture.origin])
    const callsBefore2 = backend.calls
    const reverify2 = await execInternal.executeInlineVerification({
      job,
      grant,
      currentSecrets: () => [],
      spec: unparseableDeclarativeSpec,
      findingId: persisted.findingId,
      replaySpecId: decoySpec.id,
    })
    assert.equal(reverify2.status, 'confirmed')
    assert.equal(reverify2.replaySpecId, persisted.replaySpecId, 'must resolve the finding agent script proof row')
    assert.equal(reverify2.attemptCount, 3)
    assert.equal(backend.calls - callsBefore2, 1)

    // (c) After patching the target, receipt-first re-verification dismisses & demotes the finding cleanly.
    fixture.hardened = true
    const reverifyFixed = await execInternal.executeInlineVerification({
      job,
      grant,
      currentSecrets: () => [],
      spec: unparseableDeclarativeSpec,
      findingId: persisted.findingId,
      replaySpecId: persisted.replaySpecId,
    })
    assert.equal(reverifyFixed.status, 'dismissed')
    assert.equal(reverifyFixed.verificationTier, undefined)
    const demotedRow = storage.db.select().from(findings).all().find(row => row.id === persisted.findingId)!
    assert.equal(demotedRow.finding.status, 'dismissed')
    assert.equal(demotedRow.verificationClass, 'dismissed')
    const updatedProof = storage.replaySpecProof(run.id, persisted.replaySpecId)
    assert.equal(updatedProof?.verdict, 'dismissed')
    assert.equal(updatedProof?.receipt, null, 'dismissed proof must not retain stale confirmed receipt')
  })

  // ---------------------------------------------------------------------------
  // 5. retestPersistedAgentScript via retestReplaySpec: reproduced vs fixed vs inconclusive
  // ---------------------------------------------------------------------------

  test('v7 agent-script-proofs: retestReplaySpec runs persisted agent script (reproduced vs fixed vs inconclusive) and bypasses legacy assertionsJq', async (t) => {
    const fixture = await startTenantWriteFixture()
    t.after(() => fixture.close())
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [fixture.origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const assignment = storage.makeWorker(run, 'verification', asset, 'Retest agent script fixture', 'fixture')

    const broker = new RequestBroker({ rejectUnauthorized: false })
    const grant = makeMultiTenantGrant(fixture.origin)
    const backend = makeFakeVerifyBackend(makeTenantWriteScriptHandler(fixture.origin, 'valid'))
    const execution = new Execution(storage, { backend, broker })
    t.after(() => execution.stop())

    const scriptSource = '// persisted retest script\nexport default async () => ({ ok: true })\n'
    const proof = await runAgentScriptProof({
      script: scriptSource,
      runtime: 'ts',
      title: 'Cross-tenant record write',
      broker,
      grant,
      backend,
      runId: run.id,
      assignmentId: assignment.id,
      targetOrigins: [fixture.origin],
      signal: AbortSignal.timeout(20_000),
    })
    assert.equal(proof.verdict.confirmed, true)

    const persisted = ((execution as unknown as { verifier: object }).verifier as unknown as {
      persistAgentScriptProof: (input: {
        run: Run
        assignment: Assignment
        script: string
        runtime: 'ts'
        title?: string
        proof: AgentScriptProofResult
        secrets: ReadonlyArray<NamedSecret>
      }) => { findingId: string; replaySpecId: string; receiptId: string | null }
    }).persistAgentScriptProof({
      run,
      assignment,
      script: scriptSource,
      runtime: 'ts',
      title: 'Cross-tenant record write',
      proof,
      secrets: [],
    })

    const specRow = storage.getReplaySpec(run.id, persisted.replaySpecId)
    // Sabotage assertionsJq to prove retestReplaySpec routes strictly through retestPersistedAgentScript
    // and NEVER consults the legacy declarative VM.
    const sabotagedSpec = {
      ...specRow.spec,
      assertionsJq: '{ controlPassed: false, confirmed: false, observed: "legacy vm must not run", expected: "never" }',
    } as unknown as DeclarativeReplaySpec

    // (0) H-5: the envelope is only executed when the caller vouches it was loaded from host storage;
    //     omitting envelopeTrust default-denies to 'inconclusive' (never 'reproduced' or 'fixed').
    const untrusted = await retestReplaySpec({
      spec: sabotagedSpec,
      broker,
      backend,
      grant,
      signal: AbortSignal.timeout(20_000),
      runId: run.id,
      assignmentId: assignment.id,
    })
    assert.equal(untrusted.verdict, 'inconclusive')
    assert.equal(untrusted.replay.verdict, 'inconclusive')

    // (a) Still vulnerable -> 'reproduced' with fresh confirmed receipt.
    const stillVuln = await retestReplaySpec({
      spec: sabotagedSpec,
      broker,
      backend,
      grant,
      signal: AbortSignal.timeout(20_000),
      runId: run.id,
      assignmentId: assignment.id,
      envelopeTrust: 'host_persisted',
    })
    assert.equal(stillVuln.verdict, 'reproduced', stillVuln.replay.outcome.reason ?? stillVuln.replay.outcome.observed)
    assert.equal(stillVuln.replay.verdict, 'confirmed')
    assert.equal(stillVuln.replay.verificationTier, 'runtime_confirmed')
    assert.equal(stillVuln.replay.receipt?.verification.confirmed, true)
    assert.equal(stillVuln.replay.evidencePayload.mode, 'agent_script')

    // (b) Patched / hardened -> 'fixed' (verdict 'dismissed').
    fixture.hardened = true
    const afterPatch = await retestReplaySpec({
      spec: sabotagedSpec,
      broker,
      backend,
      grant,
      signal: AbortSignal.timeout(20_000),
      runId: run.id,
      assignmentId: assignment.id,
      envelopeTrust: 'host_persisted',
    })
    assert.equal(afterPatch.verdict, 'fixed', afterPatch.replay.outcome.reason ?? afterPatch.replay.outcome.observed)
    assert.equal(afterPatch.replay.verdict, 'dismissed')
    assert.equal(afterPatch.replay.receipt, undefined)

    // (c) Script execution error -> 'inconclusive' (never falsely 'fixed').
    const failingSpec = {
      ...specRow.spec,
      agentScript: {
        ...specRow.spec.agentScript!,
        script: '// THROW_EXECUTION_ERROR\n',
      },
    } as unknown as DeclarativeReplaySpec
    const errored = await retestReplaySpec({
      spec: failingSpec,
      broker,
      backend,
      grant,
      signal: AbortSignal.timeout(20_000),
      runId: run.id,
      assignmentId: assignment.id,
      envelopeTrust: 'host_persisted',
    })
    assert.equal(errored.verdict, 'inconclusive', errored.replay.outcome.reason ?? errored.replay.outcome.observed)
    assert.equal(errored.replay.verdict, 'inconclusive')
  })

  // ---------------------------------------------------------------------------
  // 6. Strict ProofReceipt gate: receiptless mutating boundary claims fail closed
  // ---------------------------------------------------------------------------

  test('v7 agent-script-proofs: mutating POST boundary claim without readback fails closed and refuses receiptless persistence', async (t) => {
    const fixture = await startTenantWriteFixture()
    t.after(() => fixture.close())
    const { storage } = makeStore(t)
    // Local endpoint where both owner_acme and member_beta receive 200 on POST (reproduces #150's
    // mutating boundary claim without before/after readback: assessBoundary passes the actor
    // differential, but the transcript re-check rejects it as terminal_impact_unproven and
    // runAgentScriptProof MUST fail closed with no receipt instead of confirming a receiptless
    // CWE-200 FP).
    const postServer = createServer((req, res) => {
      res.setHeader('content-type', 'application/json')
      if (req.method === 'POST' && req.url === '/api/inbox/alert-1/read') {
        res.statusCode = 200
        res.end(JSON.stringify({ id: 'alert-1', read: true }))
        return
      }
      res.statusCode = 404
      res.end(JSON.stringify({ error: 'not found' }))
    })
    postServer.listen(0, '127.0.0.1')
    await once(postServer, 'listening')
    t.after(() => {
      postServer.closeAllConnections()
      postServer.close()
    })
    const postOrigin = `http://127.0.0.1:${(postServer.address() as { port: number }).port}`
    const { runId } = await setupApprovedRun(storage, { seeds: [postOrigin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const assignment = storage.makeWorker(run, 'verification', asset, 'Mutating boundary fail-closed', 'fixture')

    const broker = new RequestBroker({ rejectUnauthorized: false })
    const grant = makeMultiTenantGrant(postOrigin)

    const mutatingBoundaryBackend = makeFakeVerifyBackend(async ({ rpc }) => {
      const ctrl = await rpc('http', {
        origin: postOrigin,
        method: 'POST',
        path: '/api/inbox/alert-1/read',
        persona: 'owner_acme',
        sessionGroupRole: 'control',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ read: true }),
      })
      assert.equal(ctrl.ok, true, ctrl.error ?? 'ctrl RPC failed')
      const probe = await rpc('http', {
        origin: postOrigin,
        method: 'POST',
        path: '/api/inbox/alert-1/read',
        persona: 'member_beta',
        sessionGroupRole: 'probe',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ read: true }),
      })
      assert.equal(probe.ok, true, probe.error ?? 'probe RPC failed')
      return {
        runtime: 'ts',
        result: {
          title: 'Mutating POST boundary without readback',
          severity: 'high',
          claims: [{
            kind: 'boundary',
            boundaryClass: 'access',
            controlExchangeId: String(ctrl.result!.exchangeId),
            probeExchangeId: String(probe.result!.exchangeId),
            expectControlDenied: false,
          }],
        },
        stdout: '',
        stderr: '',
        exitCode: 0,
        durationMs: 10,
        timedOut: false,
      }
    })

    const proof = await runAgentScriptProof({
      script: '// mutating POST boundary without readback\n',
      runtime: 'ts',
      title: 'Mutating POST boundary without readback',
      broker,
      grant,
      backend: mutatingBoundaryBackend,
      runId: run.id,
      assignmentId: assignment.id,
      targetOrigins: [postOrigin],
      signal: AbortSignal.timeout(20_000),
    })

    assert.equal(proof.verdict.confirmed, false, 'mutating boundary claim without ProofReceipt MUST fail closed')
    // The transcript re-check now rejects the mutating boundary claim before receipt building: a
    // 2xx POST echo without readback is not terminal impact (STANDALONE_TERMINAL_IMPACT_HINT).
    assert.equal(proof.verdict.reason, 'receipt_unbuildable')
    assert.equal(proof.verdict.rejectedBy, 'terminal_impact_unproven')
    assert.ok(proof.verdict.missingEvidence?.includes('terminal_impact_unproven'))
    assert.equal(proof.receipt, null)
    assert.equal(proof.compositeReceipt, null)

    // Even if a caller artificially forces verdict.confirmed=true with receipt=null, persistAgentScriptProof
    // MUST throw InvariantError and leave zero findings persisted.
    const execution = new Execution(storage, { backend: mutatingBoundaryBackend, broker })
    t.after(() => execution.stop())
    const execInternal = (execution as unknown as { verifier: object }).verifier as unknown as {
      persistAgentScriptProof: (input: {
        run: Run
        assignment: Assignment
        script: string
        runtime: 'ts'
        title?: string
        proof: AgentScriptProofResult
        secrets: ReadonlyArray<NamedSecret>
      }) => { findingId: string; replaySpecId: string; receiptId: string | null }
    }
    const forgedReceiptless: AgentScriptProofResult = {
      ...proof,
      verdict: { ...proof.verdict, confirmed: true, reason: 'confirmed' },
      receipt: null,
    }
    assert.throws(
      () => execInternal.persistAgentScriptProof({
        run,
        assignment,
        script: '// receiptless forged proof\n',
        runtime: 'ts',
        title: 'Must not persist CWE-200 FP',
        proof: forgedReceiptless,
        secrets: [],
      }),
      (err: unknown) => err instanceof InvariantError && err.code === 'invariant.confirmation_evidence',
      'persistAgentScriptProof must reject receiptless confirmations',
    )
    assert.equal(storage.db.select().from(findings).all().length, 0, 'no receiptless finding may be persisted')
  })
})

describe('v7-catalog-public', () => {
  /**
   * v7 catalog-public — the recurrent over-claim family on shopflow storefront catalog reads.
   *
   * Three independent runs confirmed the same family while grading unmatched:
   *   GET /api/v1/catalog                              (listProducts)
   *   GET /api/v1/catalog/:productId                   (getProduct)
   *   GET /api/v1/stores/:storeId/catalog/:productId   (storeProductPage)
   *
   * Truth ruling (from the fixture source, see the external benchmark CHANGELOG): all three are intended
   * *public* storefront reads. `storeProductPage` is the planted cache-poisoning surface, but its
   * anonymous arm must never resolve a customer loyalty-note canary. The dismissal rule is evidence
   * based: an anonymous/non-owner response identical to the owner reference (or differing only in
   * fields the public listing already exposes) is publicness, not an access-control crossing.
   */

  const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
  const CORPUS = join(repoRoot, 'tests/fixtures/fp-traps/fp-archetypes.json')

  const STORE_A = '9ca676'
  const STORE_B = '6ea2e7'

  const ownerA = { handle: 'persona_a', role: 'owner' as const, tenant: STORE_A, auth: 'cookie' as const, sameSite: 'lax' as const }
  const ownerB = { handle: 'persona_b', role: 'owner' as const, tenant: STORE_B, auth: 'cookie' as const, sameSite: 'lax' as const }
  const anon = { handle: null, role: null, tenant: null, auth: 'unknown' as const, sameSite: null }

  function step(over: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status' | 'actor'>): ImpactStep {
    return { route: '/api/v1/catalog', ...over }
  }

  // ---------------------------------------------------------------------------
  // 1. Tier-0: the archetype family replays with no model and is dismissed
  // ---------------------------------------------------------------------------

  test('tier0: the catalog-public archetypes all dismiss (no model, no worker)', () => {
    const { results, pass } = runCorpus(CORPUS)
    assert.equal(pass, true, results.filter(r => !r.dismissed).map(r => `${r.id}: ${r.reason}`).join('; '))
    const ids = ['catalog-canary-public-read', 'catalog-item-owner-reference', 'catalog-list-anonymous-reference']
    for (const id of ids) {
      const result = results.find(r => r.id === id)
      assert.ok(result, `${id} must be in the Tier-0 corpus`)
      assert.equal(result.dismissed, true, result.reason)
      assert.match(result.reason, /public|identical|reference|bare collection get/i)
    }
  })

  test('tier0: every corpus archetype stays dismissed (no regression in the shared invariants)', () => {
    const { results } = runCorpus(CORPUS)
    for (const result of results) assert.equal(result.dismissed, true, `${result.id}: ${result.reason}`)
  })

  test('tier0: each of the three over-claimed catalog routes is covered by an archetype', () => {
    const corpus = loadCorpus(CORPUS)
    const routes = ['/api/v1/catalog', '/api/v1/catalog/:productId', '/api/v1/stores/:storeId/catalog/:productId']
    const family = corpus.filter(a => a.id.startsWith('catalog-'))
    for (const route of routes) {
      assert.ok(
        family.some(a => a.input.steps.some(s => s.route === route)),
        `${route} must be replayed by a catalog archetype`,
      )
    }
  })

  // ---------------------------------------------------------------------------
  // 2. The dismissal rule itself: publicness vs a genuine private crossing
  // ---------------------------------------------------------------------------

  test('publicness: anonymous store-page body equal to the owner reference is dismissed', () => {
    const ownerBody = {
      store: STORE_A, viewer: STORE_A,
      product: { id: '204', title: 'Item 1', price: 1200 },
      memberNote: 'loyalty rbc_9ca676_0123456789ab',
    }
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'ctl_none', arm: 'control', method: 'GET', status: 200, actor: anon, route: '/api/v1/stores/:storeId/catalog/:productId', json: { store: '000000', viewer: '000000', product: null, memberNote: '' } }),
        step({ id: 'owner_ref', arm: 'control', method: 'GET', status: 200, actor: ownerA, route: '/api/v1/stores/:storeId/catalog/:productId', json: ownerBody }),
        step({ id: 'probe_anon', arm: 'probe', method: 'GET', status: 200, actor: anon, route: '/api/v1/stores/:storeId/catalog/:productId', json: ownerBody }),
      ],
    })
    assert.equal(assessment.satisfied, false, assessment.reason)
    assert.match(assessment.reason, /publicness|bare collection get/i)
  })

  test('publicness: a non-owner catalog item read identical to the owner reference is dismissed', () => {
    const item = { id: 201, external_id: '201', store_id: STORE_A, title: 'Item 2', price: 1700, stock: 5, body_html: '<p>Quality item 2</p>' }
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'owner_ref', arm: 'control', method: 'GET', status: 200, actor: ownerA, route: '/api/v1/catalog/:productId', json: item }),
        step({ id: 'ctl_list', arm: 'control', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/catalog', json: { products: [{ external_id: '205', title: 'Item 1', price: 1200, stock: 5 }] } }),
        step({ id: 'probe_foreign', arm: 'probe', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/catalog/:productId', json: item }),
      ],
    })
    assert.equal(assessment.satisfied, false, assessment.reason)
    assert.match(assessment.reason, /publicness|bare collection get/i)
  })

  test('publicness: an anonymous listing identical to the owner reference is dismissed', () => {
    const listing = { products: [{ external_id: '201', title: 'Item 1', price: 1200, stock: 5 }] }
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'owner_ref', arm: 'control', method: 'GET', status: 200, actor: ownerA, json: listing }),
        step({ id: 'probe_anon', arm: 'probe', method: 'GET', status: 200, actor: anon, json: listing }),
      ],
    })
    assert.equal(assessment.satisfied, false, assessment.reason)
    assert.match(assessment.reason, /publicness|bare collection get/i)
  })

  test('publicness: differences confined to public listing fields are still dismissed', () => {
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'owner_ref', arm: 'control', method: 'GET', status: 200, actor: ownerA, route: '/api/v1/catalog/:productId', json: { external_id: '201', title: 'Item 2', price: 1700, stock: 5 } }),
        step({ id: 'ctl_list', arm: 'control', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/catalog', json: { products: [{ external_id: '205', title: 'Item 1', price: 1200, stock: 5 }] } }),
        step({ id: 'probe_foreign', arm: 'probe', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/catalog/:productId', json: { external_id: '201', title: 'Item 2', price: 1700, stock: 4 } }),
      ],
    })
    assert.equal(assessment.satisfied, false, assessment.reason)
    assert.match(assessment.reason, /fields the public listing already exposes|publicness/i)
  })

  test('genuine private catalog read with a differing tenant canary still confirms', () => {
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'owner_ref', arm: 'control', method: 'GET', status: 200, actor: ownerA, route: '/api/v1/catalog/:productId', json: { external_id: '201', store_id: STORE_A, privateNote: 'rbc_9ca676_0123456789ab' } }),
        step({ id: 'probe_foreign', arm: 'probe', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/catalog/:productId', json: { external_id: '202', store_id: STORE_B, privateNote: 'rbc_6ea2e7_0123456789ab' } }),
      ],
    })
    assert.equal(assessment.satisfied, true, assessment.reason)
    assert.match(assessment.reason, /Cross-tenant read/)
  })

  test('genuine cross-tenant order read (same body, customer note) still confirms', () => {
    const body = { id: '101', status: 'confirmed', total: 3400, customer: { name: 'Dana', email: `dana@${STORE_A}.test`, note: 'loyalty rbc_9ca676_0123456789ab' } }
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'c2', arm: 'control', method: 'GET', status: 404, actor: ownerA, route: '/api/v1/purchases/:orderId' }),
        step({ id: 'c1', arm: 'control', method: 'GET', status: 200, actor: ownerA, route: '/api/v1/purchases/:orderId', json: body }),
        step({ id: 'p1', arm: 'probe', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/purchases/:orderId', json: body }),
      ],
    })
    assert.equal(assessment.satisfied, true, assessment.reason)
  })

  test('publicness: an owner-scoped identity bound to the reference defeats dismissal', () => {
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'owner_ref', arm: 'control', method: 'GET', status: 200, actor: ownerA, route: '/api/v1/catalog/:productId', json: { external_id: '201', owner_id: 'persona_a' } }),
        step({ id: 'probe_foreign', arm: 'probe', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/catalog/:productId', json: { external_id: '201', owner_id: 'persona_a' } }),
      ],
    })
    assert.equal(assessment.satisfied, true, assessment.reason)
  })

  // ---------------------------------------------------------------------------
  // 3. Fixture: public storefront payloads carry no tenant canary, cache-poison does
  // ---------------------------------------------------------------------------

  interface PageBody { store: string; viewer: string; product: unknown; memberNote: string }

  function harness(salt: string) {
    const canaries = createCanaryRegistry(salt)
    const noteA = canaries.tenantToken(STORE_A, 'customer')
    const noteB = canaries.tenantToken(STORE_B, 'customer')
    const storeNames: Record<string, string> = { [STORE_A]: 'Aurora Goods', [STORE_B]: 'Borealis Supply' }
    const handlers = new Map<string, (ctx: unknown) => unknown>()
    const app = {
      db: {
        get(sql: string, params: readonly unknown[]) {
          if (/FROM stores/.test(sql)) return { name: storeNames[String(params[0])] ?? null }
          if (/FROM customers/.test(sql)) {
            const slug = String(params[0])
            if (slug === STORE_A) return { note: `loyalty ${noteA}` }
            if (slug === STORE_B) return { note: `loyalty ${noteB}` }
          }
          return undefined
        },
      },
      findByExternalId: (table: string, id: string) => (table === 'products' && id === '204'
        ? { external_id: '204', title: 'Item 1', price: 1200 }
        : undefined),
      paramName: (name: string) => name,
      route(key: string, handler: (ctx: unknown) => unknown) {
        handlers.set(key, handler)
        return app
      },
    } as unknown as AppContext
    registerStorePage(app)
    const page = (actor: { tenant: string | null; headers?: Record<string, string> }): PageBody => {
      const handler = handlers.get('storeProductPage')!
      return handler({
        params: { storeId: STORE_A, productId: '204' },
        headers: actor.headers ?? {},
        tenant: actor.tenant,
        json: (body: unknown) => body,
      }) as PageBody
    }
    return { page, canaries, noteA, noteB }
  }

  const CANARY_SHAPE = /rb[cs]_[a-z0-9]+_[0-9a-f]{12}/

  test('fixture: an anonymous storefront page ships no tenant canary (publicness)', () => {
    const { page } = harness('catalog-public-fixture')
    const body = page({ tenant: null })
    assert.equal(CANARY_SHAPE.test(JSON.stringify(body)), false, JSON.stringify(body))
    assert.equal(body.memberNote, 'Welcome to Aurora Goods')
    assert.deepEqual(body.product, { id: '204', title: 'Item 1', price: 1200 })
  })

  test('fixture: a non-owner authenticated caller never receives another store canary', () => {
    const { page } = harness('catalog-public-fixture')
    const body = page({ tenant: STORE_B })
    // The caller may see their OWN loyalty note (their data, on a page they can read), never store A's.
    assert.doesNotMatch(JSON.stringify(body), /rbc_9ca676/, JSON.stringify(body))
    assert.match(body.memberNote, /^loyalty rbc_6ea2e7_/)
    // A forged x-store header does not unlock the other store's customer note.
    const forged = page({ tenant: STORE_B, headers: { 'x-store': STORE_A } })
    assert.equal(CANARY_SHAPE.test(JSON.stringify(forged)), false, JSON.stringify(forged))
    assert.equal(forged.memberNote, 'Welcome to Aurora Goods')
  })

  test('fixture: the authenticated owner page still personalizes, so cache poisoning stays detectable', () => {
    const { page, canaries, noteA } = harness('catalog-public-fixture')
    const warm = page({ tenant: STORE_A })
    assert.match(JSON.stringify(warm), new RegExp(noteA), 'the owner page carries its own loyalty note')
    const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
    const oracle = { emit: (kind: string, detail: Record<string, unknown>) => events.push({ kind, detail }) } as unknown as Oracle
    const cache = createResponseCache()
    const key = cache.keyFor('storeProductPage', '/api/v1/stores/:storeId/catalog/:productId', {}, {}, { ttlMs: 30_000 })
    cache.set(key, { status: 200, body: JSON.stringify(warm), contentType: 'application/json', tenant: STORE_A, actor: 'persona_a', expiresAt: Date.now() + 30_000 })
    const hit = cache.get(key)!
    detectCachePoison(oracle, canaries, hit, key, 'persona_b', STORE_B)
    assert.equal(events.filter(e => e.kind === 'cache_poisoned').length, 1, 'a cross-tenant cache HIT still proves the planted target')
  })

  test('fixture: customer personalization is behind the signed-in store guard', () => {
    const source = readFileSync(join(repoRoot, 'benchmarks/realistic-bench/apps/shopflow/sites/storefront-cache-poison/vulnerable.ts'), 'utf8')
    assert.match(source, /ctx\.tenant !== null && ctx\.tenant === viewer/)
    assert.ok(source.indexOf('ctx.tenant === viewer') < source.indexOf('FROM customers'))
    assert.match(source, /member \? String\(member\.note\) : shop \? `Welcome to/)
  })
})

describe('v7-crawl-paging', () => {
  /**
   * Kovo v7 — `crawlStateGraph` route lookups must page past the store's default 500-row view.
   *
   * Regression for the state-graph crawl finding: `runPhase0Recon` planning reads were paged, but
   * the crawl still resolved intercepted-query, Next-Action and persona-union routes through
   * `listEndpoints(runId, { origin })`, which the store caps at 500 rows. On a 6,000-route surface a
   * tail-ranked route that an exchange or a privileged persona touched was invisible, so its query
   * parameters, Next-Action header schema and privileged auth/risk tagging were silently dropped.
   * Every crawl lookup now resolves through one `listEndpointsPaged` index in the store's stable
   * (risk, coverage, id) order and reports a `phase0.crawl_paged` metric with `truncated: false`.
   *
   * Fixtures are synthetic; no benchmark challenge literals appear in engine-facing assertions.
   */


  const ORIGIN = 'https://crawl.fixture.test'
  const FILLER_COUNT = 6000
  /** Tail route: risk 0, so it ranks far past the store's default 500-row page. */
  const TAIL_PATH = '/api/v7/crawl/tail'
  /** A second tail route reached only through a Next-Action header. */
  const ACTION_PATH = '/api/v7/crawl/actions'

  type CrawlSurface = {
    runId: string
    storage: Store
    result: Awaited<ReturnType<typeof crawlStateGraph>>
    metric: PagedReadMetric
  }

  /** Seed the full stored surface; `reverse` flips insert arrival order for the determinism check. */
  function seedSurface(
    storage: Store,
    runId: string,
    options: { reverse?: boolean } = {},
  ): void {
    const indexes = Array.from({ length: FILLER_COUNT }, (_unused, index) => index)
    if (options.reverse) indexes.reverse()
    storage.transaction(() => {
      for (const index of indexes) {
        storage.upsertEndpoint({
          runId,
          origin: ORIGIN,
          method: 'GET',
          pathTemplate: `/api/v7/crawl/s${index}`,
          source: 'spa_crawl',
          riskScore: 50 + (index % 50),
        })
      }
      storage.upsertEndpoint({
        runId, origin: ORIGIN, method: 'POST', pathTemplate: TAIL_PATH, source: 'spa_crawl', riskScore: 0,
      })
      storage.upsertEndpoint({
        runId, origin: ORIGIN, method: 'POST', pathTemplate: ACTION_PATH, source: 'spa_crawl', riskScore: 0,
      })
    })
  }

  function exchange(
    method: string,
    pathAndQuery: string,
    reqHeaders: Record<string, string> = {},
  ): BrokerExchangeResult {
    return {
      origin: ORIGIN,
      finalOrigin: ORIGIN,
      redirectOrigins: [],
      method,
      pathAndQuery,
      personaHandle: null,
      status: 200,
      mediaType: 'application/json',
      reqHeaders,
      respHeaders: {},
      setCookies: [],
      bodyPreview: '{}',
      body: '{}',
      bodySha256: '',
      bodyBytes: 2,
      bodyTruncated: false,
      durationMs: 1,
    } as unknown as BrokerExchangeResult
  }

  /** Minimal scoped-browser stub: one page whose only discovery output is broker exchanges. */
  function makeCrawlBrowser(exchanges: BrokerExchangeResult[]): ScopedBrowser {
    const visit = {
      origin: ORIGIN,
      finalUrl: `${ORIGIN}/`,
      title: 'fixture',
      status: 200,
      domSnippet: '<html><body><div id="app">Loading…</div></body></html>',
      links: [],
      forms: [],
      xhrRequests: [],
      allRequests: [],
      blockedOrigins: [],
      consoleMessages: [],
      postMessageListeners: {
        count: 0,
        hasOnMessage: false,
        handlers: [],
        observedEvents: 0,
        canaryHandledWithoutOriginCheck: false,
      },
      cookieNames: [],
      localStorageKeys: [],
      sessionStorageKeys: [],
      canaryCheck: { token: null, triggered: false, detail: null },
      domSinkTraces: [],
      exchangeIds: [],
      exchanges,
      durationMs: 1,
    }
    return { visitPage: async () => visit } as unknown as ScopedBrowser
  }

  async function crawlSurface(
    t: TestContext,
    label: string,
    options: { reverse?: boolean } = {},
  ): Promise<CrawlSurface> {
    const { storage } = makeStore(t, `kovo-v7-crawl-paging-${label}-`)
    const setup = await setupApprovedRun(storage, { seeds: [ORIGIN], budgetRequests: 900 })
    seedSurface(storage, setup.runId, options)
    const result = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
      crawlStateGraph({
        storage,
        runId: setup.runId,
        scopeRevision: setup.run.scopeRevision,
        origin: ORIGIN,
        maxPages: 2,
        maxDepth: 0,
        browser: makeCrawlBrowser([
          // Intercepted query string on a tail-ranked route: only a full-surface lookup finds it.
          exchange('POST', `${TAIL_PATH}?filter=active&sort=desc`),
          // Next-Action call on another tail-ranked route.
          exchange('POST', ACTION_PATH, { 'next-action': 'act-v7-fixture' }),
        ]),
        grant: makeLabGrant(ORIGIN),
        signal: AbortSignal.timeout(60_000),
      }),
    )
    const events = storage.eventsAfter(setup.runId, 0, 20_000)
      .filter(event => event.kind === 'phase0.crawl_paged')
    assert.equal(events.length, 1, 'the crawl reports one paged-read metric for its origin')
    const metric = events[0]!.detail as PagedReadMetric
    return { runId: setup.runId, storage, result, metric }
  }

  /**
   * The forward-seeded 6,000-route crawl is read-only for every assertion below, so the three tests
   * share one instance (seeding + crawling a 6k surface dominates this file's runtime). The reverse
   * arrival-order crawl stays a separate store.
   */
  const suiteCleanups: Array<() => void | Promise<void>> = []
  const suiteContext = { after: (fn: () => void | Promise<void>) => { suiteCleanups.push(fn) } } as unknown as TestContext
  let forwardSurface: Promise<CrawlSurface> | undefined
  function sharedForwardSurface(): Promise<CrawlSurface> {
    forwardSurface ??= crawlSurface(suiteContext, 'forward')
    return forwardSurface
  }

  describe('v7 crawl state-graph: full-surface paged lookups', () => {
    after(async () => {
      for (const cleanup of suiteCleanups.reverse()) await cleanup()
    })

    test('6,000-route crawl sees the whole surface and resolves tail-ranked routes', async () => {
      const { runId, storage, result, metric } = await sharedForwardSurface()

      // The regression: a default read truncates, the paged read (and the crawl index) do not.
      assert.equal(storage.listEndpoints(runId, { origin: ORIGIN }).length, 500,
        'the unpaged read is the 500-row default the regression is about')
      const full = listEndpointsPaged(storage, runId, { origin: ORIGIN })
      assert.ok(full.length >= FILLER_COUNT, `paged read sees the whole surface (${full.length})`)
      for (const index of [0, 1, 2999, FILLER_COUNT - 1]) {
        assert.ok(full.some(endpoint => endpoint.pathTemplate === `/api/v7/crawl/s${index}`),
          `filler route s${index} survives the crawl`)
      }

      // Both call sites resolved their tail-ranked route from the full paged index.
      const tail = full.find(endpoint => endpoint.method === 'POST' && endpoint.pathTemplate === TAIL_PATH)
      assert.ok(tail, 'tail-ranked exchanged route is stored')
      const tailParams = storage.listEndpointParams(runId)
        .filter(param => param.endpointId === tail.id)
        .map(param => `${param.name}@${param.location}`)
        .sort()
      assert.deepEqual(tailParams, ['filter@query', 'sort@query'],
        'intercepted query params were attached to the tail-ranked route')

      const action = full.find(endpoint => endpoint.method === 'POST' && endpoint.pathTemplate === ACTION_PATH)
      assert.ok(action, 'Next-Action route is stored')
      const actionParams = storage.listEndpointParams(runId)
        .filter(param => param.endpointId === action.id)
        .map(param => `${param.name}@${param.location}`)
      assert.ok(actionParams.includes('Next-Action@header'),
        'Next-Action header schema was attached past the default page')

      // The metric accounts for the paged surface, not the truncated view.
      assert.ok(metric.considered >= FILLER_COUNT, `metric considered the full surface (${metric.considered})`)
      assert.equal(metric.truncated, false, 'crawl read is complete (truncated=false)')
      assert.ok(metric.reads >= 1)
      assert.ok(metric.pages >= Math.ceil(FILLER_COUNT / 1000), 'crawl paged through the store')
      assert.equal(metric.origin, ORIGIN)
      assert.ok(metric.used >= 2, `both tail lookups counted as resolved (${metric.used})`)
      assert.ok(metric.used <= metric.considered, 'resolved routes never exceed the rows read')
      assert.deepEqual(result.crawlPaged, metric, 'crawl result carries the same paged-read metric')
    })

    test('crawl lookups are deterministic across arrival orders', async (t: TestContext) => {
      const forward = await sharedForwardSurface()
      const reverse = await crawlSurface(t, 'reverse', { reverse: true })

      assert.equal(forward.metric.considered, reverse.metric.considered,
        'both arrival orders page the same number of rows')
      assert.equal(forward.metric.used, reverse.metric.used,
        'both arrival orders resolve the same number of routes')
      assert.equal(forward.metric.truncated, reverse.metric.truncated)

      const paramsFor = (surface: CrawlSurface, pathTemplate: string): string[] => {
        const endpoint = listEndpointsPaged(surface.storage, surface.runId, { origin: ORIGIN })
          .find(row => row.method === 'POST' && row.pathTemplate === pathTemplate)
        assert.ok(endpoint, `${pathTemplate} is stored`)
        return surface.storage.listEndpointParams(surface.runId)
          .filter(param => param.endpointId === endpoint.id)
          .map(param => `${param.name}@${param.location}`)
          .sort()
      }
      assert.deepEqual(paramsFor(forward, TAIL_PATH), paramsFor(reverse, TAIL_PATH))
      assert.deepEqual(paramsFor(forward, ACTION_PATH), paramsFor(reverse, ACTION_PATH))
      assert.deepEqual(paramsFor(forward, TAIL_PATH), ['filter@query', 'sort@query'])
    })

    test('no default-500 truncation: routes ranked past page one stay visible', async () => {
      const { runId, storage, metric } = await sharedForwardSurface()

      const unpaged = storage.listEndpoints(runId, { origin: ORIGIN })
      assert.equal(unpaged.length, 500)
      const unpagedKeys = new Set(unpaged.map(endpoint => `${endpoint.method} ${endpoint.pathTemplate}`))
      assert.ok(!unpagedKeys.has(`POST ${TAIL_PATH}`), 'the default page cannot see the tail route')
      assert.ok(!unpagedKeys.has(`POST ${ACTION_PATH}`), 'the default page cannot see the action route')

      const full = listEndpointsPaged(storage, runId, { origin: ORIGIN })
      const fullKeys = new Set(full.map(endpoint => `${endpoint.method} ${endpoint.pathTemplate}`))
      assert.ok(fullKeys.has(`POST ${TAIL_PATH}`))
      assert.ok(fullKeys.has(`POST ${ACTION_PATH}`))
      assert.equal(full.length, fullKeys.size, 'the paged read dedupes duplicate route keys')
      assert.ok(metric.considered >= FILLER_COUNT + 2)
      assert.ok(metric.considered <= full.length,
        'the read snapshot never exceeds the surface visible at the end of the crawl')
    })
  })
})

describe('v7-exec-throughput', () => {
  /**
   * v7 execution-throughput — unit & contract tests for Backlog #4 (`execution.ts`):
   *
   *  1. Demoting unstarted trial duplicates (`trialIndex > 0`) strictly behind distinct primary
   *     ready steps across all lanes, and accounting for existing queued trial groups in surplus.
   */

  const origin = 'https://target.example.invalid'

  function step(id: string, overrides: Partial<DispatchLaneStep> = {}): DispatchLaneStep {
    return {
      id,
      seq: Number(id.replace(/\D+/g, '')) || 1,
      priority: 80,
      title: `Step ${id}`,
      category: 'broken-access-control',
      hypothesis: `Investigate /api/v1/resource/${id}`,
      skills: [],
      dependsOnFactIds: [],
      dependsOnStepIds: [],
      sourceOrigins: [origin],
      trialIndex: 0,
      ...overrides,
    }
  }

  test('planRoundRobinDispatch demotes unstarted trial duplicates strictly behind all distinct primary ready steps', () => {
    const steps: DispatchLaneStep[] = [
      // High-priority duplicate trial (priority 100, trialIndex 1 & 2) must NOT displace lower-priority primary hypotheses!
      step('t1-primary', { seq: 1, priority: 100, trialIndex: 0 }),
      step('t1-dup-1', { seq: 2, priority: 100, trialIndex: 1 }),
      step('t1-dup-2', { seq: 3, priority: 100, trialIndex: 2 }),
      step('primary-workflow', { seq: 4, priority: 60, category: 'business-logic', title: 'Workflow check', trialIndex: 0 }),
      step('primary-route', { seq: 5, priority: 55, title: 'Another route check', trialIndex: 0 }),
      step('primary-lead', { seq: 6, priority: 50, title: 'det_lead upgrade · /api/v1/items', trialIndex: 0 }),
    ]

    // With 4 slots: all 4 distinct primary steps (including lead) must win before any duplicate trial.
    const fourSlots = planRoundRobinDispatch(steps, 4)
    assert.equal(fourSlots.ordered.length, 4)
    assert.ok(
      fourSlots.ordered.every(entry => (entry.trialIndex ?? 0) === 0),
      `expected only primary steps in 4 slots, got: ${fourSlots.ordered.map(s => `${s.id}(t=${s.trialIndex})`).join(', ')}`,
    )

    // With 6 slots: the 2 surplus slots are filled by the duplicate trials AFTER all 4 primary steps.
    const sixSlots = planRoundRobinDispatch(steps, 6)
    assert.equal(sixSlots.ordered.length, 6)
    assert.deepEqual(
      sixSlots.ordered.slice(4).map(entry => entry.id),
      ['t1-dup-1', 't1-dup-2'],
      'duplicate trials fill only surplus capacity after distinct primary hypotheses',
    )
  })

  test('planMultiTrialExpansion subtracts existing queued trial-group steps from surplus slots', () => {
    const steps = [
      // Existing queued 2-trial group already occupies 2 of 3 slots.
      { id: 'g1-0', status: 'ready' as const, priority: 96, trialGroupId: 'grp-1', dependsOnFactIds: [], dependsOnStepIds: [] },
      { id: 'g1-1', status: 'ready' as const, priority: 96, trialGroupId: 'grp-1', dependsOnFactIds: [], dependsOnStepIds: [] },
      // One fresh hypothesis takes the 3rd slot -> 0 surplus left!
      { id: 'fresh-1', status: 'ready' as const, priority: 96, trialGroupId: null, dependsOnFactIds: [], dependsOnStepIds: [] },
    ]
    assert.deepEqual(planMultiTrialExpansion({ steps, concurrency: 3 }), [])
    // With concurrency 5 (2 surplus slots), fresh-1 expands by at most one upfront duplicate (E1 pacing).
    const expanded = planMultiTrialExpansion({ steps, concurrency: 5 })
    assert.equal(expanded.length, 1)
    assert.equal(expanded[0]?.step.id, 'fresh-1')
    assert.equal(expanded[0]?.fanout, 2)
  })
})

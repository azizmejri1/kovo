/**
 * v8 verify-runner checkpoint/claims telemetry, state-transition ablation seal, and proof fingerprint suites.
 *
 * Consolidated domain suite (test-suite v2): each `describe` block below is one former
 * `tests/<name>.test.ts` file, carried over verbatim with its module-scope helpers, constants, and
 * fixtures scoped inside the block so the merged suites share no symbols.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { dirname, join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { causalFingerprints, normalizeDynamic, TranscriptStore, type VerifyClaim, type VerifyClaimCheck } from '../src/server/verify-claims.ts'
import { createLocalAttemptFactory, VERIFY_NONCE_ENV, VERIFY_RPC_CONTEXT_ENV, VERIFY_RPC_SOCKET_ENV, VERIFY_RPC_TOKEN_ENV, VerifyRpcServer } from '../src/server/verify/rpc/verify-rpc.ts'
import { type AttemptExecution, type VerifyAttemptSession, type VerifyReason, verifyScript } from '../src/server/verify/script/verify-runner.ts'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('v8-q27-fix-runner', async () => {
  /**
   * Regression suite for v8 Q27 Defect #1 (`verify-runner.ts`):
   *  1. Clean exit (0) with 0 claims + host-recorded capability/crypto/async-poll ops
   *     returns `confirmed: false`, `reason: 'checkpoint_only'`, `rejectedBy: 'checkpoint'`,
   *     `missingEvidence: ['composite_receipt']`, and an actionable next-step hint listing
   *     the sealed capability handles (both unit and end-to-end via `VerifyRpcServer`).
   *  2. Non-zero exit or `result.error` maps `rejectedBy` to `'execution'` (never `'claims'`)
   *     with the real execution/RPC error detail (even if a capability was sealed earlier).
   *  3. Failed `latestCompositeVerification` ALWAYS takes precedence over checkpoint/execution/claims.
   *  4. Plain zero-claim runs (and forged stdout/result claims without host transcript ops)
   *     still fail closed as `claims_missing` + `rejectedBy: 'claims'`.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const SDK_DIR = join(REPO_ROOT, 'worker/kovo_verify')

  function makeMockOpenAttempt(
    populate: (transcript: TranscriptStore, attempt: 1 | 2, nonce: string) => void,
    executeFn: (attempt: 1 | 2, nonce: string) => AttemptExecution,
  ) {
    return async ({ attempt, nonce }: { attempt: 1 | 2; nonce: string }): Promise<VerifyAttemptSession> => {
      const transcript = new TranscriptStore()
      populate(transcript, attempt, nonce)
      return {
        nonce,
        transcript,
        async execute() {
          return executeFn(attempt, nonce)
        },
        async close() { /* no-op */ },
      }
    }
  }

  const dummyCandidate = {
    name: 'checkpoint.ts',
    runtime: 'ts' as const,
    code: '// mock',
    title: 'Checkpoint probe',
  }

  test('VerifyReason union includes checkpoint_only', () => {
    const r: VerifyReason = 'checkpoint_only'
    assert.equal(r, 'checkpoint_only')
  })

  test('clean exit (0) with 0 claims and host-sealed capability returns checkpoint_only with sealed handle hint', async () => {
    const verdict = await verifyScript({
      candidate: dummyCandidate,
      openAttempt: makeMockOpenAttempt(
        (transcript, _attempt, nonce) => {
          transcript.record({
            op: 'capability',
            startedAt: Date.now(),
            durationMs: 2,
            request: {
              origin: 'http://127.0.0.1:9999',
              method: 'SEAL',
              pathAndQuery: '/capability/seal/signing_key',
              headers: {},
              bodyBytes: 0,
              bodySha256: 'abc123',
              nonce,
            },
            artifact: {
              kind: 'capability',
              capabilityHandle: 'cap:hop_1:signing_key',
              artifactDigest: 'abc123',
            },
          })
        },
        (_attempt, nonce) => ({
          result: { sdk: 'kovo_verify.ts', nonce, title: 'Hop 1 seal', claims: [] },
          stdout: 'kovo_verify: 0 transcript-backed claim(s) recorded\n',
          stderr: '',
          exitCode: 0,
          durationMs: 12,
        }),
      ),
    })

    assert.equal(verdict.confirmed, false, 'checkpoint_only must NEVER confirm')
    assert.equal(verdict.reason, 'checkpoint_only')
    assert.equal(verdict.rejectedBy, 'checkpoint')
    assert.deepEqual(verdict.missingEvidence, ['composite_receipt'])
    assert.equal(verdict.claimTitle, 'Hop 1 seal')
    assert.match(verdict.detail, /cap:hop_1:signing_key/)
    assert.match(verdict.detail, /ctx\.prove_composite/)
    assert.ok(verdict.usageHint && verdict.usageHint.includes('cap:hop_1:signing_key'))
    assert.match(verdict.usageHint, /ctx\.prove_composite/)
  })

  test('clean exit (0) with 0 claims and crypto / async_poll / extended host ops returns checkpoint_only', async () => {
    // (a) JWT crypto op with derivedCapabilityId
    const jwtVerdict = await verifyScript({
      candidate: dummyCandidate,
      openAttempt: makeMockOpenAttempt(
        (transcript, _attempt, nonce) => {
          transcript.record({
            op: 'crypto',
            startedAt: Date.now(),
            durationMs: 1,
            request: {
              origin: 'http://127.0.0.1:9999',
              method: 'JWT_SIGN',
              pathAndQuery: '/crypto/jwt/HS256',
              headers: {},
              bodyBytes: 0,
              bodySha256: 'def456',
              derivedFromCapabilityId: 'cap:hop_1:hmac_secret',
              nonce,
            },
            artifact: {
              kind: 'crypto',
              derivedFromCapabilityId: 'cap:hop_1:hmac_secret',
              derivedCapabilityId: 'cap:hop_2:jwt_token',
              alg: 'HS256',
              artifactDigest: 'def456',
            },
          })
        },
        (_attempt, nonce) => ({
          result: { sdk: 'kovo_verify.ts', nonce, claims: [] },
          stdout: '',
          stderr: '',
          exitCode: 0,
          durationMs: 5,
        }),
      ),
    })
    assert.equal(jwtVerdict.confirmed, false)
    assert.equal(jwtVerdict.reason, 'checkpoint_only')
    assert.equal(jwtVerdict.rejectedBy, 'checkpoint')
    assert.deepEqual(jwtVerdict.missingEvidence, ['composite_receipt'])
    assert.match(jwtVerdict.detail, /cap:hop_2:jwt_token/)

    // (b) HMAC crypto op only (no newly sealed handle)
    const hmacVerdict = await verifyScript({
      candidate: dummyCandidate,
      openAttempt: makeMockOpenAttempt(
        (transcript, _attempt, nonce) => {
          transcript.record({
            op: 'crypto',
            startedAt: Date.now(),
            durationMs: 1,
            request: {
              origin: 'http://127.0.0.1:9999',
              method: 'HMAC_SIGN',
              pathAndQuery: '/crypto/hmac/sha256',
              headers: {},
              bodyBytes: 10,
              bodySha256: 'aaa111',
              derivedFromCapabilityId: 'cap:hop_1:hmac_secret',
              nonce,
            },
            artifact: {
              kind: 'crypto',
              derivedFromCapabilityId: 'cap:hop_1:hmac_secret',
              alg: 'sha256',
              artifactDigest: 'bbb222',
            },
          })
        },
        (_attempt, nonce) => ({
          result: { sdk: 'kovo_verify.ts', nonce, claims: [] },
          stdout: '',
          stderr: '',
          exitCode: 0,
          durationMs: 5,
        }),
      ),
    })
    assert.equal(hmacVerdict.confirmed, false)
    assert.equal(hmacVerdict.reason, 'checkpoint_only')
    assert.equal(hmacVerdict.rejectedBy, 'checkpoint')
    assert.deepEqual(hmacVerdict.missingEvidence, ['composite_receipt'])
    assert.match(hmacVerdict.detail, /crypto op/i)
    assert.match(hmacVerdict.detail, /ctx\.prove_composite/)

    // (c) async_poll op
    const pollVerdict = await verifyScript({
      candidate: dummyCandidate,
      openAttempt: makeMockOpenAttempt(
        (transcript, _attempt, nonce) => {
          transcript.record({
            op: 'async_poll',
            startedAt: Date.now(),
            durationMs: 150,
            request: {
              origin: 'http://127.0.0.1:9999',
              method: 'POLL',
              pathAndQuery: '/api/jobs/1',
              headers: {},
              bodyBytes: 0,
              bodySha256: 'ccc333',
              nonce,
            },
            artifact: {
              kind: 'async_poll',
              pollRecordId: 'poll-1',
              converged: true,
              tTriggerMs: 1000,
              tObservedMs: 1150,
            },
          })
        },
        (_attempt, nonce) => ({
          result: { sdk: 'kovo_verify.ts', nonce, claims: [] },
          stdout: '',
          stderr: '',
          exitCode: 0,
          durationMs: 160,
        }),
      ),
    })
    assert.equal(pollVerdict.confirmed, false)
    assert.equal(pollVerdict.reason, 'checkpoint_only')
    assert.equal(pollVerdict.rejectedBy, 'checkpoint')
    assert.deepEqual(pollVerdict.missingEvidence, ['composite_receipt'])
    assert.match(pollVerdict.detail, /async poll/i)

    // (d) extended transcript fields (capabilitiesSealed / polls)
    const extVerdict = await verifyScript({
      candidate: dummyCandidate,
      openAttempt: makeMockOpenAttempt(
        (transcript) => {
          Object.assign(transcript as unknown as Record<string, unknown>, { capabilitiesSealed: 1, polls: [{ id: 'p-1' }] })
        },
        (_attempt, nonce) => ({
          result: { sdk: 'kovo_verify.ts', nonce, claims: [] },
          stdout: '',
          stderr: '',
          exitCode: 0,
          durationMs: 5,
        }),
      ),
    })
    assert.equal(extVerdict.confirmed, false)
    assert.equal(extVerdict.reason, 'checkpoint_only')
    assert.equal(extVerdict.rejectedBy, 'checkpoint')
    assert.deepEqual(extVerdict.missingEvidence, ['composite_receipt'])
  })

  test('plain zero-claim run (and forged stdout without host transcript ops) still fails closed as claims_missing + rejectedBy=claims', async () => {
    const verdict = await verifyScript({
      candidate: dummyCandidate,
      openAttempt: makeMockOpenAttempt(
        (transcript, _attempt, nonce) => {
          transcript.record({
            op: 'http',
            startedAt: Date.now(),
            durationMs: 4,
            request: {
              origin: 'http://127.0.0.1:9999',
              method: 'GET',
              pathAndQuery: '/api/health',
              headers: {},
              bodyBytes: 0,
              bodySha256: 'e3b0',
              nonce,
            },
            response: {
              status: 200,
              headers: {},
              bodyBytes: 12,
              bodySha256: '1234',
              mediaType: 'application/json',
            },
          })
        },
        (_attempt, nonce) => ({
          result: { sdk: 'kovo_verify.ts', nonce, claims: [], sealedCapabilities: ['cap:hop_1:forged'] },
          stdout: 'Checkpoint saved (sealed: cap:hop_1:forged)\n',
          stderr: '',
          exitCode: 0,
          durationMs: 8,
        }),
      ),
    })

    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.reason, 'claims_missing')
    assert.equal(verdict.rejectedBy, 'claims')
    assert.deepEqual(verdict.missingEvidence, ['valid_proof_document'])
  })

  test('non-zero exit or result.error maps rejectedBy to execution with real error detail (even after sealing a capability)', async () => {
    // (a) Non-zero exit after sealing a capability -> execution error, NOT checkpoint_only or claims
    const crashAfterSeal = await verifyScript({
      candidate: dummyCandidate,
      openAttempt: makeMockOpenAttempt(
        (transcript, _attempt, nonce) => {
          transcript.record({
            op: 'capability',
            startedAt: Date.now(),
            durationMs: 1,
            request: {
              origin: 'http://127.0.0.1:9999',
              method: 'SEAL',
              pathAndQuery: '/capability/seal/k1',
              headers: {},
              bodyBytes: 0,
              bodySha256: 'abc',
              nonce,
            },
            artifact: {
              kind: 'capability',
              capabilityHandle: 'cap:hop_1:k1',
              artifactDigest: 'abc',
            },
          })
        },
        (_attempt, nonce) => ({
          result: { sdk: 'kovo_verify.ts', nonce, error: 'RPC crypto.hmacSign requires secretHandle.', claims: [] },
          stdout: '',
          stderr: 'kovo_verify: RPC crypto.hmacSign requires secretHandle.\n',
          exitCode: 1,
          durationMs: 14,
        }),
      ),
    })
    assert.equal(crashAfterSeal.confirmed, false)
    assert.notEqual(crashAfterSeal.reason, 'checkpoint_only')
    assert.equal(crashAfterSeal.rejectedBy, 'execution')
    assert.deepEqual(crashAfterSeal.missingEvidence, ['script_completion'])
    assert.equal(crashAfterSeal.exitCode, 1)
    assert.match(crashAfterSeal.stderrPreview ?? '', /crypto\.hmacSign requires secretHandle/)
    assert.match(crashAfterSeal.attempts[0].failures.join(' '), /crypto\.hmacSign requires secretHandle/)

    // (b) Exit code 0 with explicit result.error -> execution error, NOT checkpoint_only or claims
    const resultErrorOnly = await verifyScript({
      candidate: dummyCandidate,
      openAttempt: makeMockOpenAttempt(
        (transcript, _attempt, nonce) => {
          transcript.record({
            op: 'capability',
            startedAt: Date.now(),
            durationMs: 1,
            request: {
              origin: 'http://127.0.0.1:9999',
              method: 'SEAL',
              pathAndQuery: '/capability/seal/k2',
              headers: {},
              bodyBytes: 0,
              bodySha256: 'def',
              nonce,
            },
            artifact: {
              kind: 'capability',
              capabilityHandle: 'cap:hop_1:k2',
              artifactDigest: 'def',
            },
          })
        },
        (_attempt, nonce) => ({
          result: { sdk: 'kovo_verify.ts', nonce, error: 'RPC capability.seal failed: unsupported kind', claims: [] },
          stdout: '',
          stderr: '',
          exitCode: 0,
          durationMs: 9,
        }),
      ),
    })
    assert.equal(resultErrorOnly.confirmed, false)
    assert.notEqual(resultErrorOnly.reason, 'checkpoint_only')
    assert.equal(resultErrorOnly.rejectedBy, 'execution')
    assert.deepEqual(resultErrorOnly.missingEvidence, ['script_completion'])
    assert.match(resultErrorOnly.stderrPreview ?? '', /unsupported kind/)
    assert.match(resultErrorOnly.detail, /unsupported kind/)
    assert.match(resultErrorOnly.attempts[0].failures.join(' '), /unsupported kind/)

    // (c) Script with valid claims that exits non-zero -> reason='execution_failed', rejectedBy='execution'
    const claimThenCrash = await verifyScript({
      candidate: dummyCandidate,
      openAttempt: makeMockOpenAttempt(
        (transcript, _attempt, nonce) => {
          const rec = transcript.record({
            op: 'http',
            startedAt: Date.now(),
            durationMs: 2,
            request: {
              origin: 'http://127.0.0.1:9999',
              method: 'GET',
              pathAndQuery: '/api/item',
              headers: {},
              bodyBytes: 0,
              bodySha256: 'e3b0',
              nonce,
            },
            response: {
              status: 200,
              headers: {},
              bodyBytes: 2,
              bodySha256: '4413',
              mediaType: 'application/json',
            },
          })
          Object.assign(transcript as unknown as Record<string, unknown>, { _lastExId: rec.exchangeId })
        },
        (_attempt, nonce) => ({
          result: {
            sdk: 'kovo_verify.ts',
            nonce,
            title: 'crashed cleanup',
            claims: [{ kind: 'status', exchangeId: 'gx-nonexistent', expected: 200 }],
          },
          stdout: '',
          stderr: 'cleanup boom\n',
          exitCode: 2,
          durationMs: 11,
        }),
      ),
    })
    assert.equal(claimThenCrash.confirmed, false)
    assert.equal(claimThenCrash.reason, 'execution_failed')
    assert.equal(claimThenCrash.exitCode, 2)
    assert.notEqual(claimThenCrash.rejectedBy, 'claims')
  })

  test('failed latestCompositeVerification ALWAYS takes precedence over checkpoint_only, execution, and claims', async () => {
    const populateFailedComposite = (transcript: TranscriptStore, _attempt: 1 | 2, nonce: string) => {
      transcript.record({
        op: 'capability',
        startedAt: Date.now(),
        durationMs: 1,
        request: {
          origin: 'http://127.0.0.1:9999',
          method: 'SEAL',
          pathAndQuery: '/capability/seal/tok',
          headers: {},
          bodyBytes: 0,
          bodySha256: 'abc',
          nonce,
        },
        artifact: {
          kind: 'capability',
          capabilityHandle: 'cap:hop_1:tok',
          artifactDigest: 'abc',
        },
      })
      transcript.recordCompositeVerification({
        chainId: 'chain-1',
        terminalVulnClass: 'cross_tenant_read',
        replayMode: 'fresh_clean_replay',
        hopCount: 2,
        confirmed: false,
        verifiedEdgeCount: 0,
        reason: 'Edge hop_1 -> hop_2 missing consumed capability attestation.',
        failedStage: 'edge_binding',
        rejectedBy: 'edge_binding',
        missingEvidence: ['causal_edge_hop_1_to_hop_2'],
        exchangeIds: [],
      })
    }

    // (a) Clean exit 0 with 0 claims + sealed cap + failed composite -> oracle_failed + edge_binding
    const compClean = await verifyScript({
      candidate: dummyCandidate,
      openAttempt: makeMockOpenAttempt(
        populateFailedComposite,
        (_attempt, nonce) => ({
          result: { sdk: 'kovo_verify.ts', nonce, title: 'Composite attempt', claims: [] },
          stdout: '',
          stderr: '',
          exitCode: 0,
          durationMs: 20,
        }),
      ),
    })
    assert.equal(compClean.confirmed, false)
    assert.equal(compClean.reason, 'oracle_failed')
    assert.equal(compClean.rejectedBy, 'edge_binding')
    assert.deepEqual(compClean.missingEvidence, ['causal_edge_hop_1_to_hop_2'])

    // (b) Non-zero exit + result.error + failed composite -> still preserves edge_binding + missingEvidence
    const compWithExit = await verifyScript({
      candidate: dummyCandidate,
      openAttempt: makeMockOpenAttempt(
        populateFailedComposite,
        (_attempt, nonce) => ({
          result: { sdk: 'kovo_verify.ts', nonce, error: 'AssertionError: composite rejected', claims: [] },
          stdout: '',
          stderr: 'AssertionError: composite rejected\n',
          exitCode: 1,
          durationMs: 20,
        }),
      ),
    })
    assert.equal(compWithExit.confirmed, false)
    assert.equal(compWithExit.rejectedBy, 'edge_binding')
    assert.deepEqual(compWithExit.missingEvidence, ['causal_edge_hop_1_to_hop_2'])
  })

  test('end-to-end with real VerifyRpcServer + TS SDK: seal-only script returns checkpoint_only, RPC error script returns rejectedBy=execution', async t => {
    const server = createServer((req, res) => {
      if (req.url === '/api/bootstrap') {
        const payload = JSON.stringify({ bootstrapToken: 'ephemeral-bootstrap-val-12345' })
        res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) })
        res.end(payload)
        return
      }
      res.writeHead(404)
      res.end('not found')
    })
    await new Promise<void>(resolveReady => server.listen(0, '127.0.0.1', resolveReady))
    t.after(() => server.close())
    const addr = server.address()
    assert.ok(addr && typeof addr === 'object')
    const origin = `http://127.0.0.1:${addr.port}`

    const testerPersona: ResolvedPersona = {
      id: 'persona-tester',
      handle: 'tester',
      roleLabel: 'tester (orgA)',
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-User',
      secret: 'tester-secret-token',
      canaryMarkers: [],
    }
    const grant: Grant = {
      origin,
      tier: 2,
      allowLocalLab: true,
      allowedPorts: [addr.port],
      maxRpsPerOrigin: 100,
      personas: new Map<string, ResolvedPersona>([['tester', testerPersona]]),
      canRead: candidate => candidate === origin,
      audit: () => {},
    }

    const makeFactory = () => createLocalAttemptFactory({
      sdkDir: SDK_DIR,
      createRpcOptions(nonce) {
        return {
          broker: new RequestBroker({ rejectUnauthorized: false }),
          grant,
          runId: `run-q27-${nonce.slice(0, 8)}`,
          assignmentId: 'assignment-q27-runner',
          targetOrigins: [origin],
        }
      },
    })

    // 1. Real TS script that seals a capability and exits cleanly without prove_composite
    const sealOnly = await verifyScript({
      candidate: {
        name: 'seal-only.ts',
        runtime: 'ts',
        title: 'Hop 1 capability seal checkpoint',
        code: `
const r = await ctx.http('/api/bootstrap', { as: 'tester', role: 'probe' })
await ctx.seal_capability({ exchangeId: r.exchangeId, slot: 'bootstrap_tok', hopReceiptId: '1', jsonPath: '$.bootstrapToken', kind: 'api_token' })
return ctx.result({ title: 'Hop 1 capability seal checkpoint' })
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(sealOnly.confirmed, false, 'seal-only checkpoint must not confirm')
    assert.equal(
      sealOnly.reason,
      'checkpoint_only',
      `expected checkpoint_only, got ${sealOnly.reason} (rejectedBy=${sealOnly.rejectedBy}, exitCode=${sealOnly.exitCode}, detail=${sealOnly.detail}, stderr=${sealOnly.stderrPreview ?? ''})`,
    )
    assert.equal(sealOnly.rejectedBy, 'checkpoint')
    assert.deepEqual(sealOnly.missingEvidence, ['composite_receipt'])
    assert.match(sealOnly.detail, /cap:hop_1:bootstrap_tok/)
    assert.match(sealOnly.detail, /ctx\.prove_composite/)
    assert.ok(sealOnly.usageHint && sealOnly.usageHint.includes('cap:hop_1:bootstrap_tok'))

    // 2. Real TS script that triggers a host RPC error -> rejectedBy='execution' with real error detail
    const rpcFail = await verifyScript({
      candidate: {
        name: 'rpc-error.ts',
        runtime: 'ts',
        title: 'Bad HMAC call',
        code: `
await ctx.hmac_sign({ secretHandle: '', payload: 'hello' })
return ctx.result({ title: 'Bad HMAC call' })
`,
      },
      openAttempt: makeFactory(),
    })
    assert.equal(rpcFail.confirmed, false)
    assert.equal(rpcFail.rejectedBy, 'execution')
    assert.equal(rpcFail.exitCode, 1)
    assert.match(rpcFail.stderrPreview ?? '', /secretHandle/i)
    assert.match(rpcFail.attempts[0].failures.join(' '), /secretHandle/i)
  })
})

describe('v8-q28-ablation-seal', async () => {
  /**
   * v8 Queue #28 Regression Suite — Smoking Guns #2 & #3:
   *  1. Entity-scoped clean-session ablation tracking in `verify-rpc.ts` & `composite-receipt.ts`
   *     (`state_transition_binding` on fresh untouched sibling entities, short numeric IDs,
   *     pre-chain controls, `arm: 'control'`, and sound rejection of mutated-entity / session-wide
   *     ablations with actionable diagnostics).
   *  2. `capability.seal` `jsonPath` ergonomics (`$.items[0].id`, `data.token`, `token`,
   *     `$[0].token`, quoted bracket keys) + top-level key-only mismatch diagnostics (never values).
   *  3. Consistent top-level `.json`, `.data`, `.body`, `.text`, `.status`, `.headers`, `.exchangeId`
   *     on `ctx.http` / `ctx.http_send` / `ctx.await_async`.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const MEMBER_A_SECRET = 'member-a-q28-secret-token-01'

  function jsonRes(res: ServerResponse, status: number, value: unknown): void {
    const body = JSON.stringify(value)
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
    res.end(body)
  }

  async function readBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    return Buffer.concat(chunks).toString('utf8')
  }

  interface OrderState { id: string; primed: boolean; approved: boolean }
  const orders = new Map<string, OrderState>()
  let nextOrderSeq = 0
  let sessionMutated = false

  const fixture = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const method = (req.method ?? 'GET').toUpperCase()

    if (url.pathname === '/api/orders' && method === 'POST') {
      const raw = await readBody(req)
      let parsed: { numeric?: boolean } = {}
      try { parsed = raw ? JSON.parse(raw) : {} } catch { /* ignore */ }
      nextOrderSeq += 1
      const id = parsed.numeric ? String(nextOrderSeq) : `ord-${1000 + nextOrderSeq}`
      const order: OrderState = { id, primed: false, approved: false }
      orders.set(id, order)
      return jsonRes(res, 201, { id, tenantId: 'org_b', status: 'draft', order })
    }

    const patchMatch = /^\/api\/orders\/([^/]+)$/.exec(url.pathname)
    if (patchMatch && method === 'GET') {
      const id = decodeURIComponent(patchMatch[1]!)
      const order = orders.get(id)
      if (!order) return jsonRes(res, 404, { error: 'not_found' })
      return jsonRes(res, 200, { id, tenantId: 'org_b', status: order.approved ? 'approved' : order.primed ? 'primed' : 'draft', order })
    }
    if (patchMatch && method === 'PATCH') {
      const id = decodeURIComponent(patchMatch[1]!)
      const order = orders.get(id)
      if (!order) return jsonRes(res, 404, { error: 'not_found' })
      order.primed = true
      return jsonRes(res, 200, { id, tenantId: 'org_b', status: 'primed', primed: true })
    }

    const approveMatch = /^\/api\/orders\/([^/]+)\/approve$/.exec(url.pathname)
    if (approveMatch && method === 'POST') {
      const id = decodeURIComponent(approveMatch[1]!)
      const order = orders.get(id)
      if (!order) return jsonRes(res, 404, { error: 'not_found' })
      if (!order.primed) return jsonRes(res, 403, { error: 'maker_checker_denied', id })
      order.approved = true
      return jsonRes(res, 200, { id, tenantId: 'org_b', status: 'approved', approved: true, payoutCents: 250000 })
    }

    const invMatch = /^\/api\/invoices\/([^/]+)\/approve$/.exec(url.pathname)
    if (invMatch && method === 'POST') {
      return jsonRes(res, 403, { error: 'wrong_route_family' })
    }

    if (url.pathname === '/api/session/elevate' && method === 'POST') {
      sessionMutated = true
      return jsonRes(res, 200, { ok: true, elevated: true })
    }

    if (url.pathname === '/api/session/action' && method === 'POST') {
      if (!sessionMutated) return jsonRes(res, 403, { error: 'not_elevated' })
      return jsonRes(res, 200, { ok: true, done: true })
    }

    if (url.pathname === '/api/seal-sample') {
      return jsonRes(res, 200, {
        authRef: 'bare-tok-111',
        status: 'open',
        privateVal: 'SUPER_PRIVATE_NEVER_LEAK_999',
        data: { authRef: 'nested-tok-222' },
        items: [
          { id: 'item-tok-333', nested: [{ refVal: 'deep-tok-444' }] },
          { id: 'item-tok-555', nested: [{ refVal: 'deep-tok-666' }] },
        ],
        'meta-info': { 'x-tag': 'hyphen-tok-777' },
      })
    }

    if (url.pathname === '/api/seal-array') {
      return jsonRes(res, 200, [
        { authRef: 'arr-tok-888', privateVal: 'NEVER_LEAK_ARR_VAL_888' },
      ])
    }

    if (url.pathname === '/api/plain') {
      const body = 'plain-text-ok'
      res.writeHead(200, { 'content-type': 'text/plain', 'content-length': Buffer.byteLength(body) })
      return res.end(body)
    }

    return jsonRes(res, 404, { error: 'not_found' })
  })

  const port = await new Promise<number>((resolvePort, reject) => {
    fixture.once('error', reject)
    fixture.listen(0, '127.0.0.1', () => {
      const addr = fixture.address()
      if (!addr || typeof addr === 'string') reject(new Error('no port'))
      else resolvePort(addr.port)
    })
  })
  const origin = `http://127.0.0.1:${port}`
  test.after(() => new Promise<void>(r => { fixture.closeAllConnections(); fixture.close(() => r()) }))

  function makeGrant(): Grant {
    const memberA: ResolvedPersona = {
      id: 'persona-member-a',
      handle: 'member_a',
      roleLabel: 'member (org_a)',
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-User',
      secret: MEMBER_A_SECRET,
      canaryMarkers: [],
    }
    return {
      origin,
      tier: 3,
      allowLocalLab: true,
      allowedPorts: [port],
      maxRpsPerOrigin: 200,
      personas: new Map([['member_a', memberA]]),
      canRead: candidate => candidate === origin,
      isStateChangeApproved: () => true,
      audit: () => {},
    }
  }

  function bindEnv(server: VerifyRpcServer): () => void {
    const keys = [VERIFY_RPC_SOCKET_ENV, VERIFY_RPC_TOKEN_ENV, VERIFY_RPC_CONTEXT_ENV, VERIFY_NONCE_ENV] as const
    const prev = keys.map(k => process.env[k])
    process.env[VERIFY_RPC_SOCKET_ENV] = server.socketPath
    process.env[VERIFY_RPC_TOKEN_ENV] = join(server.hostDir, 'token')
    process.env[VERIFY_RPC_CONTEXT_ENV] = join(server.hostDir, 'context.json')
    process.env[VERIFY_NONCE_ENV] = server.nonce
    return () => keys.forEach((k, i) => { if (prev[i] === undefined) delete process.env[k]; else process.env[k] = prev[i] })
  }

  async function startRpc(t: test.TestContext): Promise<{ server: VerifyRpcServer; ctx: VerifyContext }> {
    const server = new VerifyRpcServer({
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant: makeGrant(),
      runId: `run-q28-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assign-q28',
      targetOrigins: [origin],
    })
    await server.start()
    t.after(() => server.close())
    const restore = bindEnv(server)
    t.after(restore)
    return { server, ctx: new VerifyContext() }
  }

  // ============================================================================
  // 1. Entity-Scoped Clean-Session Ablation Tracking
  // ============================================================================

  test('state_transition_binding confirms on post-chain untouched sibling entity (explicit entityId & numeric IDs & arm: control)', async (t) => {
    orders.clear()
    nextOrderSeq = 0
    const { server, ctx } = await startRpc(t)

    // --- Sub-case A: Create Entity A -> Hop 1 PATCH -> Hop 2 POST approve -> Create Entity B -> Ablation on untouched Entity B ---
    const createA = await ctx.http_send('/api/orders', { method: 'POST', as: 'member_a', role: 'setup' })
    assert.equal(createA.status, 201)
    const entityA = (createA.json as { id: string }).id

    const hop1 = await ctx.http_send(`/api/orders/${entityA}`, { method: 'PATCH', as: 'member_a', role: 'probe', entityId: entityA })
    assert.equal(hop1.status, 200)
    const hop2 = await ctx.http_send(`/api/orders/${entityA}/approve`, { method: 'POST', as: 'member_a', role: 'probe', entityId: entityA })
    assert.equal(hop2.status, 200)

    const createB = await ctx.http_send('/api/orders', { method: 'POST', as: 'member_a', role: 'setup' })
    assert.equal(createB.status, 201)
    const entityB = (createB.json as { id: string }).id
    assert.notEqual(entityA, entityB)

    const abUntouchedB = await ctx.http_send(`/api/orders/${entityB}/approve`, {
      method: 'POST', as: 'member_a', role: 'control', replayAttempt: 'ablation_control', entityId: entityB,
    })
    assert.equal(abUntouchedB.status, 403)

    // Verify transcript cleanSession=true on untouched sibling Entity B
    const transcript = server.buildHostSignedTranscript()
    const abBEntry = transcript.entries?.find(e => e.exchangeId === abUntouchedB.exchangeId)
    assert.equal(abBEntry?.cleanSession, true)
    assert.equal(abBEntry?.replayAttempt, 'ablation_control')

    const verdictB = await ctx.prove_composite({
      chainId: 'chain-q28-sibling-ablation',
      terminalVulnClass: 'business_logic',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin, method: 'PATCH', pathAndQuery: `/api/orders/${entityA}` }, exchangeIds: [hop1.exchangeId], entityId: entityA, claimedDelta: 'Primed order creator metadata.' },
        { hopId: 'hop_2', surface: 'http', target: { origin, method: 'POST', pathAndQuery: `/api/orders/${entityA}/approve` }, exchangeIds: [hop2.exchangeId], entityId: entityA, claimedDelta: 'Self-approved order payout.' },
      ],
      causalEdges: [
        { kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: entityA, ablationExchangeIds: [abUntouchedB.exchangeId] },
      ],
      terminalImpact: {
        terminalHopId: 'hop_2',
        summary: 'Bypassed maker-checker invariant via state transition on order.',
        terminalExchangeId: hop2.exchangeId,
        preChainControlExchangeIds: [abUntouchedB.exchangeId],
      },
      replayMode: 'fresh_clean_replay',
    })
    assert.equal(verdictB.confirmed, true, verdictB.reason)

    // --- Sub-case B: Short numeric IDs (/api/orders/3/approve vs /api/orders/4/approve) using arm: 'control' without replayAttempt ---
    const cNum1 = await ctx.http_send('/api/orders', { method: 'POST', as: 'member_a', body: { numeric: true } })
    const numA = (cNum1.json as { id: string }).id
    const h1Num = await ctx.http_send(`/api/orders/${numA}`, { method: 'PATCH', as: 'member_a', role: 'probe' })
    const h2Num = await ctx.http_send(`/api/orders/${numA}/approve`, { method: 'POST', as: 'member_a', role: 'probe' })
    const cNum2 = await ctx.http_send('/api/orders', { method: 'POST', as: 'member_a', body: { numeric: true } })
    const numB = (cNum2.json as { id: string }).id
    const abNumB = await ctx.http_send(`/api/orders/${numB}/approve`, { method: 'POST', as: 'member_a', arm: 'control' })
    assert.equal(abNumB.status, 403)

    const verdictNum = await ctx.prove_composite({
      chainId: 'chain-q28-numeric-sibling',
      terminalVulnClass: 'business_logic',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin, method: 'PATCH', pathAndQuery: `/api/orders/${numA}` }, exchangeIds: [h1Num.exchangeId], entityId: numA, claimedDelta: 'Primed numeric order.' },
        { hopId: 'hop_2', surface: 'http', target: { origin, method: 'POST', pathAndQuery: `/api/orders/${numA}/approve` }, exchangeIds: [h2Num.exchangeId], entityId: numA, claimedDelta: 'Approved numeric order.' },
      ],
      causalEdges: [
        { kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: numA, ablationExchangeIds: [abNumB.exchangeId] },
      ],
      terminalImpact: {
        terminalHopId: 'hop_2',
        summary: 'Bypassed maker-checker invariant on numeric order ID.',
        terminalExchangeId: h2Num.exchangeId,
      },
      replayMode: 'fresh_clean_replay',
    })
    assert.equal(verdictNum.confirmed, true, verdictNum.reason)

    // --- Sub-case C: Pre-chain control BEFORE Hop 1 on the SAME Entity C ---
    const createC = await ctx.http_send('/api/orders', { method: 'POST', as: 'member_a', role: 'setup' })
    const entityC = (createC.json as { id: string }).id
    const preCtrlC = await ctx.http_send(`/api/orders/${entityC}/approve`, { method: 'POST', as: 'member_a', role: 'control', entityId: entityC })
    assert.equal(preCtrlC.status, 403)
    const h1C = await ctx.http_send(`/api/orders/${entityC}`, { method: 'PATCH', as: 'member_a', role: 'probe', entityId: entityC })
    const h2C = await ctx.http_send(`/api/orders/${entityC}/approve`, { method: 'POST', as: 'member_a', role: 'probe', entityId: entityC })

    const verdictPre = await ctx.prove_composite({
      chainId: 'chain-q28-prechain-control',
      terminalVulnClass: 'business_logic',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin, method: 'PATCH', pathAndQuery: `/api/orders/${entityC}` }, exchangeIds: [h1C.exchangeId], entityId: entityC, claimedDelta: 'Primed order C.' },
        { hopId: 'hop_2', surface: 'http', target: { origin, method: 'POST', pathAndQuery: `/api/orders/${entityC}/approve` }, exchangeIds: [h2C.exchangeId], entityId: entityC, claimedDelta: 'Approved order C.' },
      ],
      causalEdges: [
        { kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: entityC, ablationExchangeIds: [preCtrlC.exchangeId] },
      ],
      terminalImpact: {
        terminalHopId: 'hop_2',
        summary: 'Pre-chain control denied before Hop 1 primed and approved order C.',
        terminalExchangeId: h2C.exchangeId,
      },
      replayMode: 'fresh_clean_replay',
    })
    assert.equal(verdictPre.confirmed, true, verdictPre.reason)
  })

  test('state_transition_binding STILL rejects mutated-entity ablation, session-wide dirty ablation, and wrong route family', async (t) => {
    orders.clear()
    nextOrderSeq = 0
    sessionMutated = false
    const { server, ctx } = await startRpc(t)

    // Mutate Entity A WITHOUT passing explicit entityId (path extraction must still track it!)
    const createA = await ctx.http_send('/api/orders', { method: 'POST', as: 'member_a', role: 'setup' })
    const entityA = (createA.json as { id: string }).id
    const hop1 = await ctx.http_send(`/api/orders/${entityA}`, { method: 'PATCH', as: 'member_a', role: 'probe' })
    const hop2 = await ctx.http_send(`/api/orders/${entityA}/approve`, { method: 'POST', as: 'member_a', role: 'probe' })

    // Even if server resets entityA.primed = false so the request returns 403, the host STILL knows entityA was mutated!
    orders.get(entityA)!.primed = false
    const dirtyAblationA = await ctx.http_send(`/api/orders/${entityA}/approve`, {
      method: 'POST', as: 'member_a', role: 'control', replayAttempt: 'ablation_control', entityId: entityA,
    })
    assert.equal(dirtyAblationA.status, 403)

    const dirtyArmOnlyA = await ctx.http_send(`/api/orders/${entityA}/approve`, {
      method: 'POST', as: 'member_a', arm: 'control',
    })
    assert.equal(dirtyArmOnlyA.status, 403)

    // Also test wrong route family control
    const wrongFamCtrl = await ctx.http_send('/api/invoices/inv-99/approve', {
      method: 'POST', as: 'member_a', role: 'control', replayAttempt: 'ablation_control', entityId: 'inv-99',
    })
    assert.equal(wrongFamCtrl.status, 403)

    // Also test non-entity session-wide mutation -> non-entity ablation MUST be cleanSession=false
    await ctx.http_send('/api/session/elevate', { method: 'POST', as: 'member_a', role: 'probe' })
    sessionMutated = false
    const dirtySessionAb = await ctx.http_send('/api/session/action', {
      method: 'POST', as: 'member_a', role: 'control', replayAttempt: 'ablation_control',
    })
    assert.equal(dirtySessionAb.status, 403)

    const tr = server.buildHostSignedTranscript()
    assert.equal(tr.entries?.find(e => e.exchangeId === dirtyAblationA.exchangeId)?.cleanSession, false)
    assert.equal(tr.entries?.find(e => e.exchangeId === dirtyArmOnlyA.exchangeId)?.cleanSession, false)
    assert.equal(tr.entries?.find(e => e.exchangeId === dirtySessionAb.exchangeId)?.cleanSession, false)

    // Mutated Entity A ablation rejects with crystal-clear actionable guidance.
    // R2-C-3: the worker only ever sees the coarse `composite_verification_rejected` verdict (never raw stage/edge
    // oracle feedback); the precise stage + actionable reason are asserted on the host-side verdict.
    const dirtyReceipt = {
      chainId: 'chain-q28-dirty-ablation',
      terminalVulnClass: 'business_logic',
      hops: [
        { hopId: 'hop_prime', surface: 'http', target: { origin, method: 'PATCH', pathAndQuery: `/api/orders/${entityA}` }, exchangeIds: [hop1.exchangeId], entityId: entityA, claimedDelta: 'Primed.' },
        { hopId: 'hop_approve', surface: 'http', target: { origin, method: 'POST', pathAndQuery: `/api/orders/${entityA}/approve` }, exchangeIds: [hop2.exchangeId], entityId: entityA, claimedDelta: 'Approved.' },
      ],
      causalEdges: [
        { kind: 'state_transition_binding', fromHopId: 'hop_prime', toHopId: 'hop_approve', entityId: entityA, ablationExchangeIds: [dirtyAblationA.exchangeId] },
      ],
      terminalImpact: { terminalHopId: 'hop_approve', summary: 'Attempted dirty ablation on already-mutated entity.', terminalExchangeId: hop2.exchangeId },
      replayMode: 'fresh_clean_replay',
    } as const
    const rejDirty = await ctx.prove_composite(dirtyReceipt as never)
    assert.equal(rejDirty.confirmed, false)
    assert.equal(rejDirty.reason, 'composite_verification_rejected')
    const hostDirty = server.verifyComposite(dirtyReceipt)
    assert.equal(hostDirty.confirmed, false)
    assert.equal(hostDirty.failedStage, 'edge_binding')
    assert.ok(hostDirty.reason.includes('cleanSession=false'), hostDirty.reason)
    assert.ok(hostDirty.reason.includes('BEFORE Hop "hop_prime"'), hostDirty.reason)
    assert.ok(hostDirty.reason.includes('fresh untouched sibling entity'), hostDirty.reason)

    // Unrelated route family rejects
    const wrongFamReceipt = {
      ...dirtyReceipt,
      chainId: 'chain-q28-wrong-fam',
      causalEdges: [
        { kind: 'state_transition_binding', fromHopId: 'hop_prime', toHopId: 'hop_approve', entityId: entityA, ablationExchangeIds: [wrongFamCtrl.exchangeId] },
      ],
      terminalImpact: { terminalHopId: 'hop_approve', summary: 'Attempted ablation on unrelated route family.', terminalExchangeId: hop2.exchangeId },
    } as const
    const rejWrongFam = await ctx.prove_composite(wrongFamReceipt as never)
    assert.equal(rejWrongFam.confirmed, false)
    assert.equal(rejWrongFam.reason, 'composite_verification_rejected')
    const hostWrongFam = server.verifyComposite(wrongFamReceipt)
    assert.equal(hostWrongFam.confirmed, false)
    assert.equal(hostWrongFam.failedStage, 'edge_binding')
    assert.ok(hostWrongFam.reason.includes('route_family_mismatch'), hostWrongFam.reason)
  })

  // ============================================================================
  // 2. capability.seal jsonPath Ergonomics & Key-Only Diagnostics
  // ============================================================================

  test('capability.seal supports bare, dot, $., bracket array, root array, and quoted jsonPaths + lists top-level keys only on mismatch', async (t) => {
    const { server, ctx } = await startRpc(t)

    const sample = await ctx.http_send('/api/seal-sample', { as: 'member_a', role: 'probe' })
    assert.equal(sample.status, 200)

    const cases: Array<{ slot: string; jsonPath: string; expectedRaw: string }> = [
      { slot: 's_bare', jsonPath: 'authRef', expectedRaw: 'bare-tok-111' },
      { slot: 's_dot', jsonPath: 'data.authRef', expectedRaw: 'nested-tok-222' },
      { slot: 's_dollar', jsonPath: '$.data.authRef', expectedRaw: 'nested-tok-222' },
      { slot: 's_arr', jsonPath: '$.items[0].id', expectedRaw: 'item-tok-333' },
      { slot: 's_deep', jsonPath: 'items[1].nested[0].refVal', expectedRaw: 'deep-tok-666' },
      { slot: 's_quoted', jsonPath: "$['meta-info']['x-tag']", expectedRaw: 'hyphen-tok-777' },
    ]
    const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex')
    for (const c of cases) {
      const sealed = await ctx.seal_capability({ exchange: sample, hopReceiptId: '1', slot: c.slot, jsonPath: c.jsonPath })
      assert.equal(sealed.handle, `cap:hop_1:${c.slot}`)
      assert.equal(server.capabilityVault.getMeta(sealed.handle)?.sha256, sha256(c.expectedRaw), `jsonPath ${c.jsonPath}`)
    }

    // Root-level array indexing ($[0].authRef)
    const arrSample = await ctx.http_send('/api/seal-array', { as: 'member_a', role: 'probe' })
    const arrSealed = await ctx.seal_capability({ exchange: arrSample, hopReceiptId: '2', slot: 's_root_arr', jsonPath: '$[0].authRef' })
    assert.equal(server.capabilityVault.getMeta(arrSealed.handle)?.sha256, sha256('arr-tok-888'))

    // Mismatch on object: lists top-level key names ONLY, NEVER secret values! (current diagnostic format:
    // `jsonPath "<p>" not found (HTTP <s>, topKeys=[...])`)
    await assert.rejects(
      () => ctx.seal_capability({ exchange: sample, hopReceiptId: '1', slot: 's_miss', jsonPath: 'foo.bar' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.ok(msg.includes('jsonPath "foo.bar" not found'), msg)
        assert.ok(msg.includes('topKeys=[authRef, status, privateVal, data, items, meta-info]'), msg)
        assert.equal(msg.includes('SUPER_PRIVATE_NEVER_LEAK_999'), false, 'must never leak JSON values')
        assert.equal(msg.includes('bare-tok-111'), false, 'must never leak JSON values')
        assert.equal(msg.includes('nested-tok-222'), false, 'must never leak nested JSON values')
        return true
      },
    )

    // Mismatch on root array: lists [0] keys ONLY (as `0.<key>`), NEVER element values!
    await assert.rejects(
      () => ctx.seal_capability({ exchange: arrSample, hopReceiptId: '2', slot: 's_arr_miss', jsonPath: '$[0].missing' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.ok(msg.includes('jsonPath "$[0].missing" not found'), msg)
        assert.ok(msg.includes('topKeys=[0.authRef, 0.privateVal]'), msg)
        assert.equal(msg.includes('NEVER_LEAK_ARR_VAL_888'), false, 'must never leak array element values')
        assert.equal(msg.includes('arr-tok-888'), false, 'must never leak array element values')
        return true
      },
    )
  })

  // ============================================================================
  // 3. Consistent Top-Level .json / .data / .text / .body / .status / .headers / .exchangeId (TS)
  // ============================================================================

  test('TS ctx.http / ctx.http_send / ctx.await_async populate top-level .json, .data, .text, .body, .status, .headers, .exchangeId', async (t) => {
    const { ctx } = await startRpc(t)

    // TypeScript SDK: JSON response via ctx.http & ctx.http_send
    const tsHttp = await ctx.http('/api/seal-sample', { as: 'member_a' })
    const tsSend = await ctx.http_send('/api/seal-sample', { as: 'member_a' })
    for (const res of [tsHttp, tsSend]) {
      assert.equal(res.status, 200)
      assert.ok(res.exchangeId.startsWith('gx-'))
      assert.equal(res.text, res.body)
      assert.equal(typeof res.headers['content-type'], 'string')
      assert.equal((res.json as { authRef: string }).authRef, 'bare-tok-111')
      assert.deepEqual(res.data, res.json)
    }

    // TypeScript SDK: non-JSON response yields json=null, data=null, text===body
    const tsPlain = await ctx.http_send('/api/plain', { as: 'member_a' })
    assert.equal(tsPlain.status, 200)
    assert.equal(tsPlain.body, 'plain-text-ok')
    assert.equal(tsPlain.text, 'plain-text-ok')
    assert.equal(tsPlain.json, null)
    assert.equal(tsPlain.data, null)

    // TypeScript SDK: await_async hydrates exchange.json / exchange.text / exchange.data
    const tsAsync = await ctx.await_async({ path: '/api/seal-sample', persona: 'member_a', expectStatus: 200, timeoutMs: 2000, intervalMs: 20 })
    assert.equal(tsAsync.converged, true)
    assert.equal((tsAsync.exchange?.json as { status: string }).status, 'open')
    assert.equal(tsAsync.exchange?.text, tsAsync.exchange?.body)
    assert.deepEqual(tsAsync.exchange?.data, tsAsync.exchange?.json)
  })

  // ============================================================================
  // 4. LOC Ceilings & Anti-Contamination Gate
  // ============================================================================

  test('LOC ceilings and zero v8 benchmark contamination hold across all touched files', () => {
    const loc = (rel: string) => readFileSync(join(REPO_ROOT, rel), 'utf8').trimEnd().split('\n').length
    assert.ok(loc('src/server/verify/rpc/verify-rpc.ts') <= 2300, `verify-rpc.ts LOC=${loc('src/server/verify/rpc/verify-rpc.ts')} > 2300`)
    assert.ok(loc('src/server/composite-receipt.ts') <= 1650, `composite-receipt.ts LOC=${loc('src/server/composite-receipt.ts')} > 1650`)
    assert.ok(loc('worker/kovo_verify/kovo_verify.ts') <= 900, `kovo_verify.ts LOC=${loc('worker/kovo_verify/kovo_verify.ts')} > 900`)
    // Real-repo v8 contamination scan: asserted once in tests/suite-v8-composite-dag-and-wiring.test.ts (v8-contamination block) and by scripts/check-v8-contamination.ts (worker-gate + CI).
  })
})

describe('v8-q28-fingerprint-fix', async () => {
  /**
   * Regression suite for v8 Q28 Smoking Gun #1 (`verify-claims.ts` + `verify-runner.ts`):
   * Two independently passing verification runs must agree when only fresh-run dynamic
   * identifiers/counters/timestamps/race-win-counts differ, while genuine causal
   * disagreements or oracle failures must still fail closed.
   */

  function recordHttp(
    store: TranscriptStore,
    input: {
      method: string
      pathAndQuery: string
      status: number
      body: string
      nonce: string
      personaHandle?: string
      sessionRole?: 'control' | 'probe' | 'setup'
      op?: 'http' | 'http2'
      bodySha256?: string
    },
  ) {
    return store.record({
      op: input.op ?? 'http',
      startedAt: Date.now(),
      durationMs: 4,
      request: {
        origin: 'http://127.0.0.1:9999',
        method: input.method,
        pathAndQuery: input.pathAndQuery,
        headers: {},
        bodyBytes: 0,
        bodySha256: 'req000',
        nonce: input.nonce,
        ...(input.personaHandle ? { personaHandle: input.personaHandle } : {}),
        ...(input.sessionRole ? { sessionRole: input.sessionRole } : {}),
      },
      response: {
        status: input.status,
        mediaType: 'application/json',
        headers: { 'content-type': 'application/json' },
        bodyBytes: Buffer.byteLength(input.body),
        bodySha256: input.bodySha256 ?? `sha_${input.status}_${Buffer.byteLength(input.body)}_${input.pathAndQuery}`,
      },
      body: input.body,
    })
  }

  function makeMockOpenAttempt(
    runFn: (transcript: TranscriptStore, attempt: 1 | 2, nonce: string) => AttemptExecution,
  ) {
    return async ({ attempt, nonce }: { attempt: 1 | 2; nonce: string }): Promise<VerifyAttemptSession> => {
      const transcript = new TranscriptStore()
      return {
        nonce,
        transcript,
        async execute() {
          return runFn(transcript, attempt, nonce)
        },
        async close() { /* no-op */ },
      }
    }
  }

  const dummyCandidate = {
    name: 'q28-fingerprint.ts',
    runtime: 'ts' as const,
    code: '// mock',
    title: 'Q28 fingerprint regression',
  }

  test('normalizeDynamic normalizes gx IDs, cap handles, and prefixed entity IDs while preserving CWE/static labels', () => {
    const nonce = 'nonce-abc999'
    const input = [
      `nonce=${nonce}`,
      'ex=gx-550e8400-e29b-41d4-a716-446655440000',
      'ex2=gx-11223344',
      'cap=cap:hop_1:ord_a1b2.secret-v2',
      'uuid=123e4567-e89b-12d3-a456-426614174000',
      'ts=2026-11-25T12:07:40.123Z',
      'hex=deadbeef0123456789abcdef',
      'ord=ord_a1b2',
      'ord2=ord_123',
      'inv=inv-9001',
      'chain=chain_ord_c3d4',
    ].join(' ')

    const normalized = normalizeDynamic(input, nonce)
    assert.equal(
      normalized,
      'nonce=<nonce> ex=<gx> ex2=<gx> cap=<cap> uuid=<uuid> ts=<ts> hex=<hex> ord=<id> ord2=<id> inv=<id> chain=chain_<id>',
    )

    // Security-meaningful labels and non-ID snake_case identifiers must NOT be collapsed.
    assert.equal(normalizeDynamic('CWE-639 vs CWE-1321 with SHA-256 and AES-256'), 'CWE-639 vs CWE-1321 with SHA-256 and AES-256')
    assert.equal(normalizeDynamic('dual_tenant_abac fresh_clean_replay user_profile hop_1 tenant_1'), 'dual_tenant_abac fresh_clean_replay user_profile hop_1 tenant_1')
    assert.notEqual(normalizeDynamic('CWE-639 IDOR'), normalizeDynamic('CWE-862 IDOR'))
    assert.notEqual(normalizeDynamic('CWE-1321 proto'), normalizeDynamic('CWE-1236 csv'))
  })

  test('pathFingerprint templates hyphenated prefixed IDs, gx segments, cap handles, and [redacted:...] segments', () => {
    const store1 = new TranscriptStore()
    const store2 = new TranscriptStore()
    const r1 = recordHttp(store1, {
      method: 'POST',
      pathAndQuery: '/api/orders/ord-a1b2/gx-550e8400-e29b-41d4-a716-446655440000/[redacted:secret]/cap:hop_1:tok?id=ord_123&nonce=n1',
      status: 200,
      body: '{"ok":true}',
      nonce: 'n1',
    })
    const r2 = recordHttp(store2, {
      method: 'POST',
      pathAndQuery: '/api/orders/ord-c3d4/gx-99998888/%5Bredacted%3Atoken%5D/cap:hop_2:other?nonce=n2&id=ord_456',
      status: 200,
      body: '{"ok":true}',
      nonce: 'n2',
    })

    const fp1 = causalFingerprints(store1, [{ claim: { kind: 'status', exchangeId: r1.exchangeId, expected: 200 }, passed: true, detail: 'ok', observed: { status: 200 } }], 'n1')
    const fp2 = causalFingerprints(store2, [{ claim: { kind: 'status', exchangeId: r2.exchangeId, expected: 200 }, passed: true, detail: 'ok', observed: { status: 200 } }], 'n2')

    assert.equal(fp1[0]!.path, '/api/orders/*/*/*/*?id&nonce')
    assert.equal(fp2[0]!.path, '/api/orders/*/*/*/*?id&nonce')

    // Static kebab/snake route segments without digits stay distinct.
    const s3 = recordHttp(store1, { method: 'GET', pathAndQuery: '/api/v1/user-profile/credit_cards', status: 200, body: '{}', nonce: 'n1' })
    const fp3 = causalFingerprints(store1, [{ claim: { kind: 'status', exchangeId: s3.exchangeId, expected: 200 }, passed: true, detail: 'ok', observed: { status: 200 } }], 'n1')
    assert.equal(fp3[0]!.path, '/api/v1/user-profile/credit_cards')
  })

  test('composite_receipt fingerprints agree across fresh runs with volatile IDs/timestamps and disagree on structural differences', () => {
    const buildCompositeRun = (opts: {
      nonce: string
      chainId: string
      orderId: string
      tFrom: number
      tTo: number
      oracleFamily: string
      edgeKinds: string[]
      replayMode?: 'fresh_clean_replay' | 'one_shot_transcript'
      hopCount?: number
    }) => {
      const store = new TranscriptStore()
      const ex = recordHttp(store, {
        method: 'POST',
        pathAndQuery: `/api/orders/${opts.orderId}/refund`,
        status: 200,
        body: JSON.stringify({ orderId: opts.orderId, balance: opts.tFrom }),
        nonce: opts.nonce,
      })
      const hostRec = store.recordCompositeVerification({
        chainId: opts.chainId,
        terminalVulnClass: 'economic_conservation',
        replayMode: opts.replayMode ?? 'fresh_clean_replay',
        hopCount: opts.hopCount ?? 2,
        confirmed: true,
        verifiedEdgeCount: opts.edgeKinds.length,
        reason: `verified ${opts.orderId} at ${opts.tTo}`,
        rejectedBy: null,
        missingEvidence: [],
        exchangeIds: [ex.exchangeId],
        terminalExchangeId: ex.exchangeId,
        route: `/api/orders/${opts.orderId}/refund`,
      })
      const claim: VerifyClaim = {
        kind: 'composite_receipt',
        verificationId: hostRec.verificationId,
        chainId: opts.chainId,
        terminalVulnClass: 'economic_conservation',
        route: `/api/orders/${opts.orderId}/refund`,
        exchangeIds: [ex.exchangeId],
        terminalExchangeId: ex.exchangeId,
        replayMode: opts.replayMode ?? 'fresh_clean_replay',
        hopCount: opts.hopCount ?? 2,
        compositeReceipt: {
          causalEdges: opts.edgeKinds.map(kind => ({ kind })),
          terminalImpact: { oracleFamily: opts.oracleFamily },
        },
      }
      const check: VerifyClaimCheck = {
        claim,
        passed: true,
        detail: 'ok',
        observed: {
          confirmed: true,
          terminalOracleFamily: opts.oracleFamily,
          hopCount: opts.hopCount ?? 2,
          verifiedEdgeKinds: opts.edgeKinds,
          modeBVerified: (opts.replayMode ?? 'fresh_clean_replay') === 'one_shot_transcript',
          // Volatile fields that previously broke agreement:
          tFrom: opts.tFrom,
          tTo: opts.tTo,
          entityId: opts.orderId,
          exchangeIds: [ex.exchangeId],
        },
      }
      return causalFingerprints(store, [check], opts.nonce)[0]!
    }

    const run1 = buildCompositeRun({
      nonce: 'nonce-run-1',
      chainId: 'chain_ord_a1b2',
      orderId: 'ord_a1b2',
      tFrom: 1795600001,
      tTo: 1795600009,
      oracleFamily: 'economic_conservation',
      edgeKinds: ['value_binding', 'state_transition_binding'],
    })
    const run2 = buildCompositeRun({
      nonce: 'nonce-run-2',
      chainId: 'chain_ord_c3d4',
      orderId: 'ord_c3d4',
      tFrom: 1795700123,
      tTo: 1795700456,
      oracleFamily: 'economic_conservation',
      edgeKinds: ['state_transition_binding', 'value_binding'],
    })
    assert.deepEqual(run1, run2)
    assert.deepEqual(run1.observed, {
      confirmed: true,
      terminalOracleFamily: 'economic_conservation',
      hopCount: 2,
      verifiedEdgeKinds: ['state_transition_binding', 'value_binding'],
      modeBVerified: false,
    })

    // Structural differences MUST still disagree.
    const diffFamily = buildCompositeRun({
      nonce: 'nonce-run-3',
      chainId: 'chain_ord_e5f6',
      orderId: 'ord_e5f6',
      tFrom: 1795800001,
      tTo: 1795800009,
      oracleFamily: 'dual_tenant_abac',
      edgeKinds: ['value_binding', 'state_transition_binding'],
    })
    assert.notDeepEqual(run1, diffFamily)

    const diffEdges = buildCompositeRun({
      nonce: 'nonce-run-4',
      chainId: 'chain_ord_g7h8',
      orderId: 'ord_g7h8',
      tFrom: 1795800001,
      tTo: 1795800009,
      oracleFamily: 'economic_conservation',
      edgeKinds: ['derived_crypto_binding'],
    })
    assert.notDeepEqual(run1, diffEdges)

    const diffModeB = buildCompositeRun({
      nonce: 'nonce-run-5',
      chainId: 'chain_ord_i9j0',
      orderId: 'ord_i9j0',
      tFrom: 1795800001,
      tTo: 1795800009,
      oracleFamily: 'economic_conservation',
      edgeKinds: ['value_binding', 'state_transition_binding'],
      replayMode: 'one_shot_transcript',
    })
    assert.notDeepEqual(run1, diffModeB)
  })

  test('impact, boundary, and race fingerprints agree across fresh runs with volatile deltas/counts and reject genuine mismatches', () => {
    // 1. Impact: different entity IDs, numeric balances, and counters -> SAME structural fingerprint.
    const s1 = new TranscriptStore()
    const s2 = new TranscriptStore()
    const p1 = recordHttp(s1, { method: 'PATCH', pathAndQuery: '/api/orders/ord_a1b2', status: 200, body: '{"balance":200,"seq":10}', nonce: 'n1', sessionRole: 'probe' })
    const p2 = recordHttp(s2, { method: 'PATCH', pathAndQuery: '/api/orders/ord_c3d4', status: 200, body: '{"balance":300,"seq":11}', nonce: 'n2', sessionRole: 'probe' })

    const impactFp1 = causalFingerprints(s1, [{
      claim: { kind: 'impact', impactClass: 'business_logic', probeExchangeId: p1.exchangeId, oracleEvents: ['invariant_violation'] },
      passed: true,
      detail: 'persisted balance 100 -> 200',
      observed: {
        persisted: true,
        changedFields: ['status', 'balance'],
        protectedFields: ['balance'],
        beforeBalance: 100,
        afterBalance: 200,
        entityId: 'ord_a1b2',
        autoIncrementId: 10,
      },
    }], 'n1')[0]!
    const impactFp2 = causalFingerprints(s2, [{
      claim: { kind: 'impact', impactClass: 'business_logic', probeExchangeId: p2.exchangeId, oracleEvents: ['invariant_violation'] },
      passed: true,
      detail: 'persisted balance 200 -> 300',
      observed: {
        persisted: true,
        changedFields: ['balance', 'status'],
        protectedFields: ['balance'],
        beforeBalance: 200,
        afterBalance: 300,
        entityId: 'ord_c3d4',
        autoIncrementId: 11,
      },
    }], 'n2')[0]!
    assert.deepEqual(impactFp1, impactFp2)
    assert.deepEqual(impactFp1.observed, {
      passed: true,
      impactClass: 'business_logic',
      changedFields: ['balance', 'status'],
      deltaKind: 'protected_field',
      hasPersistedDelta: true,
      hasProtectedDelta: true,
      statusCode: 200,
    })

    // Different changedFields MUST disagree.
    const impactFpDiff = causalFingerprints(s2, [{
      claim: { kind: 'impact', impactClass: 'business_logic', probeExchangeId: p2.exchangeId, oracleEvents: ['invariant_violation'] },
      passed: true,
      detail: 'different field',
      observed: { persisted: true, changedFields: ['note'], protectedFields: [] },
    }], 'n2')[0]!
    assert.notDeepEqual(impactFp1, impactFpDiff)

    // 2. Boundary: different fresh entity paths, controlStep gx IDs, body lengths, timestamps -> SAME fingerprint.
    const c1 = recordHttp(s1, { method: 'GET', pathAndQuery: '/api/orders/ord-a1b2', status: 403, body: '{"error":"denied"}', nonce: 'n1', personaHandle: 'guest', sessionRole: 'control' })
    const b1 = recordHttp(s1, { method: 'GET', pathAndQuery: '/api/orders/ord-a1b2', status: 200, body: '{"id":"ord-a1b2","total":100}', nonce: 'n1', personaHandle: 'member', sessionRole: 'probe' })
    const c2 = recordHttp(s2, { method: 'GET', pathAndQuery: '/api/orders/ord-c3d4', status: 403, body: '{"error":"denied","ts":1795700000}', nonce: 'n2', personaHandle: 'guest', sessionRole: 'control' })
    const b2 = recordHttp(s2, { method: 'GET', pathAndQuery: '/api/orders/ord-c3d4', status: 200, body: '{"id":"ord-c3d4","total":250,"extra":"longer"}', nonce: 'n2', personaHandle: 'member', sessionRole: 'probe' })

    const boundFp1 = causalFingerprints(s1, [{
      claim: { kind: 'boundary', boundaryClass: 'access', controlExchangeId: c1.exchangeId, probeExchangeId: b1.exchangeId },
      passed: true,
      detail: 'crossed',
      observed: { boundaryClass: 'access', controlDenied: true, controlStep: c1.exchangeId, actorDifferential: true, bodyLength: 29, ts: 1795600001 },
    }], 'n1')[0]!
    const boundFp2 = causalFingerprints(s2, [{
      claim: { kind: 'boundary', boundaryClass: 'access', controlExchangeId: c2.exchangeId, probeExchangeId: b2.exchangeId },
      passed: true,
      detail: 'crossed',
      observed: { boundaryClass: 'access', controlDenied: true, controlStep: c2.exchangeId, actorDifferential: true, bodyLength: 45, ts: 1795700009 },
    }], 'n2')[0]!
    assert.deepEqual(boundFp1, boundFp2)
    assert.deepEqual(boundFp1.observed, {
      passed: true,
      boundaryClass: 'access',
      controlStatus: 403,
      probeStatus: 200,
      actorRoleDiff: true,
    })

    // Different control status (401 vs 403) MUST disagree.
    const c2Unauth = recordHttp(s2, { method: 'GET', pathAndQuery: '/api/orders/ord-c3d4', status: 401, body: '{"error":"unauth"}', nonce: 'n2', personaHandle: 'guest', sessionRole: 'control' })
    const boundFpDiff = causalFingerprints(s2, [{
      claim: { kind: 'boundary', boundaryClass: 'access', controlExchangeId: c2Unauth.exchangeId, probeExchangeId: b2.exchangeId },
      passed: true,
      detail: 'crossed',
      observed: { boundaryClass: 'access', controlDenied: true, controlStep: c2Unauth.exchangeId, actorDifferential: true },
    }], 'n2')[0]!
    assert.notDeepEqual(boundFp1, boundFpDiff)

    // 3. Race: 3 successes in Run 1 vs 4 successes in Run 2 (even with reordered 409) -> SAME bucket '>=2'.
    const r1Ids = [200, 200, 200, 409, 409].map((status, idx) =>
      recordHttp(s1, { method: 'POST', pathAndQuery: '/api/coupons/cpn_a1b2/redeem', status, body: `{"r":${idx}}`, nonce: 'n1', op: 'http2', bodySha256: `h1_${idx}` }).exchangeId,
    )
    const r2Ids = [409, 200, 200, 200, 200].map((status, idx) =>
      recordHttp(s2, { method: 'POST', pathAndQuery: '/api/coupons/cpn_c3d4/redeem', status, body: `{"r":${idx}}`, nonce: 'n2', op: 'http2', bodySha256: `h2_${idx}` }).exchangeId,
    )
    const raceFp1 = causalFingerprints(s1, [{
      claim: { kind: 'race', exchangeIds: r1Ids, mode: 'h2-single-packet', expectAllSuccess: false },
      passed: true,
      detail: '3 succeeded',
      observed: { distinctBodies: 3, distinctStatuses: 2, distinctOutcomes: 3, statuses: [200, 200, 200, 409, 409], mode: 'h2-single-packet' },
    }], 'n1')[0]!
    const raceFp2 = causalFingerprints(s2, [{
      claim: { kind: 'race', exchangeIds: r2Ids, mode: 'h2-single-packet', expectAllSuccess: false },
      passed: true,
      detail: '4 succeeded',
      observed: { distinctBodies: 4, distinctStatuses: 2, distinctOutcomes: 4, statuses: [409, 200, 200, 200, 200], mode: 'h2-single-packet' },
    }], 'n2')[0]!
    assert.deepEqual(raceFp1, raceFp2)
    assert.deepEqual(raceFp1.observed, {
      passed: true,
      mode: 'h2-single-packet',
      succeededCountBucket: '>=2',
    })

    // Only 1 success does NOT bucket as '>=2'.
    const raceFpSingle = causalFingerprints(s2, [{
      claim: { kind: 'race', exchangeIds: r2Ids, mode: 'h2-single-packet', expectAllSuccess: false },
      passed: false,
      detail: '1 succeeded',
      observed: { distinctBodies: 1, distinctStatuses: 2, distinctOutcomes: 1, statuses: [200, 409, 409, 409, 409], mode: 'h2-single-packet' },
    }], 'n2')[0]!
    assert.deepEqual(raceFpSingle.observed, {
      passed: false,
      mode: 'h2-single-packet',
      succeededCountBucket: 1,
    })
  })

  test('verifyScript confirms dual fresh composite runs with volatile entity IDs and normalized titles', async () => {
    const verdict = await verifyScript({
      candidate: dummyCandidate,
      openAttempt: makeMockOpenAttempt((transcript, attempt, nonce) => {
        const orderId = attempt === 1 ? 'ord_123' : 'ord_456'
        const chainId = attempt === 1 ? 'chain_ord_a1b2' : 'chain_ord_c3d4'
        const ex = recordHttp(transcript, {
          method: 'POST',
          pathAndQuery: `/api/orders/${orderId}/refund`,
          status: 200,
          body: JSON.stringify({ orderId, balance: attempt === 1 ? 200 : 300 }),
          nonce,
        })
        const hostRec = transcript.recordCompositeVerification({
          chainId,
          terminalVulnClass: 'economic_conservation',
          replayMode: 'fresh_clean_replay',
          hopCount: 2,
          confirmed: true,
          verifiedEdgeCount: 1,
          reason: `Economic overcredit verified on ${orderId}`,
          rejectedBy: null,
          missingEvidence: [],
          exchangeIds: [ex.exchangeId],
          terminalExchangeId: ex.exchangeId,
          route: `/api/orders/${orderId}/refund`,
        })
        return {
          result: {
            sdk: 'kovo_verify.ts',
            nonce,
            title: `Order ${orderId} overcredit (${nonce})`,
            claims: [
              {
                kind: 'composite_receipt',
                verificationId: hostRec.verificationId,
                chainId,
                terminalVulnClass: 'economic_conservation',
                route: `/api/orders/${orderId}/refund`,
                exchangeIds: [ex.exchangeId],
                terminalExchangeId: ex.exchangeId,
                replayMode: 'fresh_clean_replay',
                hopCount: 2,
                compositeReceipt: {
                  causalEdges: [{ kind: 'value_binding' }],
                  terminalImpact: { oracleFamily: 'economic_conservation' },
                },
              },
            ],
          },
          stdout: '',
          stderr: '',
          exitCode: 0,
          durationMs: 10,
        }
      }),
    })

    assert.equal(verdict.confirmed, true, `expected confirmed=true, got ${verdict.reason}: ${verdict.detail} (${verdict.disagreements.join('; ')})`)
    assert.equal(verdict.reason, 'confirmed')
    assert.deepEqual(verdict.disagreements, [])
  })

  test('verifyScript still rejects genuinely different proof titles or when one fresh run fails the oracle', async () => {
    // (a) Different normalized proof titles -> transcript_mismatch
    const titleMismatch = await verifyScript({
      candidate: dummyCandidate,
      doubleReplay: true,
      openAttempt: makeMockOpenAttempt((transcript, attempt, nonce) => {
        const orderId = attempt === 1 ? 'ord_123' : 'ord_456'
        const ex = recordHttp(transcript, {
          method: 'POST',
          pathAndQuery: `/api/orders/${orderId}/refund`,
          status: 200,
          body: '{"ok":true}',
          nonce,
        })
        const hostRec = transcript.recordCompositeVerification({
          chainId: `chain_${orderId}`,
          terminalVulnClass: 'economic_conservation',
          replayMode: 'fresh_clean_replay',
          hopCount: 2,
          confirmed: true,
          verifiedEdgeCount: 1,
          reason: 'verified',
          rejectedBy: null,
          missingEvidence: [],
          exchangeIds: [ex.exchangeId],
          terminalExchangeId: ex.exchangeId,
          route: `/api/orders/${orderId}/refund`,
        })
        return {
          result: {
            sdk: 'kovo_verify.ts',
            nonce,
            title: attempt === 1 ? `Order ${orderId} overcredit` : `Invoice ${orderId} cross-tenant disclosure`,
            claims: [
              {
                kind: 'composite_receipt',
                verificationId: hostRec.verificationId,
                chainId: `chain_${orderId}`,
                terminalVulnClass: 'economic_conservation',
                route: `/api/orders/${orderId}/refund`,
                exchangeIds: [ex.exchangeId],
                terminalExchangeId: ex.exchangeId,
                replayMode: 'fresh_clean_replay',
                hopCount: 2,
              },
            ],
          },
          stdout: '',
          stderr: '',
          exitCode: 0,
          durationMs: 8,
        }
      }),
    })
    assert.equal(titleMismatch.confirmed, false)
    assert.equal(titleMismatch.reason, 'transcript_mismatch')
    assert.equal(titleMismatch.detail, 'Runs reported different proof titles.')

    // (b) Run 1 passes, Run 2 fails host composite oracle -> NEVER confirms!
    const oneFails = await verifyScript({
      candidate: dummyCandidate,
      doubleReplay: true,
      openAttempt: makeMockOpenAttempt((transcript, attempt, nonce) => {
        const orderId = attempt === 1 ? 'ord_123' : 'ord_456'
        const ex = recordHttp(transcript, {
          method: 'POST',
          pathAndQuery: `/api/orders/${orderId}/refund`,
          status: attempt === 1 ? 200 : 409,
          body: attempt === 1 ? '{"ok":true}' : '{"error":"already_refunded"}',
          nonce,
        })
        const hostRec = transcript.recordCompositeVerification({
          chainId: `chain_${orderId}`,
          terminalVulnClass: 'economic_conservation',
          replayMode: 'fresh_clean_replay',
          hopCount: 2,
          confirmed: attempt === 1,
          verifiedEdgeCount: attempt === 1 ? 1 : 0,
          reason: attempt === 1 ? 'verified' : 'Replay rejected duplicate refund',
          ...(attempt === 2 ? { failedStage: 'terminal_impact' } : {}),
          rejectedBy: attempt === 1 ? null : 'composite_terminal_impact',
          missingEvidence: attempt === 1 ? [] : ['economic_conservation'],
          exchangeIds: [ex.exchangeId],
          terminalExchangeId: ex.exchangeId,
          route: `/api/orders/${orderId}/refund`,
        })
        return {
          result: {
            sdk: 'kovo_verify.ts',
            nonce,
            title: `Order ${orderId} overcredit`,
            claims: [
              {
                kind: 'composite_receipt',
                verificationId: hostRec.verificationId,
                chainId: `chain_${orderId}`,
                terminalVulnClass: 'economic_conservation',
                route: `/api/orders/${orderId}/refund`,
                exchangeIds: [ex.exchangeId],
                terminalExchangeId: ex.exchangeId,
                replayMode: 'fresh_clean_replay',
                hopCount: 2,
              },
            ],
          },
          stdout: '',
          stderr: '',
          exitCode: 0,
          durationMs: 8,
        }
      }),
    })
    assert.equal(oneFails.confirmed, false)
    assert.equal(oneFails.reason, 'oracle_failed')
  })
})

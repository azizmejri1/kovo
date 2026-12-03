// @isolated: merged slow shim-codemod suite (6.6s seed) with verify-RPC process.env mutation
/**
 * Architecture worker SDK, prompt contract & shim-retirement closeout suite.
 *
 * Consolidates the former per-proposal arch suites for the thin-client worker SDK (differential probes
 * against a local loopback fixture), the single-source prompt contract and stateful `ChainBuilder` SDK,
 * the patch gate-6 unblock (envelopeTrust, strict syntax/AST, rollback consistency, sensitive repo
 * entries), and the hermetic shim-retirement import codemod.
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  planShimRetirement,
  resolveRetirementTarget,
  rewriteSourceImports,
  runCodemod,
} from '../scripts/codemod-retire-shims.ts'
import type { RewriteContext } from '../scripts/codemod-retire-shims.ts'
import { loadRepoMoveLedger, parseMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import type { PathMoveEntry } from '../scripts/lib/path-aliases.ts'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { compositeProofReceiptSchema } from '../src/server/composite-receipt.ts'
import { applyUnifiedDiffToDirectory } from '../src/server/lab-runner.ts'
import type { LabRunner } from '../src/server/lab-runner.ts'
import {
  buildUnifiedDiffFromSnippet,
  copyRepoTreeWithoutSymlinks,
  deriveGate6EnvelopeTrust,
  detectUnconditionalCallerBreak,
  extractFocusedFileContext,
  generateAndReviewPatch,
  runPatchAuthor,
  runPatchReviewer,
  synthesizeGate6BaselineCaller,
  verifyPatchApplicability,
  verifyStaticAstPostPatch,
} from '../src/server/remediation/patch-workflow.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import { invertUnifiedDiff, parseUnifiedDiff } from '../src/server/unified-diff.ts'
import { evaluateClaims } from '../src/server/verify-claims.ts'
import {
  createLocalAttemptFactory,
  VERIFY_NONCE_ENV,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_TOKEN_ENV,
  VerifyRpcServer,
  verifyScript,
} from '../src/server/verify/rpc/verify-rpc.ts'
import type { VerifyClaim } from '../src/server/verify/rpc/verify-rpc.ts'
import { ChainBuilder, VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { withEnv } from './helpers/with-env.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/arch-c2-thin-sdk.test.ts.
describe('C2 thin-client worker SDK', async () => {
  /**
   * Architecture Wave 3 Proposal C2 — thin-client worker SDK.
   *
   * Defensive QA: differential probes against an intentional local loopback fixture. Verifies that
   *   1. the TS SDK stays within tight LOC budgets and carries zero duplicated statistics / structural
   *      normalization / oracle scoring (the host `verify-rpc.ts` is the single engine),
   *   2. every `ctx.prove_*` helper returns the authoritative host verdict (`prove.*` RPC), so the
   *      helper's `ok` can never diverge from the host transcript oracle, and
   *   3. TS helper calls flow end-to-end through `verifyScript()` fresh double runs.
   */

  const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
  const SDK_DIR = join(REPO_ROOT, 'worker', 'kovo_verify')
  const ALICE = 'alice-thin-sdk-secret-1'
  const BOB = 'bob-thin-sdk-secret-2'

  const state = { balance: 100, hardened: false, wallet: 100, inFlight: 0, seq: 0 }

  function json(res: ServerResponse, status: number, value: unknown): void {
    const body = JSON.stringify(value)
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
    res.end(body)
  }

  async function readBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    return Buffer.concat(chunks).toString('utf8')
  }

  const fixture = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const who = req.headers['x-user'] === ALICE ? 'alice' : req.headers['x-user'] === BOB ? 'bob' : 'anon'
    if (url.pathname === '/items/1') {
      if (state.hardened || who !== 'alice') return json(res, who === 'anon' ? 401 : 403, { error: 'forbidden' })
      return json(res, 200, { owner: 'alice', item: 'item-1', private: 'alice-private-note-77' })
    }
    if (url.pathname === '/state/item') return json(res, 200, { owner: 'alice', balance: state.balance })
    if (url.pathname === '/state/mutate') {
      const parsed = JSON.parse(await readBody(req) || '{}') as { balance?: number }
      if (!state.hardened && typeof parsed.balance === 'number') state.balance = parsed.balance
      return json(res, 200, { ok: true })
    }
    if (url.pathname === '/diff') {
      const nonce = randomUUID()
      const admin = !state.hardened && url.searchParams.get('view') === 'admin'
      res.writeHead(200, { 'content-type': 'text/html' })
      return res.end(admin
        ? `<html><body data-request-id="${nonce}"><h1>Welcome administrator</h1><table id="panel"><tr><td>ledger</td></tr></table></body></html>`
        : `<html><body data-request-id="${nonce}"><p>Access denied</p></body></html>`)
    }
    // Race fixture (conserved-balance contract): prove.race needs a host-executed `readRoute` for the
    // baseline/post/serial conservation check, and a mutating (non-GET) burst.
    if (url.pathname === '/race/wallet' && req.method === 'GET') return json(res, 200, { balance: state.wallet })
    if (url.pathname === '/race/redeem' && req.method === 'POST') {
      const parsed = JSON.parse(await readBody(req) || '{}') as { amount?: number }
      const amount = typeof parsed.amount === 'number' ? parsed.amount : 10
      // Hardened: an idempotent redeem — identical bodies and statuses must not look like a race.
      if (state.hardened) return json(res, 200, { ok: true })
      state.inFlight += 1
      const snapshot = state.wallet
      const concurrent = state.inFlight >= 2
      await new Promise(resolve => setTimeout(resolve, 25))
      state.inFlight -= 1
      state.seq += 1
      // Vulnerable: concurrent writers overwrite from a stale snapshot (lost update / under-debit).
      state.wallet = concurrent ? snapshot - amount : state.wallet - amount
      return json(res, 200, { ok: true, tx: `tx-${state.seq}`, debited: amount, remaining: state.wallet })
    }
    return json(res, 404, { error: 'not found' })
  })

  const port = await new Promise<number>((resolve, reject) => {
    fixture.once('error', reject)
    fixture.listen(0, '127.0.0.1', () => {
      const address = fixture.address()
      if (!address || typeof address === 'string') reject(new Error('no port'))
      else resolve(address.port)
    })
  })
  const origin = `http://127.0.0.1:${port}`
  test.after(() => new Promise<void>(resolve => { fixture.closeAllConnections(); fixture.close(() => resolve()) }))

  function persona(handle: string, secret: string): ResolvedPersona {
    return { id: `persona-${handle}`, handle, roleLabel: 'member (acme)', originAllowlist: [origin], authKind: 'header', headerName: 'X-User', secret, canaryMarkers: [] }
  }

  function makeGrant(): Grant {
    return {
      origin,
      tier: 2,
      allowLocalLab: true,
      allowedPorts: [port],
      maxRpsPerOrigin: 200,
      personas: new Map([['alice', persona('alice', ALICE)], ['bob', persona('bob', BOB)]]),
      canRead: candidate => candidate === origin,
      isStateChangeApproved: () => true,
      audit: () => {},
    }
  }

  const brokerFactory = () => new RequestBroker({ transportConfig: { http2: false } })

  const factory = () => createLocalAttemptFactory({
    sdkDir: SDK_DIR,
    createRpcOptions: () => ({
      broker: brokerFactory(),
      grant: makeGrant(),
      runId: `run-thin-sdk-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assignment-thin-sdk',
      targetOrigins: [origin],
    }),
  })

  function reset(): void {
    state.balance = 100
    state.hardened = false
    state.wallet = 100
    state.inFlight = 0
    state.seq = 0
  }

  const describeVerdict = (v: Awaited<ReturnType<typeof verifyScript>>) =>
    `${v.reason}: ${v.detail} | ${v.attempts.map(a => a.failures.join('; ') + ' | stderr=' + (a.stderr ?? '')).join(' || ')}`

  // ---------------------------------------------------------------------------
  // 1. Static budgets: thin SDKs, single host engine
  // ---------------------------------------------------------------------------

  test('thin SDK stays within LOC budget and carries zero duplicated stats/normalization/oracle scoring', () => {
    const ts = readFileSync(join(SDK_DIR, 'kovo_verify.ts'), 'utf8')
    const rpcSrc = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/verify-rpc.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')
    const loc = (text: string) => text.trimEnd().split('\n').length
    assert.ok(loc(ts) <= 900, `kovo_verify.ts is ${loc(ts)} LOC (must be <= 900)`)

    for (const forbidden of [/\bmannWhitneyU\b/, /\bfunction erf\b/, /\bnormalCdf\b/, /\bfunction median\b/, /\bfunction mad\b/, /STRUCTURAL_[A-Z_]+_RE/, /normalizeStructuralTokens/, /\bchangedTokens\b/, /\btokenSet\b/]) {
      assert.equal(forbidden.test(ts), false, `kovo_verify.ts must not duplicate ${forbidden}`)
    }
    // TS SDK delegates every prove_* helper to the host `prove.*` RPCs.
    for (const op of ['prove.accessBoundary', 'prove.persistedMutation', 'prove.differential', 'prove.oob', 'prove.race', 'prove.injection']) {
      assert.ok(ts.includes(`'${op}'`), `kovo_verify.ts must call ${op}`)
      assert.ok(rpcSrc.includes(`op === '${op}'`), `verify-rpc.ts must dispatch ${op}`)
    }
    // Backward-compatible method names and aliases survive.
    for (const method of ['prove_access_boundary(', 'proveAccessBoundary(', 'prove_persisted_mutation(', 'prove_boolean_or_timing_diff(', 'prove_oob_callback(', 'prove_race_burst(', 'prove_injection_differential(', 'prove_composite(', 'proveComposite(', 'seal_capability(', 'hmac_sign(', 'jwt_sign(', 'await_async(']) {
      assert.ok(ts.includes(method), `kovo_verify.ts missing ${method}`)
    }
  })

  // ---------------------------------------------------------------------------
  // 2. Helper verdict == host oracle verdict (no "SDK passed, host rejected")
  // ---------------------------------------------------------------------------

  function bindEnv(server: VerifyRpcServer): () => void {
    const keys = [VERIFY_RPC_SOCKET_ENV, VERIFY_RPC_TOKEN_ENV, VERIFY_RPC_CONTEXT_ENV, VERIFY_NONCE_ENV] as const
    const previous = keys.map(key => process.env[key])
    process.env[VERIFY_RPC_SOCKET_ENV] = server.socketPath
    process.env[VERIFY_RPC_TOKEN_ENV] = join(server.hostDir, 'token')
    process.env[VERIFY_RPC_CONTEXT_ENV] = join(server.hostDir, 'context.json')
    process.env[VERIFY_NONCE_ENV] = server.nonce
    return () => keys.forEach((key, i) => { if (previous[i] === undefined) delete process.env[key]; else process.env[key] = previous[i] })
  }

  test('every prove_* helper verdict matches the host transcript oracle on vulnerable and hardened fixtures', async () => {
    reset()
    const server = new VerifyRpcServer({
      broker: brokerFactory(),
      grant: makeGrant(),
      runId: 'run-thin-sdk-direct',
      assignmentId: 'assignment-thin-sdk-direct',
      nonce: randomUUID().replace(/-/g, ''),
      targetOrigins: [origin],
    })
    await server.start()
    const restore = bindEnv(server)
    try {
      const ctx = new VerifyContext()
      const agree = (ok: boolean, claims: VerifyClaim[] | VerifyClaim) => {
        const oracle = evaluateClaims(server.transcript, Array.isArray(claims) ? claims : [claims])
        assert.equal(ok, oracle.passed, `helper ok=${ok} must equal host oracle passed=${oracle.passed}: ${oracle.failures.join('; ')}`)
      }
      for (const hardened of [false, true]) {
        state.hardened = hardened
        const boundary = await ctx.prove_access_boundary({ controlPersona: 'bob', probePersona: 'alice', route: '/items/1' })
        assert.equal(boundary.ok, !hardened, boundary.missingEvidence.join(','))
        assert.equal(boundary.confirmed, boundary.ok)
        if (hardened) assert.deepEqual(boundary.missingEvidence, ['variant_crossed'])
        agree(boundary.ok, boundary.claim as unknown as VerifyClaim)

        const diff = await ctx.prove_boolean_or_timing_diff({ control: '/diff?view=user', variant: '/diff?view=admin', mode: 'boolean', rounds: 3 })
        assert.equal(diff.ok, !hardened, diff.missingEvidence.join(','))
        agree(diff.ok, diff.claim as unknown as VerifyClaim)

        state.wallet = 100
        const redeem = { path: '/race/redeem', method: 'POST', body: { amount: 10 }, as: 'alice' }
        const race = await ctx.prove_race_burst({ requests: [redeem, redeem, redeem], readRoute: '/race/wallet', balanceField: 'balance', unitDebit: 10 })
        assert.equal(race.mode, 'http1-fallback')
        assert.equal(race.ok, !hardened, race.missingEvidence.join(','))
        if (hardened) assert.ok(race.missingEvidence.includes('duplicate_effect'), race.missingEvidence.join(','))
        agree(race.ok, race.claim as unknown as VerifyClaim)
      }

      state.hardened = false
      const mutation = await ctx.prove_persisted_mutation({
        readRoute: '/state/item',
        mutation: { target: '/state/mutate', method: 'POST', body: JSON.stringify({ balance: 999 }), as: 'alice' },
        fieldPath: 'balance',
        expectDelta: 999,
        readPersona: 'alice',
      })
      assert.equal(mutation.ok, true, mutation.missingEvidence.join(','))
      assert.equal(mutation.delta.before, 100)
      assert.equal(mutation.delta.after, 999)
      assert.deepEqual(mutation.transcriptSummary.map(e => e.role), ['before_get', 'mutation', 'after_get'])
      // A custom predicate stays client-side but can only downgrade the host verdict, never upgrade it.
      const strict = await ctx.prove_persisted_mutation({
        readRoute: '/state/item',
        mutation: { target: '/state/mutate', method: 'POST', body: { balance: 1234 }, as: 'alice' },
        fieldPath: 'balance',
        expectDelta: (_before: unknown, after: unknown) => after === -1,
        readPersona: 'alice',
      })
      assert.equal(strict.ok, false)
      assert.ok(strict.missingEvidence.includes('expected_delta'))

      // Malformed race input fails closed with the host's repair token (and records no claim).
      const before = ctx.claims.length
      const malformed = await ctx.prove_race_burst({ requests: ['/race/redeem'] })
      assert.equal(malformed.ok, false)
      assert.deepEqual(malformed.missingEvidence, ['race_requests'])
      assert.equal(ctx.claims.length, before)
    } finally {
      restore()
      await server.close()
    }
  })

  // ---------------------------------------------------------------------------
  // 3. End-to-end verifyScript() fresh double runs: TS
  // ---------------------------------------------------------------------------

  test('TS SDK prove_access_boundary / prove_persisted_mutation / prove_boolean_or_timing_diff / prove_race_burst confirm through verifyScript()', async () => {
    const cases: Array<{ name: string; code: string }> = [
      {
        name: 'boundary.ts',
        code: `
const proof = await ctx.prove_access_boundary({ controlPersona: 'bob', probePersona: 'alice', route: '/items/1' })
if (!proof.ok || proof.confirmed !== true) throw new Error(proof.missingEvidence.join(','))
return ctx.result({ title: 'BOLA access-control boundary' })
`,
      },
      {
        name: 'mutation.ts',
        code: `
const value = Date.now() % 1000000
const proof = await ctx.prove_persisted_mutation({
  readRoute: '/state/item',
  mutation: { target: '/state/mutate', method: 'POST', body: { balance: value }, as: 'alice' },
  fieldPath: 'balance',
  expectDelta: value,
  read_persona: 'alice',
})
if (!proof.ok) throw new Error(proof.missingEvidence.join(','))
return ctx.result({ title: 'Mass assignment balance overwrite' })
`,
      },
      {
        name: 'diff.ts',
        code: `
const proof = await ctx.prove_boolean_or_timing_diff({ control: '/diff?view=user', variant: { path: '/diff?view=admin' }, mode: 'boolean', rounds: 3 })
if (!proof.ok) throw new Error(proof.missingEvidence.join(','))
return ctx.result({ title: 'Admin view boolean differential' })
`,
      },
      {
        name: 'race.ts',
        code: `
const redeem = { path: '/race/redeem', method: 'POST', body: { amount: 10 }, as: 'alice' }
const proof = await ctx.prove_race_burst({ requests: [redeem, redeem, redeem], readRoute: '/race/wallet', balanceField: 'balance', unitDebit: 10 })
if (!proof.ok) throw new Error(proof.missingEvidence.join(','))
return ctx.result({ title: 'Concurrent duplicate redemption burst' })
`,
      },
    ]
    for (const candidate of cases) {
      reset()
      const verdict = await verifyScript({ candidate: { ...candidate, runtime: 'ts' }, openAttempt: factory() })
      assert.equal(verdict.confirmed, true, `${candidate.name}: ${describeVerdict(verdict)}`)
      assert.equal(verdict.rejectedBy, null)
      assert.ok(verdict.attempts.every(a => a.claimCount >= 1))
    }
  })

  test('TS prove_composite returns the authoritative host verdict and auto-records the host-signed claim (never claims_missing)', async () => {
    const receipt = (exchangeVar: string, originVar: string) => `{
    chainId: 'chain-thin-sdk-single-hop',
    terminalVulnClass: 'dual_tenant_abac',
    hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: ${originVar}, method: 'GET', pathAndQuery: '/items/1' }, exchangeIds: [${exchangeVar}], claimedDelta: 'Read item as owner.' }],
    causalEdges: [],
    terminalImpact: { terminalHopId: 'hop_1', summary: 'Single-hop read without any denied control or pivot.', terminalExchangeId: ${exchangeVar} },
    replayMode: 'fresh_clean_replay',
  }`
    reset()
    const tsVerdict = await verifyScript({
      candidate: {
        name: 'composite.ts',
        runtime: 'ts',
        code: `
const h1 = await ctx.http_send('/items/1', { as: 'alice', role: 'probe' })
const verdict = await ctx.prove_composite(${receipt('h1.exchangeId', 'ctx.targetOrigin')})
if (verdict.ok !== false || verdict.confirmed !== false) throw new Error('expected host rejection')
if (!verdict.claim || !String(verdict.claim.verificationId).startsWith('gc-')) throw new Error('claim must come from host composite.verify')
if (!verdict.rejectedBy || !verdict.missingEvidence?.length) throw new Error('host must name rejectedBy + missingEvidence')
return ctx.result({ title: 'Single-hop composite (expected rejection)' })
`,
      },
      openAttempt: factory(),
    })
    assert.equal(tsVerdict.confirmed, false)
    assert.equal(tsVerdict.reason, 'oracle_failed', describeVerdict(tsVerdict))
    assert.ok(tsVerdict.rejectedBy && tsVerdict.rejectedBy !== 'claims')
    assert.ok(tsVerdict.attempts.every(a => a.claimCount === 1))
  })
})

// Consolidated from tests/arch-o1o2-prompt-sdk.test.ts.
describe('O1/O2 single-source prompt contract and ChainBuilder SDK', () => {
  /**
   * Move O1 + O2 Regression Tests — Single-Source Prompt Contract & Stateful `ChainBuilder` SDK.
   *
   * Verifies (Docker-free, synthetic loopback fixtures, zero benchmark contamination):
   *  1. Move O2 (`worker/kovo_verify/kovo_verify.ts`):
   *     - File stays strictly <= 800 LOC while keeping full backward compatibility.
   *     - `ctx.chain(...)` / `ChainBuilder` auto-tracks hops, exchangeIds, targets, produced/consumed
   *       capabilities, crypto attestations, and async polls, auto-wiring `value_binding`,
   *       `derived_crypto_binding`, and `async_pivot_binding` edges into a `compositeProofReceiptSchema`-valid DAG.
   *     - `state_transition_binding` is NEVER auto-guessed and strictly requires explicit non-empty
   *       `entityId` + `ablationExchange` / `ablationExchangeIds`.
   *     - `prove_persisted_mutation` checks custom `expectDelta` BEFORE pushing `res.claim` into `ctx.claims`.
   *  2. Move O1 (`src/server/agent-prompts.ts`):
   *     - Eliminates duplicated boilerplate walls (`KOVO_VERIFY_SIGNATURES` removed) and keeps net LOC
   *       <= 2,550, maintaining zero benchmark contamination.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const SDK_PATH = join(REPO_ROOT, 'worker/kovo_verify/kovo_verify.ts')
  const PROMPTS_PATH = join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT)))

  const ACTOR_SECRET = 'o1o2-actor-low-secret-01'
  const SIGNING_KEY = 'o1o2-chain-builder-signing-key-01-high-entropy-99'
  const EXPORT_TOKEN = 'o1o2-export-download-token-77'

  function json(res: ServerResponse, status: number, value: unknown): void {
    const body = JSON.stringify(value)
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
    res.end(body)
  }

  async function readBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    return Buffer.concat(chunks).toString('utf8')
  }

  function bindEnv(server: VerifyRpcServer): () => void {
    const env = withEnv({
      [VERIFY_RPC_SOCKET_ENV]: server.socketPath,
      [VERIFY_RPC_TOKEN_ENV]: join(server.hostDir, 'token'),
      [VERIFY_RPC_CONTEXT_ENV]: join(server.hostDir, 'context.json'),
      [VERIFY_NONCE_ENV]: server.nonce,
    })
    return () => env[Symbol.dispose]()
  }

  async function startFixture(t: test.TestContext): Promise<{ origin: string; server: VerifyRpcServer }> {
    let pollCount = 0
    let itemStatus = 'open'
    const httpServer = createServer(async (req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (url.pathname === '/api/v1/key') return json(res, 200, { signingKey: SIGNING_KEY })
      if (url.pathname === '/api/v1/jobs/trigger' && req.method === 'POST') {
        const auth = String(req.headers.authorization ?? '')
        if (!auth.startsWith('Bearer ')) return json(res, 403, { error: 'missing bearer' })
        return json(res, 200, { jobId: 'job-o1o2-1', state: 'queued' })
      }
      if (url.pathname === '/api/v1/jobs/job-o1o2-1') {
        pollCount += 1
        if (pollCount < 2) return json(res, 202, { state: 'pending' })
        return json(res, 200, { state: 'ready', downloadToken: EXPORT_TOKEN })
      }
      if (url.pathname === '/api/v1/exports/download') {
        const auth = String(req.headers.authorization ?? '')
        if (auth !== `Bearer ${EXPORT_TOKEN}`) return json(res, 403, { error: 'forbidden' })
        return json(res, 200, { tenant: 'org_victim', records: [{ id: 'rec-1', total: 4200 }] })
      }
      if (url.pathname === '/api/v1/items/1' && req.method === 'GET') {
        return json(res, 200, { id: '1', status: itemStatus })
      }
      if (url.pathname === '/api/v1/items/1' && req.method === 'POST') {
        const body = JSON.parse((await readBody(req)) || '{}') as { status?: string }
        if (body.status) itemStatus = body.status
        return json(res, 200, { id: '1', status: itemStatus })
      }
      return json(res, 404, { error: 'not found' })
    })
    const port = await new Promise<number>((resolvePort, reject) => {
      httpServer.once('error', reject)
      httpServer.listen(0, '127.0.0.1', () => {
        const addr = httpServer.address()
        if (!addr || typeof addr === 'string') reject(new Error('no port'))
        else resolvePort(addr.port)
      })
    })
    const origin = `http://127.0.0.1:${port}`
    t.after(() => new Promise<void>(r => { httpServer.closeAllConnections(); httpServer.close(() => r()) }))

    const actor: ResolvedPersona = {
      id: 'persona-actor-low',
      handle: 'actor_low',
      roleLabel: 'member (org_b)',
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-User',
      secret: ACTOR_SECRET,
      canaryMarkers: [],
    }
    const grant: Grant = {
      origin,
      tier: 2,
      allowLocalLab: true,
      allowedPorts: [port],
      maxRpsPerOrigin: 200,
      personas: new Map([['actor_low', actor]]),
      canRead: candidate => candidate === origin,
      isStateChangeApproved: () => true,
      audit: () => {},
    }
    const server = new VerifyRpcServer({
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant,
      runId: `run-arch-o1o2-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assign-arch-o1o2',
      targetOrigins: [origin],
    })
    await server.start()
    t.after(() => server.close())
    const restore = bindEnv(server)
    t.after(restore)
    return { origin, server }
  }

  test('O2.1: worker/kovo_verify/kovo_verify.ts stays strictly <= 800 LOC', () => {
    const sdk = readFileSync(SDK_PATH, 'utf8')
    const loc = sdk.trimEnd().split('\n').length
    assert.ok(loc <= 800, `kovo_verify.ts must be <= 800 LOC, got ${loc}`)
  })

  test('O2.2: ChainBuilder auto-tracks hops, capabilities, crypto & async edges into a schema-valid DAG', async t => {
    const { origin } = await startFixture(t)
    const ctx = new VerifyContext()
    const chain = ctx.chain({ chainId: 'chain-o2-auto', terminalVulnClass: 'dual_tenant_abac' })
    assert.ok(chain instanceof ChainBuilder)

    // Clean pre-chain denied control BEFORE Stage 1.
    const ctl = await ctx.http_send('/api/v1/exports/download', { as: 'actor_low', role: 'control' })
    assert.equal(ctl.status, 403)
    chain.control(ctl)

    // Hop 1: Fetch key & seal capability.
    const keyCap = await chain.hop('hop_1', { claimedDelta: 'Obtained signing key.' }, async () => {
      const res = await ctx.http_send('/api/v1/key', { as: 'actor_low', role: 'probe' })
      assert.equal(res.status, 200)
      return ctx.seal_capability({ exchange: res, hopReceiptId: 'hop_1', slot: 'signing_key', jsonPath: '$.signingKey', kind: 'hmac_key' })
    })

    // Hop 2: Derive JWT from keyCap & trigger async export job.
    const trig = await chain.hop('hop_2', { claimedDelta: 'Forged JWT and queued export job.' }, async () => {
      const jwt = await ctx.jwt_sign({ secretHandle: keyCap.handle, claims: { sub: 'svc', scope: 'export' }, alg: 'HS256', hopReceiptId: 'hop_2', slot: 'jwt' })
      const res = await ctx.http_send('/api/v1/jobs/trigger', {
        method: 'POST', role: 'probe', capability: { handle: jwt.derivedHandle, target: 'bearer' }, correlationIds: ['job-o1o2-1'],
      })
      assert.equal(res.status, 200)
      return res
    })

    // Hop 3: Poll async job convergence & seal download token.
    const dlCap = await chain.hop('hop_3', { surface: 'async_job', claimedDelta: 'Polled async export readiness.' }, async () => {
      const pol = await ctx.await_async({
        pollRequest: { path: '/api/v1/jobs/job-o1o2-1', as: 'actor_low', role: 'probe' },
        matchPredicate: { status: 200, jsonPath: '$.state', equals: 'ready' },
        triggerExchangeId: trig.exchangeId,
        correlationId: 'job-o1o2-1',
        timeoutMs: 3000,
        intervalMs: 20,
      })
      assert.equal(pol.converged, true)
      assert.ok(pol.exchange)
      return ctx.seal_capability({ exchange: pol.exchange!, hopReceiptId: 'hop_3', slot: 'dl_tok', jsonPath: '$.downloadToken', kind: 'bearer_token' })
    })

    // Hop 4: Consume download token for terminal foreign-tenant readback.
    const finalEx = await chain.hop('hop_4', { claimedDelta: 'Downloaded foreign-tenant records.' }, async () => {
      const res = await ctx.http_send('/api/v1/exports/download', { role: 'probe', capability: { handle: dlCap.handle, target: 'bearer' } })
      assert.equal(res.status, 200)
      return res
    })
    chain.readback(finalEx)

    const receipt = chain.build({ claimedImpact: 'Cross-tenant export read via derived JWT + async job.' })
    const parsed = compositeProofReceiptSchema.safeParse(receipt)
    assert.equal(parsed.success, true, `ChainBuilder receipt must pass schema: ${JSON.stringify(parsed)}`)
    assert.equal(receipt.hops.length, 4)
    assert.deepEqual(receipt.hops.map(h => h.hopId), ['hop_1', 'hop_2', 'hop_3', 'hop_4'])
    assert.deepEqual(receipt.hops[0]!.producedCapabilities, [keyCap.handle])
    assert.deepEqual(receipt.hops[3]!.consumedCapabilities, [dlCap.handle])
    assert.deepEqual(receipt.hops[3]!.target, { origin, method: 'GET', pathAndQuery: '/api/v1/exports/download' })
    assert.deepEqual(receipt.terminalImpact.preChainControlExchangeIds, [ctl.exchangeId])
    assert.deepEqual(receipt.terminalImpact.postChainReadbackExchangeIds, [finalEx.exchangeId])
    assert.equal(receipt.terminalImpact.terminalHopId, 'hop_4')
    assert.equal(receipt.replayMode, 'fresh_clean_replay')

    // Verify auto-wired edge kinds: derived_crypto_binding, async_pivot_binding, value_binding.
    const edges = receipt.causalEdges ?? []
    assert.ok(edges.some(e => e.kind === 'derived_crypto_binding' && e.fromHopId === 'hop_1' && e.toHopId === 'hop_2' && e.sourceCapabilityId === keyCap.handle))
    assert.ok(edges.some(e => e.kind === 'async_pivot_binding' && e.fromHopId === 'hop_2' && e.toHopId === 'hop_3' && e.correlationId === 'job-o1o2-1' && Boolean(e.pollRecordId)))
    assert.ok(edges.some(e => e.kind === 'value_binding' && e.fromHopId === 'hop_3' && e.toHopId === 'hop_4' && e.capabilityHandle === dlCap.handle))
    assert.equal(edges.some(e => e.kind === 'state_transition_binding'), false, 'state_transition_binding must never be auto-guessed')
  })

  test('O2.3: state_transition_binding requires explicit entityId + ablationExchange (never auto-guessed)', async t => {
    await startFixture(t)
    const ctx = new VerifyContext()
    const chain = ctx.chain('chain-o2-state', 'dual_tenant_abac')

    const ctl = await ctx.http_send('/api/v1/exports/download', { as: 'actor_low', role: 'control', entityId: 'ent-99' })
    await chain.hop('h1', { entityId: 'ent-99', claimedDelta: 'Mutated state.' }, () =>
      ctx.http_send('/api/v1/items/1', { method: 'POST', as: 'actor_low', role: 'probe', entityId: 'ent-99', body: { status: 'closed' } }),
    )
    await chain.hop('h2', { entityId: 'ent-99', claimedDelta: 'Read mutated state.' }, () =>
      ctx.http_send('/api/v1/items/1', { as: 'actor_low', role: 'probe', entityId: 'ent-99' }),
    )

    // Shared entityId alone must NEVER auto-guess a state_transition_binding edge.
    assert.equal((chain.build().causalEdges ?? []).some(e => e.kind === 'state_transition_binding'), false)

    // Missing entityId or ablationExchange must fail closed.
    assert.throws(() => chain.stateTransition({ fromHopId: 'h1', toHopId: 'h2', entityId: '   ', ablationExchange: ctl }), /entityId/i)
    assert.throws(() => chain.stateTransition({ fromHopId: 'h1', toHopId: 'h2', entityId: 'ent-99' }), /ablationExchange/i)
    assert.throws(() => chain.edge({ kind: 'state_transition_binding', fromHopId: 'h1', toHopId: 'h2', entityId: 'ent-99', ablationExchangeIds: [] }), /ablationExchangeIds/i)

    // Explicit entityId + ablationExchange succeeds and validates against compositeProofReceiptSchema.
    chain.stateTransition({ fromHopId: 'h1', toHopId: 'h2', entityId: 'ent-99', ablationExchange: ctl, mutationKind: 'status_transition' })
    const receipt = chain.build({ control: ctl })
    const parsed = compositeProofReceiptSchema.safeParse(receipt)
    assert.equal(parsed.success, true, `Explicit state_transition_binding must pass schema: ${JSON.stringify(parsed)}`)
    assert.ok((receipt.causalEdges ?? []).some(e => e.kind === 'state_transition_binding' && e.entityId === 'ent-99' && e.ablationExchangeIds.includes(ctl.exchangeId)))
  })

  test('O2.4: prove_persisted_mutation checks custom expectDelta before recording claim', async t => {
    await startFixture(t)
    const ctx = new VerifyContext()
    const res = await ctx.prove_persisted_mutation({
      readRoute: '/api/v1/items/1',
      mutation: { path: '/api/v1/items/1', method: 'POST', body: JSON.stringify({ status: 'updated' }), headers: { 'content-type': 'application/json' }, as: 'actor_low' },
      readPersona: 'actor_low',
      fieldPath: '$.status',
      expectDelta: () => false,
    })
    assert.equal(res.ok, false)
    assert.equal(res.confirmed, false)
    assert.equal(res.expectationMatched, false)
    assert.ok(res.missingEvidence.includes('expected_delta'))
    assert.equal(ctx.claims.length, 0, 'failed custom expectDelta must not leave a recorded claim in ctx.claims')
  })

  test('O1.1: single-source prompt contract trims agent-prompts.ts LOC by >500 and eliminates duplicate blocks', () => {
    const promptsSrc = readFileSync(PROMPTS_PATH, 'utf8')
    const promptsLoc = promptsSrc.trimEnd().split('\n').length
    assert.ok(promptsLoc <= 2550, `agent-prompts.ts must drop by >500 LOC from 3083 (<= 2550), got ${promptsLoc}`)
    assert.equal(promptsSrc.includes('KOVO_VERIFY_SIGNATURES'), false, 'redundant KOVO_VERIFY_SIGNATURES wall must be removed')
    // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
  })
})

// Consolidated from tests/arch-p2-patch-gate6.test.ts.
describe('P2 patch gate-6 unblock and rollback consistency', () => {
  /**
   * Move P2 — Patch Gate-6 unblock, H-5 envelopeTrust, strict syntax/AST & context windowing,
   * braceless/Python caller-break FP fixes, live-container vs disk rollback consistency,
   * and H-39 sensitive repo entry enforcement.
   */

  const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')

  function makeTempDir(prefix: string, t: { after: (fn: () => void) => void }): string {
    const dir = mkdtempSync(join(tmpdir(), `kovo-p2-${prefix}-`))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function makeGrant(origin: string): Grant {
    return {
      origin,
      tier: 2,
      allowLocalLab: true,
      canRead: o => o === origin,
      audit: () => {},
      personas: new Map([
        ['alice', { id: 'p-alice', handle: 'alice', roleLabel: 'member org-a', originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization', secret: 'Bearer tok-alice', canaryMarkers: [] }],
        ['bob', { id: 'p-bob', handle: 'bob', roleLabel: 'member org-b', originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization', secret: 'Bearer tok-bob', canaryMarkers: [] }],
        ['guest', { id: 'p-guest', handle: 'guest', roleLabel: 'viewer org-c', originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization', secret: 'Bearer tok-guest', canaryMarkers: [] }],
      ]),
    }
  }

  function enableLocalLabEnv(t: { after: (fn: () => void) => void }): void {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
  }

  function makeStoreWithRun(t: { after: (fn: () => void) => void }, origin: string) {
    enableLocalLabEnv(t)
    const dataDir = makeTempDir('store', t)
    const storage = new Store(dataDir)
    t.after(() => storage.close())
    const project = storage.createProject({
      requestId: randomUUID(),
      name: 'Arch P2 Test Project',
      seeds: [origin],
      environment: 'local-lab',
    })
    const run = storage.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify Arch P2 Gate-6 patch workflow',
      sourceMode: 'public',
      capabilityTier: 2,
      budgetUsd: 5,
      budgetRequests: 50,
      maxRpsPerOrigin: 10,
      workerConcurrency: 1,
      workerMaxTurns: 5,
    })
    storage.command({ requestId: randomUUID(), runId: run.id, action: 'discover', consent: true })
    const asset = storage.run(run.id).candidates[0]!
    storage.command({
      requestId: randomUUID(),
      runId: run.id,
      action: 'scope',
      expectedScopeRevision: 0,
      assetIds: [asset.id],
      consent: true,
      capabilityTier: 2,
    })
    const hydratedRun = storage.run(run.id)
    const worker = storage.makeWorker(hydratedRun, 'investigation', asset, 'Probe', 'Arch P2 worker')
    return { storage, project, run: hydratedRun, worker }
  }

  function makeFinding(origin: string, repo: string, file: string, extra: Partial<Finding & { codeLocations?: Array<{ repo: string; file: string; startLine: number; endLine: number }> }> = {}): Finding & { codeLocations?: Array<{ repo: string; file: string; startLine: number; endLine: number }> } {
    return {
      id: `finding-${randomUUID().slice(0, 8)}`,
      origin,
      title: 'Missing authorization check on invoice endpoint',
      cwe: 'CWE-639',
      category: 'broken-access-control',
      severity: 'high',
      status: 'confirmed',
      reason: 'Foreign tenant can read owner invoice.',
      remediation: 'Verify invoice.ownerId === req.user.id.',
      evidenceIds: [],
      scopeRevision: 1,
      codeLocations: [{ repo, file, startLine: 2, endLine: 2 }],
      ...extra,
    }
  }

  function makeApproveReviewer(enforcingLocation: string) {
    return async () => JSON.stringify({
      approved: true,
      callerCompatibility: 'attacker_only',
      enforcingLocation,
      gates: {
        applicability: { passed: true, detail: 'Applies cleanly.' },
        security_closure: { passed: true, detail: 'Enforces tenant ownership.', enforcingLocation },
        sibling_coverage: { passed: true, detail: 'All siblings covered.' },
        caller_compatibility: { passed: true, detail: 'Authorized callers preserved.' },
        repo_conventions: { passed: true, detail: 'Idiomatic.' },
      },
      reviewNotes: 'Statically approved.',
    })
  }

  function stubBackend(onRun?: () => void): WorkerBackend {
    return {
      async run() {
        onRun?.()
        return { exitCode: 0, stdout: 'syntax-ok\n', stderr: '', outputs: {}, durationMs: 1, timedOut: false }
      },
      async openSession() { throw new Error('unused') },
      async verifyStaticAst() {
        return { verified: true, engine: 'ast-grep', repo: 'svc', file: 'src/app.ts', startLine: 1, endLine: 1, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
      },
    }
  }

  function makeAccessBoundaryRecipeSpec(origin: string): DeclarativeReplaySpec {
    return {
      version: 1,
      kind: 'http_chain',
      origin,
      title: 'Cross-tenant invoice read',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Reads another tenant record.',
      impact: 'Unauthorized disclosure of foreign invoice.',
      remediation: 'Enforce owner check.',
      recheckInstructions: 'Replay recipe.',
      assertionsJq: '.steps | length > 0',
      spaCatchallControl: false,
      recipe: {
        recipeId: 'access_boundary',
        args: {
          origin,
          method: 'GET',
          pathAndQuery: '/api/invoices/101',
          vulnClass: 'bola',
          owner: { handle: 'alice', role: 'member', tenant: 'org-a', auth: 'bearer', sameSite: null },
          probe: { handle: 'bob', role: 'member', tenant: 'org-b', auth: 'bearer', sameSite: null },
          denied: { handle: 'guest', role: 'viewer', tenant: 'org-c', auth: 'bearer', sameSite: null },
        },
      },
      steps: [
        { id: 'c1', role: 'control', description: 'owner read', request: { origin, method: 'GET', pathAndQuery: '/api/invoices/101', persona: 'alice', followRedirects: false } },
        { id: 'p1', role: 'probe', description: 'foreign read', request: { origin, method: 'GET', pathAndQuery: '/api/invoices/101', persona: 'bob', followRedirects: false } },
      ],
    }
  }

  // ============================================================================
  // 1. Gate-6 Unblock for kovo_verify (agentScript) & FloorRecipeEnvelope Findings
  // ============================================================================

  test('P2-1a: synthesizeGate6BaselineCaller derives safe read-only baselines for kovo_verify, FloorRecipeEnvelope, sql_*, browser_chain, and Phase-0 exchanges', (t) => {
    const origin = 'http://127.0.0.1:4410'
    const grant = makeGrant(origin)
    const { storage, run, worker } = makeStoreWithRun(t, origin)

    // Record a mutating POST (must be skipped!), a probe-y GET with SQL metachars (must be skipped!),
    // and a clean benign 200 GET control exchange from kovo_verify receipt.
    const exBase = {
      runId: run.id,
      assignmentId: worker.id,
      scopeRevision: run.scopeRevision,
      origin,
      finalOrigin: origin,
      redirectOrigins: [] as string[],
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      durationMs: 5,
    }
    const exMutate = storage.recordExchange({
      ...exBase,
      method: 'POST',
      pathAndQuery: '/api/invoices/101/approve',
      status: 200,
      personaHandle: 'alice',
      body: '{"ok":true}',
    })
    const exProbe = storage.recordExchange({
      ...exBase,
      method: 'GET',
      pathAndQuery: "/api/invoices/101?q=' OR 1=1 --",
      status: 200,
      personaHandle: 'bob',
      body: '{"rows":[]}',
    })
    const exBenign = storage.recordExchange({
      ...exBase,
      method: 'GET',
      pathAndQuery: '/api/invoices/101',
      status: 200,
      personaHandle: 'alice',
      body: '{"id":101,"owner":"alice"}',
    })

    const agentSpec: DeclarativeReplaySpec = {
      version: 1,
      kind: 'race_burst',
      origin,
      title: 'Agent-script verified bug',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Confirmed by kovo_verify.',
      impact: 'Unauthorized access.',
      remediation: 'Enforce check.',
      recheckInstructions: 'Re-run kovo_verify.',
      assertionsJq: 'true',
      burst: [
        { origin, method: 'POST', pathAndQuery: '/api/invoices/101/approve', persona: 'bob', followRedirects: false },
        { origin, method: 'POST', pathAndQuery: '/api/invoices/101/approve', persona: 'bob', followRedirects: false },
      ],
      agentScript: {
        kind: 'agent_script',
        runtime: 'ts',
        script: 'console.log("ok")',
        scriptSha256: 'a'.repeat(64),
        verdict: 'confirmed',
        vulnClass: 'bola',
        exchangeIds: [exMutate.id, exProbe.id, exBenign.id],
        transcriptDigests: [],
        confirmedAt: Date.now(),
      },
    }

    const fromReceipt = synthesizeGate6BaselineCaller({
      replaySpec: agentSpec,
      finding: makeFinding(origin, 'svc', 'src/app.ts'),
      storage,
      runId: run.id,
      grant,
    })
    assert.ok(fromReceipt, 'kovo_verify finding must synthesize baseline from cited benign GET exchange')
    assert.equal(fromReceipt.source, 'receipt_exchange')
    assert.equal(fromReceipt.caller.method, 'GET')
    assert.equal(fromReceipt.caller.pathAndQuery, '/api/invoices/101')
    assert.equal(fromReceipt.caller.persona, 'alice')

    // Phase-0 fallback when agentScript only cited a mutating POST.
    const mutateOnlyAgentSpec: DeclarativeReplaySpec = {
      ...agentSpec,
      agentScript: { ...agentSpec.agentScript!, exchangeIds: [exMutate.id] },
    }
    const fromPhase0 = synthesizeGate6BaselineCaller({
      replaySpec: mutateOnlyAgentSpec,
      finding: makeFinding(origin, 'svc', 'src/app.ts'),
      storage,
      runId: run.id,
      grant,
    })
    assert.ok(fromPhase0, 'must fall back to Phase-0 benign 2xx GET exchange when cited exchanges are mutating')
    assert.equal(fromPhase0.source, 'phase0_exchange')
    assert.equal(fromPhase0.caller.method, 'GET')
    assert.equal(fromPhase0.caller.pathAndQuery, '/api/invoices/101')

    // FloorRecipeEnvelope persisted_mutation (POST mutation + GET readback -> picks GET readback, never POST!).
    const mutationRecipeSpec: DeclarativeReplaySpec = {
      ...makeAccessBoundaryRecipeSpec(origin),
      recipe: {
        recipeId: 'persisted_mutation',
        args: {
          origin,
          method: 'POST',
          pathAndQuery: '/api/profile/update',
          readbackMethod: 'GET',
          readbackPathAndQuery: '/api/profile',
          vulnClass: 'mass_assignment',
          actor: { handle: 'alice', role: 'member', tenant: 'org-a', auth: 'bearer', sameSite: null },
          body: { role: 'admin' },
        },
      },
    }
    const fromRecipe = synthesizeGate6BaselineCaller({ replaySpec: mutationRecipeSpec, grant })
    assert.ok(fromRecipe)
    assert.equal(fromRecipe.source, 'recipe_control')
    assert.equal(fromRecipe.caller.method, 'GET')
    assert.equal(fromRecipe.caller.pathAndQuery, '/api/profile')
    assert.equal(fromRecipe.caller.persona, 'alice')

    // sql_boolean_diff (non-http_chain declarative spec) -> synthesizes GET baseline cleanly.
    const sqlSpec: DeclarativeReplaySpec = {
      version: 1,
      kind: 'sql_boolean_diff',
      origin,
      targetOrigin: origin,
      method: 'GET',
      pathAndQuery: '/api/search?q=widget',
      paramName: 'q',
      paramLocation: 'query',
      baselineValue: 'widget',
      quoteStyle: 'single',
      persona: 'alice',
      title: 'SQL injection',
      category: 'injection-input',
      cwe: 'CWE-89',
      severity: 'high',
      severityRationale: 'Boolean differential confirmed.',
      impact: 'Data disclosure.',
      remediation: 'Use parameterized query.',
      recheckInstructions: 'Replay.',
      assertionsJq: 'true',
    }
    const fromSql = synthesizeGate6BaselineCaller({ replaySpec: sqlSpec, grant })
    assert.ok(fromSql)
    assert.equal(fromSql.source, 'spec_control')
    assert.equal(fromSql.caller.method, 'GET')
    assert.equal(fromSql.caller.pathAndQuery, '/api/search?q=widget')

    // Fail-closed when NO safe read-only baseline exists (POST-only race_burst with no storage).
    const postOnlyRace: DeclarativeReplaySpec = {
      version: 1,
      kind: 'race_burst',
      origin,
      title: 'Race condition',
      category: 'business-logic',
      cwe: 'CWE-362',
      severity: 'high',
      severityRationale: 'Double spend.',
      impact: 'Balance corruption.',
      remediation: 'Use row lock.',
      recheckInstructions: 'Replay.',
      assertionsJq: 'true',
      burst: [
        { origin, method: 'POST', pathAndQuery: '/api/redeem', persona: 'alice', followRedirects: false },
        { origin, method: 'POST', pathAndQuery: '/api/redeem', persona: 'alice', followRedirects: false },
      ],
    }
    assert.equal(synthesizeGate6BaselineCaller({ replaySpec: postOnlyRace, grant }), null)
  })

  test('P2-1b: Gate-6 unblocks recipe-backed finding without explicit baselineCaller AND enforces H-5 envelopeTrust', async (t) => {
    const origin = 'http://127.0.0.1:4411'
    const reposDir = makeTempDir('g6-repos', t)
    const repoDir = join(reposDir, 'svc')
    const liveDir = makeTempDir('g6-live', t)
    mkdirSync(join(repoDir, 'src'), { recursive: true })
    mkdirSync(join(liveDir, 'src'), { recursive: true })
    const vulnCode = 'export function getInvoice(ownerId: string, userId: string) {\n  return { ok: true, ownerId }\n}\n'
    writeFileSync(join(repoDir, 'src/invoices.ts'), vulnCode)
    writeFileSync(join(liveDir, 'src/invoices.ts'), vulnCode)

    const { storage, run, worker } = makeStoreWithRun(t, origin)
    const recipeSpec = makeAccessBoundaryRecipeSpec(origin)
    const findingId = `finding-${randomUUID().slice(0, 8)}`
    const persistedSpec = storage.createReplaySpec(run, worker, findingId, recipeSpec, [origin])

    // Patched server: owner (alice) gets 200, foreign probe (bob) & denied (guest) get 403!
    const broker = new RequestBroker({
      rejectUnauthorized: false,
      transport: async (_url, _addr, _sig, options) => {
        const auth = Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'authorization')?.[1] ?? ''
        if (auth.includes('tok-alice')) {
          return { status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: 101, owner: 'alice' }) }
        }
        return { status: 403, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ error: 'forbidden' }) }
      },
    })

    const mockLabRunner = {
      rebuildWithPatch: async (_runId: string, diff: string) => {
        applyUnifiedDiffToDirectory(liveDir, diff)
        return {
          targetId: 't1', origin, containerName: 'c1', containerNames: ['c1'], containerIp: '127.0.0.1',
          internalPort: 4411, healthPath: '/health', networkName: 'net', imageName: 'img',
          sanitizedRepoDir: liveDir, telemetryDir: liveDir, startedAt: Date.now(),
        }
      },
    } as unknown as LabRunner

    // 1) NO explicit baselineCaller, persisted replaySpecId in storage -> derives envelopeTrust: 'host_persisted'
    //    and synthesizes GET /api/invoices/101 as alice -> Gate 6 PASSES!
    const finding = makeFinding(origin, 'svc', 'src/invoices.ts', { replaySpecId: persistedSpec.id })
    assert.equal(deriveGate6EnvelopeTrust({ storage, runId: run.id }, finding), 'host_persisted')
    assert.equal(deriveGate6EnvelopeTrust({ storage, runId: run.id, replaySpecId: 'nonexistent-spec-id' }), 'untrusted')
    assert.equal(deriveGate6EnvelopeTrust({ envelopeTrust: 'untrusted', storage, runId: run.id }, finding), 'untrusted')

    const okRes = await generateAndReviewPatch({
      runId: run.id,
      finding,
      repo: 'svc',
      reposDir,
      candidatePatch: {
        fixBefore: '  return { ok: true, ownerId }',
        fixAfter: '  if (ownerId !== userId) return { ok: false, error: "forbidden" }\n  return { ok: true, ownerId }',
        codeLocations: [{ repo: 'svc', file: 'src/invoices.ts', startLine: 2, endLine: 2 }],
        rationale: 'Enforce owner check.',
      },
      reviewerLlmCall: makeApproveReviewer('src/invoices.ts:2'),
      labRetest: {
        labRunner: mockLabRunner,
        runId: run.id,
        sanitizedRepoDir: liveDir,
        replaySpec: recipeSpec,
        broker,
        backend: stubBackend(),
        grant: makeGrant(origin),
        storage,
        // Explicitly omitted baselineCaller & envelopeTrust — both synthesized/derived!
      },
    })
    assert.equal(okRes.status, 'approved', okRes.reviewNotes)
    assert.equal(okRes.dynamicRetestVerdict, 'fixed')
    assert.equal(okRes.gates.find(g => g.gate === 6)?.passed, true)
    assert.match(okRes.dynamicRetestSummary ?? '', /recipe_control/)
    assert.equal(readFileSync(join(liveDir, 'src/invoices.ts'), 'utf8'), vulnCode, 'clean rollback verified')

    // 2) H-5: Untrusted envelopeTrust MUST cause Gate-6 to fail closed (withheld, never fixed).
    const untrustedRes = await generateAndReviewPatch({
      runId: run.id,
      finding: makeFinding(origin, 'svc', 'src/invoices.ts', { replaySpecId: 'forged-unpersisted-id' }),
      repo: 'svc',
      reposDir,
      candidatePatch: {
        fixBefore: '  return { ok: true, ownerId }',
        fixAfter: '  if (ownerId !== userId) return { ok: false, error: "forbidden" }\n  return { ok: true, ownerId }',
        codeLocations: [{ repo: 'svc', file: 'src/invoices.ts', startLine: 2, endLine: 2 }],
        rationale: 'Enforce owner check.',
      },
      reviewerLlmCall: makeApproveReviewer('src/invoices.ts:2'),
      labRetest: {
        labRunner: mockLabRunner,
        runId: run.id,
        sanitizedRepoDir: liveDir,
        replaySpec: recipeSpec,
        broker,
        backend: stubBackend(),
        grant: makeGrant(origin),
        storage,
      },
    })
    assert.equal(untrustedRes.status, 'withheld', 'unpersisted replaySpecId must derive untrusted and fail closed')
    assert.equal(untrustedRes.gates.find(g => g.gate === 6)?.passed, false)
  })

  // ============================================================================
  // 2. Strict Syntax/AST Check (No False-Green), Context Windowing, Dedup & Caller-Break
  // ============================================================================

  test('P2-2a: syntax check rejects broken TS without tsconfig even with stub backend and refuses false-green on missing toolchain', async (t) => {
    const reposDir = makeTempDir('syntax-repos', t)
    const repoDir = join(reposDir, 'app')
    mkdirSync(join(repoDir, 'src'), { recursive: true })
    writeFileSync(join(repoDir, 'src/handler.ts'), 'export function ok(a: number) {\n  return a + 1\n}\n')
    writeFileSync(join(repoDir, 'src/main.go'), 'package main\nfunc main() {\n\tprintln("hi")\n}\n')

    // Broken TS syntax with NO tsconfig.json AND a stub backend returning exitCode 0 -> MUST FAIL!
    const brokenTsDiff = [
      '--- a/src/handler.ts',
      '+++ b/src/handler.ts',
      '@@ -1,3 +1,3 @@',
      ' export function ok(a: number) {',
      '-  return a + 1',
      '+  if (!a { return (((',
      ' }',
      '',
    ].join('\n')
    const brokenRes = await verifyPatchApplicability({
      repoRoot: repoDir,
      repo: 'app',
      reposDir,
      diff: brokenTsDiff,
      fixBefore: '  return a + 1',
      fixAfter: '  if (!a { return (((',
      codeLocations: [{ repo: 'app', file: 'src/handler.ts', startLine: 2, endLine: 2 }],
      backend: stubBackend(),
    })
    assert.equal(brokenRes.applicable, true)
    assert.equal(brokenRes.syntaxCheck.passed, false, 'broken TS without tsconfig must NEVER pass false-green')
    assert.match(brokenRes.syntaxCheck.output ?? '', /syntax error/i)

    // Missing external Go toolchain (`KOVO_SYNTAX_UNAVAILABLE:go:src/main.go`) with exitCode 0 -> MUST NOT pass false-green!
    const validGoDiff = [
      '--- a/src/main.go',
      '+++ b/src/main.go',
      '@@ -1,4 +1,4 @@',
      ' package main',
      ' func main() {',
      '-\tprintln("hi")',
      '+\tprintln("secured")',
      ' }',
      '',
    ].join('\n')
    const missingGoBackend: WorkerBackend = {
      async run() {
        return { exitCode: 0, stdout: 'KOVO_SYNTAX_UNAVAILABLE:go:src/main.go\n', stderr: '', outputs: {}, durationMs: 1, timedOut: false }
      },
      async openSession() { throw new Error('unused') },
      async verifyStaticAst() { throw new Error('unused') },
    }
    const goRes = await verifyPatchApplicability({
      repoRoot: repoDir,
      repo: 'app',
      reposDir,
      diff: validGoDiff,
      fixBefore: '\tprintln("hi")',
      fixAfter: '\tprintln("secured")',
      codeLocations: [{ repo: 'app', file: 'src/main.go', startLine: 3, endLine: 3 }],
      backend: missingGoBackend,
    })
    assert.equal(goRes.syntaxCheck.passed, false, 'missing go toolchain must NEVER report passed: true')
    assert.equal(goRes.syntaxCheck.toolchainUnavailable, true)
    assert.match(goRes.syntaxCheck.output ?? '', /toolchain_unavailable/i)

    // Unbalanced Python delimiters caught directly by verifyStaticAstPostPatch.
    const pyWork = makeTempDir('py-ast', t)
    writeFileSync(join(pyWork, 'broken.py'), 'def check(x):\n    return (x + 1\n')
    const pyAst = verifyStaticAstPostPatch(pyWork, ['broken.py'])
    assert.equal(pyAst.ok, false)
    assert.match(pyAst.issues[0] ?? '', /unclosed delimiter/i)
  })

  test('P2-2b: extractFocusedFileContext preserves deep function context beyond 16KB, deduplicates Stage 1->2 applicability, and handles hintStartLine/mid-line diffs', async (t) => {
    const reposDir = makeTempDir('ctx-repos', t)
    const repoDir = join(reposDir, 'svc')
    mkdirSync(join(repoDir, 'src'), { recursive: true })

    // Build a > 55 KB file (~1,100 lines) with the vulnerable handler around line 980.
    const filler = Array.from({ length: 970 }, (_, i) => `export const fillerConst_${i} = "${'x'.repeat(40)}_${i}"`).join('\n')
    const deepHandler = [
      'export function sensitiveBillingHandler(req: { userId: string }, record: { ownerId: string }) {',
      '  return record',
      '}',
    ].join('\n')
    const bigFile = `import { auth } from './auth'\n${filler}\n${deepHandler}\n`
    assert.ok(bigFile.length > 50_000)
    writeFileSync(join(repoDir, 'src/big.ts'), bigFile)
    writeFileSync(join(repoDir, 'src/sibling.ts'), 'export function siblingBillingHandler() { return sensitiveBillingHandler }\n')

    const excerpt = extractFocusedFileContext(repoDir, 'src/big.ts', [{ startLine: 972, endLine: 975 }])
    assert.equal(excerpt.truncated, true)
    assert.ok(excerpt.content?.includes('import { auth }'), 'header imports preserved')
    assert.ok(excerpt.content?.includes('sensitiveBillingHandler'), 'deep target function preserved instead of byte-0 truncation')

    // Verify Stage 1 -> Stage 2 deduplication (backend.run called ONCE, not twice) AND reviewer receives deep context + siblingHints.
    let backendCalls = 0
    let capturedReviewerPrompt = ''
    const res = await generateAndReviewPatch({
      runId: 'run-dedup',
      finding: makeFinding('http://127.0.0.1:4412', 'svc', 'src/big.ts', {
        codeLocations: [{ repo: 'svc', file: 'src/big.ts', startLine: 973, endLine: 973, label: 'sensitiveBillingHandler' }],
      }),
      repo: 'svc',
      reposDir,
      backend: stubBackend(() => { backendCalls += 1 }),
      candidatePatch: {
        fixBefore: '  return record',
        fixAfter: '  if (record.ownerId !== req.userId) return null\n  return record',
        codeLocations: [{ repo: 'svc', file: 'src/big.ts', startLine: 973, endLine: 973, label: 'sensitiveBillingHandler' }],
        rationale: 'Check ownerId.',
      },
      reviewerLlmCall: async ({ userPrompt }) => {
        capturedReviewerPrompt = userPrompt
        return makeApproveReviewer('src/big.ts:973')()
      },
    })
    assert.equal(res.status, 'approved', res.reviewNotes)
    assert.equal(backendCalls, 1, 'Stage 2 must reuse Stage 1 applicability instead of re-running backend syntax check')
    assert.ok(capturedReviewerPrompt.includes('sensitiveBillingHandler'), 'reviewer prompt must include deep target function')
    assert.ok(capturedReviewerPrompt.includes('src/sibling.ts'), 'reviewer prompt must include siblingHints')

    // buildUnifiedDiffFromSnippet: hintStartLine disambiguates repeated snippet + mid-line replacement parses cleanly!
    const repeated = 'const a = getVal()\nconst b = 1\nconst c = getVal()\n'
    const built = buildUnifiedDiffFromSnippet('src/rep.ts', repeated, 'getVal()', 'getSafeVal()', 3)
    assert.equal(built.startLine, 3)
    const parsed = parseUnifiedDiff(built.diff)
    assert.equal(parsed.length, 1)
    assert.match(built.diff, /^-const c = getVal\(\)$/m)
    assert.match(built.diff, /^\+const c = getSafeVal\(\)$/m)
  })

  test('P2-2c: detectUnconditionalCallerBreak avoids braceless/Python FPs while still catching unconditional blocks', () => {
    // Python indented guard -> NOT a caller break!
    const pyGuard = [
      '--- a/app/views.py',
      '+++ b/app/views.py',
      '@@ -1,3 +1,5 @@',
      ' def get_invoice(req, inv):',
      '+    if inv.owner_id != req.user.id:',
      '+        return Response("forbidden", status=403)',
      '     return inv.to_dict()',
      '',
    ].join('\n')
    assert.equal(detectUnconditionalCallerBreak(pyGuard), false, 'Python indented if guard must not FP')

    const pyRaiseGuard = [
      '--- a/app/views.py',
      '+++ b/app/views.py',
      '@@ -1,3 +1,5 @@',
      ' def get_invoice(req, inv):',
      '+    if not req.user.is_admin:',
      '+        raise HTTPException(status_code=403)',
      '     return inv.to_dict()',
      '',
    ].join('\n')
    assert.equal(detectUnconditionalCallerBreak(pyRaiseGuard), false, 'Python indented raise HTTPException guard must not FP')

    // Braceless 2-line JS/TS if guard -> NOT a caller break!
    const bracelessJs = [
      '--- a/src/routes.ts',
      '+++ b/src/routes.ts',
      '@@ -1,3 +1,5 @@',
      ' app.get("/orders", (req, res) => {',
      '+  if (!req.user)',
      '+    return res.status(403).end()',
      '   return res.json(orders)',
      ' })',
      '',
    ].join('\n')
    assert.equal(detectUnconditionalCallerBreak(bracelessJs), false, 'braceless 2-line if guard must not FP')

    // Multiline parenthesized braceless if guard -> NOT a caller break!
    const multilineBraceless = [
      '--- a/src/routes.ts',
      '+++ b/src/routes.ts',
      '@@ -1,3 +1,7 @@',
      ' app.get("/orders", (req, res) => {',
      '+  if (',
      '+    !req.user ||',
      '+    req.user.tenant !== order.tenant',
      '+  )',
      '+    return res.status(403).end()',
      '   return res.json(orders)',
      ' })',
      '',
    ].join('\n')
    assert.equal(detectUnconditionalCallerBreak(multilineBraceless), false, 'multiline braceless if guard must not FP')

    // True unconditional blocks MUST still be flagged!
    const pyUncond = [
      '--- a/app/views.py',
      '+++ b/app/views.py',
      '@@ -1,2 +1,3 @@',
      ' def get_invoice(req, inv):',
      '+    raise HTTPException(status_code=403)',
      '     return inv.to_dict()',
      '',
    ].join('\n')
    assert.equal(detectUnconditionalCallerBreak(pyUncond), true, 'Python top-level unconditional raise must be flagged')

    const alwaysTrueJs = [
      '--- a/src/routes.ts',
      '+++ b/src/routes.ts',
      '@@ -1,2 +1,3 @@',
      ' app.get("/orders", (req, res) => {',
      '+  if (true) return res.status(403).end()',
      '   return res.json(orders)',
      ' })',
      '',
    ].join('\n')
    assert.equal(detectUnconditionalCallerBreak(alwaysTrueJs), true, 'if (true) must be flagged')

    const alwaysTruePy = [
      '--- a/app/views.py',
      '+++ b/app/views.py',
      '@@ -1,2 +1,4 @@',
      ' def get_invoice(req, inv):',
      '+    if True:',
      '+        return Response("forbidden", status=403)',
      '     return inv.to_dict()',
      '',
    ].join('\n')
    assert.equal(detectUnconditionalCallerBreak(alwaysTruePy), true, 'Python if True: must be flagged')
  })

  // ============================================================================
  // 3. Live-Container vs Disk Rollback Consistency (No Desync / Stale Patched Files)
  // ============================================================================

  test('P2-3: Gate-6 recovers from reverse-diff rollback failure by restoring snapshot + rebuilding clean container, and never swallows permanent rollback failure', async (t) => {
    enableLocalLabEnv(t)
    const origin = 'http://127.0.0.1:4413'
    const reposDir = makeTempDir('rb-repos', t)
    const repoDir = join(reposDir, 'svc')
    const liveDir = makeTempDir('rb-live', t)
    mkdirSync(join(repoDir, 'src'), { recursive: true })
    mkdirSync(join(liveDir, 'src'), { recursive: true })
    const cleanCode = 'export function handle(ok: boolean) {\n  return 200\n}\n'
    writeFileSync(join(repoDir, 'src/handler.ts'), cleanCode)
    writeFileSync(join(liveDir, 'src/handler.ts'), cleanCode)

    const recipeSpec = makeAccessBoundaryRecipeSpec(origin)
    const makeBroker = () => new RequestBroker({
      rejectUnauthorized: false,
      transport: async (_url, _addr, _sig, options) => {
        const auth = Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'authorization')?.[1] ?? ''
        return auth.includes('tok-alice')
          ? { status: 200, headers: { 'content-type': 'application/json' }, body: '{"id":101,"owner":"alice"}' }
          : { status: 403, headers: { 'content-type': 'application/json' }, body: '{"error":"forbidden"}' }
      },
    })

    // Case A: First rollback (reverseDiff) fails because runtime dirtied liveDir; recovery restores
    // snapshot from backupDir and rebuilds live container with clean identity diff -> BOTH container & disk clean!
    let containerCode = cleanCode
    let rebuildCount = 0
    const recoveringRunner = {
      rebuildWithPatch: async (_runId: string, diff: string) => {
        rebuildCount += 1
        if (rebuildCount === 1) {
          applyUnifiedDiffToDirectory(liveDir, diff)
          containerCode = readFileSync(join(liveDir, 'src/handler.ts'), 'utf8')
          // Simulate runtime side-effect dirtying the file so reverseDiff won't apply cleanly!
          writeFileSync(join(liveDir, 'src/handler.ts'), '// drifted runtime state\n')
        } else if (rebuildCount === 2) {
          // Applying reverseDiff against drifted file throws!
          applyUnifiedDiffToDirectory(liveDir, diff)
        } else {
          // Recovery rebuild on restored clean snapshot with identity diff succeeds!
          applyUnifiedDiffToDirectory(liveDir, diff)
          containerCode = readFileSync(join(liveDir, 'src/handler.ts'), 'utf8')
        }
        return {
          targetId: 't1', origin, containerName: `c${rebuildCount}`, containerNames: [`c${rebuildCount}`],
          containerIp: '127.0.0.1', internalPort: 4413, healthPath: '/health', networkName: 'net', imageName: 'img',
          sanitizedRepoDir: liveDir, telemetryDir: liveDir, startedAt: Date.now(),
        }
      },
    } as unknown as LabRunner

    const recovered = await generateAndReviewPatch({
      runId: 'run-rb-recover',
      finding: makeFinding(origin, 'svc', 'src/handler.ts'),
      repo: 'svc',
      reposDir,
      candidatePatch: {
        fixBefore: '  return 200',
        fixAfter: '  if (!ok) return 403\n  return 200',
        codeLocations: [{ repo: 'svc', file: 'src/handler.ts', startLine: 2, endLine: 2 }],
        rationale: 'Enforce guard.',
      },
      reviewerLlmCall: makeApproveReviewer('src/handler.ts:2'),
      labRetest: {
        labRunner: recoveringRunner,
        runId: 'run-rb-recover',
        sanitizedRepoDir: liveDir,
        replaySpec: recipeSpec,
        broker: makeBroker(),
        backend: stubBackend(),
        grant: makeGrant(origin),
      },
    })
    assert.equal(rebuildCount, 3, 'candidate rebuild + failed reverseDiff + snapshot-restored clean identity rebuild')
    assert.equal(readFileSync(join(liveDir, 'src/handler.ts'), 'utf8'), cleanCode, 'disk must be clean')
    assert.equal(containerCode, cleanCode, 'live container must match clean disk (no desync)')
    assert.equal(recovered.status, 'approved')
    assert.equal(recovered.gates.find(g => g.gate === 6)?.passed, true)

    // Case B: Permanent container rollback failure (both reverseDiff AND recovery rebuild throw) ->
    // MUST NOT swallow silently; Gate-6 fails closed as withheld with explicit rollback desync note!
    let failCall = 0
    const stuckRunner = {
      rebuildWithPatch: async (_runId: string, diff: string) => {
        failCall += 1
        if (failCall === 1) {
          applyUnifiedDiffToDirectory(liveDir, diff)
          return {
            targetId: 't1', origin, containerName: 'c-patched', containerNames: ['c-patched'],
            containerIp: '127.0.0.1', internalPort: 4413, healthPath: '/health', networkName: 'net', imageName: 'img',
            sanitizedRepoDir: liveDir, telemetryDir: liveDir, startedAt: Date.now(),
          }
        }
        throw new Error('docker daemon unavailable during rollback')
      },
    } as unknown as LabRunner

    const desynced = await generateAndReviewPatch({
      runId: 'run-rb-stuck',
      finding: makeFinding(origin, 'svc', 'src/handler.ts'),
      repo: 'svc',
      reposDir,
      candidatePatch: {
        fixBefore: '  return 200',
        fixAfter: '  if (!ok) return 403\n  return 200',
        codeLocations: [{ repo: 'svc', file: 'src/handler.ts', startLine: 2, endLine: 2 }],
        rationale: 'Enforce guard.',
      },
      reviewerLlmCall: makeApproveReviewer('src/handler.ts:2'),
      labRetest: {
        labRunner: stuckRunner,
        runId: 'run-rb-stuck',
        sanitizedRepoDir: liveDir,
        replaySpec: recipeSpec,
        broker: makeBroker(),
        backend: stubBackend(),
        grant: makeGrant(origin),
      },
    })
    assert.equal(desynced.status, 'withheld', 'permanent rollback failure must never silently approve')
    assert.equal(desynced.dynamicRetestVerdict, 'skipped')
    assert.equal(desynced.gates.find(g => g.gate === 6)?.passed, false)
    assert.match(desynced.dynamicRetestSummary ?? '', /rollback desync/i)
  })

  // ============================================================================
  // 4. H-39 Sibling: isSensitiveRepoEntry Enforcement on Author/Reviewer/Applicability
  // ============================================================================

  test('P2-4: isSensitiveRepoEntry blocks sensitive repo files from Author/Reviewer prompts, applicability diffs, and air-gapped copies', async (t) => {
    const reposDir = makeTempDir('sens-repos', t)
    const repoDir = join(reposDir, 'svc')
    mkdirSync(join(repoDir, 'src'), { recursive: true })
    mkdirSync(join(repoDir, '.ssh'), { recursive: true })
    mkdirSync(join(repoDir, 'credentials'), { recursive: true })

    const SECRET_ENV = 'TOP_SECRET_DATABASE_PASSWORD_XYZ'
    const SECRET_SSH = 'PRIVATE_SSH_KEY_MATERIAL_ABC'
    writeFileSync(join(repoDir, '.env'), `DB_PASS=${SECRET_ENV}\n`)
    writeFileSync(join(repoDir, '.env.example'), 'DB_PASS=changeme\n')
    writeFileSync(join(repoDir, '.ssh/id_rsa'), SECRET_SSH)
    writeFileSync(join(repoDir, 'credentials/api.json'), '{"key":"secret"}')
    writeFileSync(join(repoDir, 'src/app.ts'), 'export const x = 1\n')

    // extractFocusedFileContext refuses sensitive paths while permitting .env.example & normal code.
    assert.equal(extractFocusedFileContext(repoDir, '.env', [{ startLine: 1 }]).content, null)
    assert.equal(extractFocusedFileContext(repoDir, '.ssh/id_rsa', [{ startLine: 1 }]).content, null)
    assert.equal(extractFocusedFileContext(repoDir, 'credentials/api.json', [{ startLine: 1 }]).content, null)
    assert.ok(extractFocusedFileContext(repoDir, '.env.example', [{ startLine: 1 }]).content?.includes('changeme'))

    // runPatchAuthor & runPatchReviewer never leak .env contents into LLM prompts.
    let authorPrompt = ''
    await assert.rejects(() => runPatchAuthor({
      runId: 'run-sens-author',
      finding: makeFinding('http://127.0.0.1:4414', 'svc', '.env', {
        codeLocations: [{ repo: 'svc', file: '.env', startLine: 1, endLine: 1 }],
      }),
      repo: 'svc',
      reposDir,
      authorLlmCall: async ({ userPrompt }) => {
        authorPrompt = userPrompt
        throw new Error('stop after inspecting prompt')
      },
    }))
    assert.equal(authorPrompt.includes(SECRET_ENV), false, 'patch author prompt must never receive .env contents')

    let reviewerPrompt = ''
    await runPatchReviewer({
      finding: makeFinding('http://127.0.0.1:4414', 'svc', 'src/app.ts'),
      repo: 'svc',
      reposDir,
      authorOutput: {
        repo: 'svc',
        coverageInventory: [{ file: '.env', line: 1, symbol: 'DB_PASS', role: 'helper', coveredByPatch: true, notes: 'env' }],
        fixBefore: 'export const x = 1',
        fixAfter: 'export const x = 2',
        diff: '--- a/src/app.ts\n+++ b/src/app.ts\n@@ -1,1 +1,1 @@\n-export const x = 1\n+export const x = 2\n',
        codeLocations: [{ repo: 'svc', file: 'src/app.ts', startLine: 1, endLine: 1 }],
        rationale: 'Update constant.',
        syntaxCheck: { ran: true, passed: true },
      },
      reviewerLlmCall: async ({ userPrompt }) => {
        reviewerPrompt = userPrompt
        return makeApproveReviewer('src/app.ts:1')()
      },
    })
    assert.equal(reviewerPrompt.includes(SECRET_ENV), false, 'patch reviewer prompt must never leak .env contents')
    assert.equal(reviewerPrompt.includes(SECRET_SSH), false, 'patch reviewer prompt must never leak .ssh contents')

    // verifyPatchApplicability rejects diffs targeting sensitive repo paths.
    const envDiff = '--- a/.env\n+++ b/.env\n@@ -1,1 +1,1 @@\n-DB_PASS=TOP_SECRET_DATABASE_PASSWORD_XYZ\n+DB_PASS=patched\n'
    const sensApp = await verifyPatchApplicability({
      repoRoot: repoDir,
      repo: 'svc',
      reposDir,
      diff: envDiff,
      fixBefore: '',
      codeLocations: [],
    })
    assert.equal(sensApp.applicable, false)
    assert.match(sensApp.error ?? '', /sensitive repository path/i)

    // copyRepoTreeWithoutSymlinks with excludeSensitive strips .env/.ssh/credentials while keeping .env.example & src/app.ts.
    const dest = makeTempDir('sens-copy', t)
    copyRepoTreeWithoutSymlinks(repoDir, dest, { excludeSensitive: true })
    assert.equal(existsSync(join(dest, '.env')), false)
    assert.equal(existsSync(join(dest, '.ssh/id_rsa')), false)
    assert.equal(existsSync(join(dest, 'credentials/api.json')), false)
    assert.equal(existsSync(join(dest, '.env.example')), true)
    assert.equal(existsSync(join(dest, 'src/app.ts')), true)
  })

  // ============================================================================
  // 5. invertUnifiedDiff Round-Trip & Anti-Contamination Check
  // ============================================================================

  test('P2-5: invertUnifiedDiff cleanly inverts modify/create/delete diffs and src/server patch files have zero benchmark literals', (t) => {
    const work = makeTempDir('invert', t)
    mkdirSync(join(work, 'src'), { recursive: true })
    const orig = 'line1\nline2\nline3\n'
    writeFileSync(join(work, 'src/f.ts'), orig)

    const diff = [
      '--- a/src/f.ts',
      '+++ b/src/f.ts',
      '@@ -1,3 +1,3 @@',
      ' line1',
      '-line2',
      '+line2_patched',
      ' line3',
      '--- /dev/null',
      '+++ b/src/new.ts',
      '@@ -0,0 +1,1 @@',
      '+export const added = true',
      '',
    ].join('\n')

    applyUnifiedDiffToDirectory(work, diff)
    assert.equal(existsSync(join(work, 'src/new.ts')), true)
    applyUnifiedDiffToDirectory(work, invertUnifiedDiff(diff))
    assert.equal(readFileSync(join(work, 'src/f.ts'), 'utf8'), orig)
    assert.equal(existsSync(join(work, 'src/new.ts')), false, 'inverted create diff deletes created file')

    const forbidden = [/\bpaygrid\b/i, /\bshipforge\b/i, /\bnexusiam\b/i, /\bconnecthub\b/i, /\b(?:PG|SF|NX|CH)-C\d+\b/, /vault\.internal/i, /registry\.internal/i, /billing\.internal/i, /mh_fake_/i]
    for (const rel of ['src/server/remediation/patch-workflow.ts', 'src/server/unified-diff.ts']) {
      const src = readFileSync(join(repoRoot, rel), 'utf8')
      for (const re of forbidden) {
        assert.equal(re.test(src), false, `Benchmark literal matched ${re} in ${rel}`)
      }
    }
  })
})

// Consolidated from tests/arch-w4d0-shim-codemod.test.ts.
describe('W4-D0 shim-retirement import codemod', () => {
  /**
   * Stream W4-D0: hermetic tests for `scripts/codemod-retire-shims.ts` (AST shim-retirement import codemod)
   * (the read-only real-repo dry-run is asserted by tests/arch-w4d-closeout.test.ts).
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const SCRIPT = join(REPO_ROOT, 'scripts/codemod-retire-shims.ts')

  type MoveSpec = Pick<PathMoveEntry, 'from' | 'to'> & { kind?: 'move' | 'split' }
  const entry = (m: MoveSpec) => ({ from: m.from, to: m.to, kind: m.kind ?? 'move', wave: 'W1', shimExpiresWave: 'W4-D' })
  const ledgerOf = (moves: MoveSpec[]) => parseMoveLedger({ version: 1, moves: moves.map(entry) }, 'test-ledger')

  function makeRepo(files: Record<string, string>, moves: MoveSpec[]): string {
    const root = mkdtempSync(join(tmpdir(), 'kovo-w4d0-'))
    const all = { ...files, 'scripts/path-moves.json': JSON.stringify({ version: 1, moves: moves.map(entry) }, null, 2) }
    for (const [rel, text] of Object.entries(all)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return root
  }

  const read = (root: string, rel: string): string => readFileSync(join(root, rel), 'utf8')

  describe('W4-D0 rewriteSourceImports (pure AST rewriter)', () => {
    const ctx: RewriteContext = {
      ledger: ledgerOf([
        { from: 'src/old.ts', to: 'src/new/mid.ts' },
        { from: 'src/new/mid.ts', to: 'src/final/c.ts' },
        { from: 'src/legacy.ts', to: 'src/core/legacy.ts' },
        { from: 'src/view.tsx', to: 'src/ui/view.tsx' },
      ]),
    }

    test('follows multi-hop move chains A -> B -> C', () => {
      assert.deepEqual(resolveRetirementTarget('src/old.ts', ctx), { target: 'src/final/c.ts', reason: null })
      assert.deepEqual(resolveRetirementTarget('src/new/mid.ts', ctx), { target: 'src/final/c.ts', reason: null })
    })

    test('rewrites every import/export/dynamic/require form, preserving quotes, extension style and comments', () => {
      const input = [
        '// leading comment mentions ../old.ts',
        "import { a } from '../old.ts' // trailing",
        'import type { T } from "../legacy.ts"',
        "import '../legacy.js'",
        "export * from '../old'",
        'export { x } from "../legacy.ts"',
        'export type { V } from \'../view.tsx\'',
        "const lazy = await import('../new/mid.ts')",
        'const req = require("../legacy.js")',
        "import { keep } from './unrelated.ts'",
        "import fs from 'node:fs'",
        "const literal = '../old.ts'",
        '',
      ].join('\n')
      const expected = [
        '// leading comment mentions ../old.ts',
        "import { a } from '../final/c.ts' // trailing",
        'import type { T } from "../core/legacy.ts"',
        "import '../core/legacy.js'",
        "export * from '../final/c'",
        'export { x } from "../core/legacy.ts"',
        'export type { V } from \'../ui/view.tsx\'',
        "const lazy = await import('../final/c.ts')",
        'const req = require("../core/legacy.js")',
        "import { keep } from './unrelated.ts'",
        "import fs from 'node:fs'",
        "const literal = '../old.ts'",
        '',
      ].join('\n')
      const r = rewriteSourceImports(input, 'src/app/main.ts', ctx)
      assert.equal(r.parseError, null)
      assert.equal(r.text, expected)
      assert.deepEqual(r.edits.map(e => e.kind), [
        'import', 'import', 'import', 'export', 'export', 'export', 'dynamic-import', 'require',
      ])
      assert.deepEqual(r.edits.map(e => e.line), [2, 3, 4, 5, 6, 7, 8, 9])
      assert.equal(r.remaining.length, 0)
    })

    test('computes ./ prefixes for same-directory and descendant targets', () => {
      const r = rewriteSourceImports("import { a } from './old.ts'\n", 'src/index.ts', ctx)
      assert.equal(r.text, "import { a } from './final/c.ts'\n")
      const deep = rewriteSourceImports("import { a } from '../../src/legacy'\n", 'tests/unit/a.test.ts', ctx)
      assert.equal(deep.text, "import { a } from '../../src/core/legacy'\n")
    })

    test('reports parse errors without throwing and without rewriting', () => {
      const text = "import { a } from '../old.ts'\nconst = ;\n"
      const r = rewriteSourceImports(text, 'src/app/broken.ts', ctx)
      assert.ok(r.parseError !== null)
      assert.equal(r.text, text)
      assert.equal(r.edits.length, 0)
    })

    test('leaves unresolved 1:N split references untouched as ambiguous-split', () => {
      const split: RewriteContext = {
        ledger: ledgerOf([
          { from: 'src/s.ts', to: 'src/s/a.ts', kind: 'split' },
          { from: 'src/s.ts', to: 'src/s/b.ts', kind: 'split' },
        ]),
      }
      const text = "import { a } from './s.ts'\n"
      const r = rewriteSourceImports(text, 'src/x.ts', split)
      assert.equal(r.text, text)
      assert.deepEqual(r.remaining.map(x => [x.shim, x.reason]), [['src/s.ts', 'ambiguous-split']])
      const resolved = rewriteSourceImports(text, 'src/x.ts', { ...split, splitResolutions: new Map([['src/s.ts', 'src/s/a.ts']]) })
      assert.equal(resolved.text, "import { a } from './s/a.ts'\n")
    })
  })

  const FIXTURE_MOVES: MoveSpec[] = [
    { from: 'src/server/older.ts', to: 'src/server/old-a.ts' },
    { from: 'src/server/old-a.ts', to: 'src/server/core/a.ts' },
    { from: 'src/server/split-one.ts', to: 'src/server/storage/one.ts', kind: 'split' },
    { from: 'src/server/split-one.ts', to: 'src/server/storage/one-repo.ts', kind: 'split' },
    { from: 'src/server/split-two.ts', to: 'src/server/storage/two.ts', kind: 'split' },
    { from: 'src/server/split-two.ts', to: 'src/server/storage/two-repo.ts', kind: 'split' },
    { from: 'src/server/notshim.ts', to: 'src/server/core/notshim.ts' },
  ]
  const USER_SRC = [
    '/* consumer */',
    "import { a } from '../../old-a.ts'",
    "import { one } from '../../split-one.ts'",
    "import { two } from '../../split-two.ts'",
    'import { real } from "../../notshim.ts"',
    'export const all = [a, one, two, real]',
    '',
  ].join('\n')
  const FIXTURE_FILES: Record<string, string> = {
    'src/server/older.ts': "export * from './old-a.ts'\n",
    'src/server/old-a.ts': "export * from './core/a.ts'\n",
    'src/server/core/a.ts': 'export const a = 1\n',
    'src/server/split-one.ts': "export * from './storage/one.ts'\n",
    'src/server/storage/one.ts': 'export const one = 1\n',
    'src/server/storage/one-repo.ts': 'export const oneRepo = 1\n',
    'src/server/split-two.ts': "export * from './storage/two.ts'\nexport * from './storage/two-repo.ts'\n",
    'src/server/storage/two.ts': 'export const two = 2\n',
    'src/server/storage/two-repo.ts': 'export const twoRepo = 2\n',
    'src/server/notshim.ts': 'export const real = 1\n',
    'src/server/core/notshim.ts': 'export const real = 1\n',
    'src/server/deep/nested/user.ts': USER_SRC,
    'src/web/page.tsx': 'import { a } from "../server/older"\nexport const Page = () => <div>{a}</div>\n',
    'tests/x.test.ts': "import { a } from '../src/server/old-a.ts'\nconst p = 'src/server/old-a.ts'\nexport { a, p }\n",
    'node_modules/pkg/index.ts': "import '../../src/server/old-a.ts'\n",
  }

  describe('W4-D0 runCodemod / planShimRetirement (hermetic temp repo)', () => {
    test('dry-run touches nothing and reports exact counts', () => {
      const root = makeRepo(FIXTURE_FILES, FIXTURE_MOVES)
      try {
        const r = runCodemod({ root })
        assert.equal(r.mode, 'dry-run')
        assert.deepEqual(r.parseErrors, [])
        assert.equal(r.scannedFiles, 14)
        assert.deepEqual(r.filesToRewrite.map(f => [f.file, f.edits.length]), [
          ['src/server/deep/nested/user.ts', 2],
          ['src/web/page.tsx', 1],
          ['tests/x.test.ts', 1],
        ])
        assert.equal(r.totalSpecifiersToRewrite, 4)
        assert.deepEqual(r.shimsEligibleForDeletion, ['src/server/old-a.ts', 'src/server/older.ts', 'src/server/split-one.ts'])
        assert.deepEqual(r.remainingShimReferences.map(x => [x.file, x.shim, x.reason]), [
          ['src/server/deep/nested/user.ts', 'src/server/split-two.ts', 'ambiguous-split'],
          ['src/server/deep/nested/user.ts', 'src/server/notshim.ts', 'non-shim-source'],
        ])
        assert.deepEqual(r.nonShimFiles.map(n => n.path), ['src/server/notshim.ts'])
        assert.ok(r.nonShimFiles[0]!.reason.includes('non-re-export statement'), r.nonShimFiles[0]!.reason)
        assert.deepEqual([r.written, r.deleted, r.sourceStringReferences], [[], [], []])
        for (const [rel, text] of Object.entries(FIXTURE_FILES)) assert.equal(read(root, rel), text, rel)
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    })

    test('--write --delete-shims rewrites nested consumers, skips shim internals, deletes only verified pure shims', () => {
      const root = makeRepo(FIXTURE_FILES, FIXTURE_MOVES)
      try {
        const r = runCodemod({ root, write: true, deleteShims: true })
        assert.equal(r.mode, 'write')
        assert.deepEqual(r.written, ['src/server/deep/nested/user.ts', 'src/web/page.tsx', 'tests/x.test.ts'])
        assert.deepEqual(r.deleted, ['src/server/old-a.ts', 'src/server/older.ts', 'src/server/split-one.ts'])
        assert.deepEqual(r.deleteRefused, [])
        assert.equal(read(root, 'src/server/deep/nested/user.ts'), USER_SRC
          .replace("'../../old-a.ts'", "'../../core/a.ts'")
          .replace("'../../split-one.ts'", "'../../storage/one.ts'"))
        assert.equal(read(root, 'src/web/page.tsx'), 'import { a } from "../server/core/a"\nexport const Page = () => <div>{a}</div>\n')
        assert.ok(read(root, 'tests/x.test.ts').startsWith("import { a } from '../src/server/core/a.ts'\nconst p = 'src/server/old-a.ts'\n"))
        for (const kept of ['src/server/split-two.ts', 'src/server/notshim.ts', 'src/server/storage/one-repo.ts']) {
          assert.ok(existsSync(join(root, kept)), kept)
        }
        assert.equal(read(root, 'src/server/split-two.ts'), FIXTURE_FILES['src/server/split-two.ts'])
        assert.equal(read(root, 'node_modules/pkg/index.ts'), FIXTURE_FILES['node_modules/pkg/index.ts'])
        const again = planShimRetirement({ root })
        assert.equal(again.totalSpecifiersToRewrite, 0)
        assert.deepEqual(again.absentShims, ['src/server/old-a.ts', 'src/server/older.ts', 'src/server/split-one.ts'])
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    })

    test('--write alone never rewrites inside shim files and never deletes', () => {
      const root = makeRepo(FIXTURE_FILES, FIXTURE_MOVES)
      try {
        const r = runCodemod({ root, write: true })
        assert.deepEqual(r.deleted, [])
        assert.ok(!r.written.includes('src/server/older.ts'))
        assert.equal(read(root, 'src/server/older.ts'), FIXTURE_FILES['src/server/older.ts'])
        assert.ok(existsSync(join(root, 'src/server/old-a.ts')))
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    })

    test('a retained ambiguous shim keeps every shim it re-exports alive', () => {
      const root = makeRepo({
        'src/split.ts': "export * from './old.ts'\nexport * from './b.ts'\n",
        'src/old.ts': "export * from './a.ts'\n",
        'src/a.ts': 'export const a = 1\n',
        'src/b.ts': 'export const b = 1\n',
      }, [
        { from: 'src/split.ts', to: 'src/a.ts', kind: 'split' },
        { from: 'src/split.ts', to: 'src/b.ts', kind: 'split' },
        { from: 'src/old.ts', to: 'src/a.ts' },
      ])
      try {
        const r = runCodemod({ root, write: true, deleteShims: true })
        assert.deepEqual(r.shimsEligibleForDeletion, [])
        assert.deepEqual(r.remainingShimReferences.map(x => [x.file, x.shim, x.reason]), [
          ['src/split.ts', 'src/old.ts', 'retained-shim-reference'],
        ])
        assert.deepEqual(r.deleted, [])
        assert.ok(existsSync(join(root, 'src/old.ts')) && existsSync(join(root, 'src/split.ts')))
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    })

    test('rejects --delete-shims without --write (API and CLI)', () => {
      const root = makeRepo(FIXTURE_FILES, FIXTURE_MOVES)
      try {
        assert.throws(() => runCodemod({ root, deleteShims: true }), /requires --write/)
        const cli = spawnSync(process.execPath, [SCRIPT, '--root', root, '--delete-shims'], { encoding: 'utf8' })
        assert.equal(cli.status, 2)
        assert.ok(cli.stderr.includes('--delete-shims requires --write'), cli.stderr)
        for (const [rel, text] of Object.entries(FIXTURE_FILES)) assert.equal(read(root, rel), text, rel)
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    })

    test('--include-source-strings reports literal ledger paths without modifying them', () => {
      const root = makeRepo(FIXTURE_FILES, FIXTURE_MOVES)
      try {
        const cli = spawnSync(process.execPath, [SCRIPT, '--root', root, '--dry-run', '--include-source-strings'], { encoding: 'utf8' })
        assert.equal(cli.status, 0, cli.stderr)
        const summary = JSON.parse(cli.stdout) as { sourceStringReferences: unknown[]; totalSpecifiersToRewrite: number }
        assert.deepEqual(summary.sourceStringReferences, [{ file: 'tests/x.test.ts', line: 2, shim: 'src/server/old-a.ts' }])
        assert.equal(summary.totalSpecifiersToRewrite, 4)
        const written = runCodemod({ root, write: true, includeSourceStrings: true })
        assert.equal(written.sourceStringReferences.length, 1)
        assert.ok(read(root, 'tests/x.test.ts').includes("const p = 'src/server/old-a.ts'"))
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    })
  })

  // The read-only real-repo dry-run (planShimRetirement over REPO_ROOT, ~5s full-repo AST parse) lives in
  // tests/arch-w4d-closeout.test.ts ('the codemod plan is empty: nothing to rewrite, no shim references,
  // nothing to delete'), which asserts a strict superset of the former duplicate here.
})

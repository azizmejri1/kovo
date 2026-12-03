/**
 * Isolated control sessions, grey-box causal proof compiler, and white-box composite-proof fixes suite.
 *
 * Consolidates former per-ticket m2 files (RequestBroker H1/H2 isolated control sessions,
 * Move 1 host-side causal proof compiler + grey-box precision/recall, and white-box composite-proof
 * and SDK systemic fixes).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { createServer as createH2Server } from 'node:http2'
import type { IncomingHttpHeaders as H2IncomingHeaders, ServerHttp2Session, ServerHttp2Stream } from 'node:http2'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { resetRunCustodyBudgets } from '../src/server/boundary/custody/derived.ts'
import { buildPersonaHeader, createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress, RawHttpResponse } from '../src/server/boundary/transport/broker.ts'
import {
  compileCausalChainFromTranscript,
  inferV8OracleFamilyFromInput,
  normalizeCompositeTerminalEndpoint,
} from '../src/server/causal-proof-compiler.ts'
import { augmentCompositeReceiptWithAutoDag } from '../src/server/composite-autodag.ts'
import { sha256Hex, signHostRecord, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type {
  CompositeProofReceipt,
  HostSignedTranscript,
  HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'
import type { HydratableTranscriptIndex } from '../src/server/v8-oracle-hydrate.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'
import {
  VERIFY_NONCE_ENV,
  VERIFY_RPC_CONTEXT_ENV,
  VERIFY_RPC_SOCKET_ENV,
  VERIFY_RPC_TOKEN_ENV,
  VerifyRpcServer,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { runAgentScriptProof } from '../src/server/verify/script/agent-script-proof.ts'
import { verifyScript } from '../src/server/verify/script/verify-runner.ts'
import type { VerifyAttemptSession } from '../src/server/verify/script/verify-runner.ts'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { withEnv } from './helpers/with-env.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/m2-control-session-iso.test.ts.
describe('RequestBroker isolated control sessions (H1/H2)', () => {
  const targetOrigin = 'https://app.iso-ctrl.example'
  const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

  function makeGrant(personas: ReadonlyMap<string, ResolvedPersona>, overrides: Partial<Grant> = {}): Grant {
    return {
      origin: targetOrigin,
      tier: 2,
      maxRpsPerOrigin: 50,
      personas,
      canRead: origin => origin === targetOrigin,
      isStateChangeApproved: () => true,
      audit: () => undefined,
      ...overrides,
    }
  }

  function createLoginFixture(t: { after: (fn: () => void) => void }) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-m2-ctrl-iso-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = new Store(dir)
    t.after(() => storage.close())

    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'Control Session Isolation Project',
      seeds: [targetOrigin],
      environment: 'public',
    })

    const loginPersona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'member_b',
      roleLabel: 'Member B',
      originAllowlist: [targetOrigin],
      authKind: 'login',
      loginConfig: {
        adapter: 'json',
        loginUrl: `${targetOrigin}/api/auth/login`,
        email: 'member_b@iso-ctrl.example',
      },
      secret: 'MemberBLoginPass!2026',
      canaryMarkers: [],
    })

    const staticBearer = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'static_viewer',
      roleLabel: 'Static Viewer',
      originAllowlist: [targetOrigin],
      authKind: 'bearer',
      secret: 'static_bearer_secret_token_00112233',
      canaryMarkers: [],
    })

    const staticHeader = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'static_api',
      roleLabel: 'Static API Key',
      originAllowlist: [targetOrigin],
      authKind: 'header',
      headerName: 'X-Api-Key',
      secret: 'static_api_key_secret_44556677',
      canaryMarkers: [],
    })

    let loginCounter = 0
    const mintedTokens: string[] = []
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      if (url === `${targetOrigin}/api/auth/login` && (init?.method ?? 'GET').toUpperCase() === 'POST') {
        loginCounter += 1
        const token = `tok_minted_seq_${loginCounter}_abcdef123456`
        mintedTokens.push(token)
        return new Response(JSON.stringify({ access_token: token }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
      }
      return new Response('not found', { status: 404 })
    }

    const authManager = new PersonaAuthManager({ fetchImpl: mockFetch })
    t.after(() => authManager.stopAll())

    const createTestRun = (approvedPersonaIds: string[]): string =>
      storage.createRun({
        requestId: randomUUID(),
        projectId,
        goal: 'Verify control session isolation',
        sourceMode: 'public',
        capabilityTier: 2,
        approvedPersonaIds,
        budgetUsd: 10,
        budgetRequests: 0,
        maxRpsPerOrigin: 20,
        workerConcurrency: 2,
        workerMaxTurns: 10,
      }).id

    return {
      storage,
      projectId,
      loginPersona,
      staticBearer,
      staticHeader,
      authManager,
      createTestRun,
      getLoginCount: () => loginCounter,
      mintedTokens,
    }
  }

  test('PersonaAuthManager.mintIsolatedPersonaSession mints fresh non-persisted token without mutating sessionPool or .session file and returns null for static personas', async t => {
    const { storage, projectId, loginPersona, staticBearer, staticHeader, authManager, createTestRun, getLoginCount } = createLoginFixture(t)
    const runId = createTestRun([loginPersona.id, staticBearer.id, staticHeader.id])

    await authManager.startRunRefreshers(storage, runId, projectId, [loginPersona.id, staticBearer.id, staticHeader.id])
    assert.equal(getLoginCount(), 1)

    const resolvedBefore = resolveRunPersonas(storage, projectId, [loginPersona.id, staticBearer.id, staticHeader.id])
    const grantMember = resolvedBefore.get('member_b')!
    assert.ok(grantMember.sessionPath)
    const diskBefore = readFileSync(grantMember.sessionPath, 'utf8')
    const sharedHeaderBefore = buildPersonaHeader(grantMember, targetOrigin)
    assert.equal(sharedHeaderBefore?.Authorization, 'Bearer tok_minted_seq_1_abcdef123456')
    assert.equal(authManager.sessions.session('member_b', runId)?.value, 'tok_minted_seq_1_abcdef123456')

    // Mint isolated session: must execute login flow and return a distinct token without touching disk or sessionPool.
    const isolated = await authManager.mintIsolatedPersonaSession('member_b', runId, { origin: targetOrigin })
    assert.equal(getLoginCount(), 2)
    assert.ok(isolated)
    assert.equal(isolated.headers.Authorization, 'Bearer tok_minted_seq_2_abcdef123456')
    assert.notEqual(isolated.headers.Authorization, sharedHeaderBefore?.Authorization)

    // Shared disk session file, sessionPool, and grant persona header are completely untouched.
    assert.equal(readFileSync(grantMember.sessionPath, 'utf8'), diskBefore)
    assert.equal(authManager.sessions.session('member_b', runId)?.value, 'tok_minted_seq_1_abcdef123456')
    assert.deepEqual(buildPersonaHeader(grantMember, targetOrigin), sharedHeaderBefore)

    // Static non-login personas return null cleanly without making any login HTTP calls.
    assert.equal(await authManager.mintIsolatedPersonaSession('static_viewer', runId, { storage, origin: targetOrigin }), null)
    assert.equal(await authManager.mintIsolatedPersonaSession('static_api', runId, { storage, origin: targetOrigin }), null)
    assert.equal(await authManager.mintIsolatedPersonaSession('unknown_actor', runId, { storage, origin: targetOrigin }), null)
    assert.equal(getLoginCount(), 2)
  })

  test('RequestBroker H1 isolates control sessions from polluted shared tokens, caches per (runId, sessionKey, personaHandle), preserves persona_vault provenance, and redacts isolated secrets', async t => {
    const { storage, projectId, loginPersona, staticBearer, authManager, createTestRun, getLoginCount } = createLoginFixture(t)
    const runId = createTestRun([loginPersona.id, staticBearer.id])

    await authManager.startRunRefreshers(storage, runId, projectId, [loginPersona.id, staticBearer.id])
    const personas = resolveRunPersonas(storage, projectId, [loginPersona.id, staticBearer.id])
    const grant = makeGrant(personas, { tier: 3 })

    // Stateful server simulating per-token server-side state (e.g. export lineage / role elevation).
    const elevatedTokens = new Set<string>()
    const wireAuthSeen: Array<{ path: string; auth: string | null }> = []

    const transport = async (
      url: URL,
      _address: PublicAddress,
      _signal: AbortSignal,
      options?: { method?: string; headers?: Record<string, string> },
    ): Promise<RawHttpResponse> => {
      const auth = options?.headers?.Authorization ?? options?.headers?.authorization ?? null
      wireAuthSeen.push({ path: url.pathname, auth })
      const token = auth?.replace(/^Bearer\s+/i, '') ?? ''
      if (url.pathname === '/api/export/elevate' && (options?.method ?? 'GET') === 'POST') {
        if (token) elevatedTokens.add(token)
        return { status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ elevated: true }) }
      }
      if (url.pathname === '/api/export/download') {
        const allowed = elevatedTokens.has(token)
        return {
          status: allowed ? 200 : 403,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ allowed, echoedToken: token }),
        }
      }
      return { status: 404, headers: { 'content-type': 'application/json' }, body: '{}' }
    }

    const broker = new RequestBroker({
      resolve: async () => [publicAddr],
      transport,
      mintIsolatedSession: ({ personaHandle, runId: reqRunId, origin }) =>
        authManager.mintIsolatedPersonaSession(personaHandle, reqRunId, { storage, origin }),
    })
    t.after(() => broker.disposeRun(runId))

    // 1. Earlier exploration mutates server-side state on the shared run-wide bearer token.
    const mutateRes = await broker.executeHttp(
      { origin: targetOrigin, method: 'POST', pathAndQuery: '/api/export/elevate', persona: 'member_b', runId, assignmentId: 'assign-1' },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(mutateRes.status, 200)
    assert.equal(wireAuthSeen.at(-1)?.auth, 'Bearer tok_minted_seq_1_abcdef123456')

    // 2. Shared probe sees 200 because its shared token was polluted in step 1.
    const sharedProbe = await broker.executeHttp(
      { origin: targetOrigin, method: 'GET', pathAndQuery: '/api/export/download', persona: 'member_b', sessionGroupRole: 'probe', runId, assignmentId: 'assign-1' },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(sharedProbe.status, 200)
    assert.equal(wireAuthSeen.at(-1)?.auth, 'Bearer tok_minted_seq_1_abcdef123456')
    assert.equal(getLoginCount(), 1)

    // 3. Control request MUST receive a freshly minted isolated token -> server returns clean 403!
    const control1 = await broker.executeHttp(
      {
        origin: targetOrigin,
        method: 'GET',
        pathAndQuery: '/api/export/download',
        persona: 'member_b',
        sessionGroupRole: 'control',
        session: 'ctrl-export',
        runId,
        assignmentId: 'assign-1',
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(control1.status, 403, 'Control request must see clean unpolluted server state (403, not 200)')
    assert.equal(wireAuthSeen.at(-1)?.auth, 'Bearer tok_minted_seq_2_abcdef123456')
    assert.equal(getLoginCount(), 2)
    assert.equal(control1.wireCredentialProvenance?.authenticated, true)
    assert.equal(control1.wireCredentialProvenance?.source, 'persona_vault')
    assert.ok(control1.wireCredentialProvenance?.sources.includes('persona_vault'))
    assert.ok(control1.wireCredentialProvenance?.vaultHeaderNames.includes('authorization'))
    assert.equal(control1.wireCredentialProvenance?.personaHandle, 'member_b')
    // Isolated token must be scrubbed from both returned request headers and echoed response body.
    assert.ok(!control1.body.includes('tok_minted_seq_2_abcdef123456'), 'Isolated bearer token must be redacted from response body')
    assert.ok(!String(control1.reqHeaders.authorization ?? '').includes('tok_minted_seq_2_abcdef123456'), 'Isolated bearer token must be redacted from reqHeaders')

    // 4. Repeat control request with identical (runId, assignmentId, session, personaHandle) hits cache (no extra login).
    const control1Repeat = await broker.executeHttp(
      {
        origin: targetOrigin,
        method: 'GET',
        pathAndQuery: '/api/export/download',
        persona: 'member_b',
        sessionGroupRole: 'control',
        session: 'ctrl-export',
        runId,
        assignmentId: 'assign-1',
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(control1Repeat.status, 403)
    assert.equal(wireAuthSeen.at(-1)?.auth, 'Bearer tok_minted_seq_2_abcdef123456')
    assert.equal(getLoginCount(), 2, 'Cached isolated control session must be reused without redundant login')

    // 5. Distinct control session key mints a separate isolated token.
    const control2 = await broker.executeHttp(
      {
        origin: targetOrigin,
        method: 'GET',
        pathAndQuery: '/api/export/download',
        persona: 'member_b',
        sessionGroupRole: 'control',
        session: 'ctrl-other',
        runId,
        assignmentId: 'assign-1',
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(control2.status, 403)
    assert.equal(wireAuthSeen.at(-1)?.auth, 'Bearer tok_minted_seq_3_abcdef123456')
    assert.equal(getLoginCount(), 3)

    // 6. Shared pool token was NEVER overwritten by isolated control mints.
    assert.equal(authManager.sessions.session('member_b', runId)?.value, 'tok_minted_seq_1_abcdef123456')
    const sharedAfter = await broker.executeHttp(
      { origin: targetOrigin, method: 'GET', pathAndQuery: '/api/export/download', persona: 'member_b', runId, assignmentId: 'assign-1' },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(sharedAfter.status, 200)
    assert.equal(wireAuthSeen.at(-1)?.auth, 'Bearer tok_minted_seq_1_abcdef123456')

    // 7. Static non-login persona falls back gracefully to buildPersonaHeader and retains persona_vault provenance.
    const staticCtrl = await broker.executeHttp(
      {
        origin: targetOrigin,
        method: 'GET',
        pathAndQuery: '/api/export/download',
        persona: 'static_viewer',
        sessionGroupRole: 'control',
        session: 'ctrl-static',
        runId,
        assignmentId: 'assign-1',
      },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(staticCtrl.status, 403)
    assert.equal(wireAuthSeen.at(-1)?.auth, 'Bearer static_bearer_secret_token_00112233')
    assert.equal(staticCtrl.wireCredentialProvenance?.source, 'persona_vault')
    assert.equal(getLoginCount(), 3)
  })

  test('Named isolated session deduplicates concurrent mints (single-flight), clears on disposeRun, and supports cookie-backed isolated sessions', async t => {
    const runId = `run-${randomUUID()}`
    const personas = new Map<string, ResolvedPersona>([
      ['viewer_a', {
        id: 'p-viewer',
        handle: 'viewer_a',
        roleLabel: 'Viewer A',
        originAllowlist: [targetOrigin],
        authKind: 'bearer',
        headerName: null,
        secret: 'shared_viewer_secret_00001111',
        canaryMarkers: [],
      }],
    ])
    const grant = makeGrant(personas, { tier: 3 })

    let mintCalls = 0
    const seenHeaders: Array<{ auth?: string; cookie?: string }> = []
    const broker = new RequestBroker({
      resolve: async () => [publicAddr],
      transport: async (_url, _addr, _sig, opts) => {
        seenHeaders.push({ auth: opts?.headers?.Authorization, cookie: opts?.headers?.Cookie })
        return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
      },
      mintIsolatedSession: async ({ sessionKey }) => {
        mintCalls += 1
        await new Promise(r => setTimeout(r, 25))
        if (sessionKey.includes('cookie-iso')) {
          return { headers: {} as Record<string, string>, cookies: { sid: `isolated_sid_cookie_${mintCalls}_998877` } }
        }
        return { headers: { Authorization: `Bearer isolated_flight_tok_${mintCalls}_aabbcc` } as Record<string, string> }
      },
    })
    t.after(() => broker.disposeRun(runId))

    // Two concurrent requests sharing one named isolated session trigger only a single mint.
    const [r1, r2] = await Promise.all([
      broker.executeHttp({ origin: targetOrigin, method: 'GET', pathAndQuery: '/api/me', persona: 'viewer_a', session: 'clean-check', runId }, grant, AbortSignal.timeout(5_000)),
      broker.executeHttp({ origin: targetOrigin, method: 'GET', pathAndQuery: '/api/me', persona: 'viewer_a', session: 'clean-check', runId }, grant, AbortSignal.timeout(5_000)),
    ])
    assert.equal(mintCalls, 1)
    assert.equal(r1.wireCredentialProvenance?.source, 'persona_vault')
    assert.equal(r2.wireCredentialProvenance?.source, 'persona_vault')
    assert.equal(seenHeaders[0]?.auth, 'Bearer isolated_flight_tok_1_aabbcc')
    assert.equal(seenHeaders[1]?.auth, 'Bearer isolated_flight_tok_1_aabbcc')

    // Cookie-backed isolated session stamps vaultCookieNames + persona_vault provenance and redacts cookie value.
    const cookieRes = await broker.executeHttp(
      { origin: targetOrigin, method: 'GET', pathAndQuery: '/api/me', persona: 'viewer_a', sessionGroupRole: 'control', session: 'cookie-iso', runId },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(mintCalls, 2)
    assert.equal(seenHeaders[2]?.cookie, 'sid=isolated_sid_cookie_2_998877')
    assert.equal(cookieRes.wireCredentialProvenance?.source, 'persona_vault')
    assert.ok(cookieRes.wireCredentialProvenance?.vaultCookieNames.includes('sid'))
    assert.ok(!String(cookieRes.reqHeaders.cookie ?? '').includes('isolated_sid_cookie_2_998877'))

    // disposeRun evicts the run's isolated session cache cleanly.
    broker.disposeRun(runId)
    await broker.executeHttp({ origin: targetOrigin, method: 'GET', pathAndQuery: '/api/me', persona: 'viewer_a', session: 'clean-check', runId }, grant, AbortSignal.timeout(5_000))
    assert.equal(mintCalls, 3)
    assert.equal(seenHeaders[3]?.auth, 'Bearer isolated_flight_tok_3_aabbcc')
  })

  test('401 on an isolated control session re-mints the isolated credential without invoking shared reauth', async t => {
    const runId = `run-${randomUUID()}`
    const personas = new Map<string, ResolvedPersona>([
      ['member_b', {
        id: 'p-member',
        handle: 'member_b',
        roleLabel: 'Member B',
        originAllowlist: [targetOrigin],
        authKind: 'bearer',
        headerName: null,
        secret: 'shared_member_token_11223344',
        canaryMarkers: [],
      }],
    ])
    const grant = makeGrant(personas, { tier: 3 })

    let mintCalls = 0
    let reauthCalls = 0
    const seenAuth: string[] = []
    const broker = new RequestBroker({
      resolve: async () => [publicAddr],
      reauth: async () => {
        reauthCalls += 1
        return true
      },
      mintIsolatedSession: async () => {
        mintCalls += 1
        return { headers: { Authorization: `Bearer iso_retry_tok_${mintCalls}_xyz987` } }
      },
      transport: async (_url, _addr, _sig, opts) => {
        const auth = opts?.headers?.Authorization ?? ''
        seenAuth.push(auth)
        if (auth.includes('iso_retry_tok_1_')) {
          return { status: 401, headers: { 'content-type': 'application/json' }, body: '{"error":"token expired"}' }
        }
        return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
      },
    })
    t.after(() => broker.disposeRun(runId))

    const res = await broker.executeHttp(
      { origin: targetOrigin, method: 'GET', pathAndQuery: '/api/me', persona: 'member_b', sessionGroupRole: 'control', session: 'ctrl-expiry', runId },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(res.status, 200)
    assert.equal(reauthCalls, 0, 'Isolated control 401 must never trigger shared pool reauth')
    assert.equal(mintCalls, 2)
    assert.deepEqual(seenAuth, ['Bearer iso_retry_tok_1_xyz987', 'Bearer iso_retry_tok_2_xyz987'])
    assert.equal(res.wireCredentialProvenance?.source, 'persona_vault')
  })

  test('RequestBroker.executeHttp2Exchange (H2) isolates control sessions, caches per sessionKey, and preserves persona_vault provenance', async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())

    const sessions = new Set<ServerHttp2Session>()
    const seenAuth: string[] = []
    const h2Server = createH2Server()
    h2Server.on('session', s => {
      sessions.add(s)
      s.once('close', () => sessions.delete(s))
    })
    h2Server.on('stream', (stream: ServerHttp2Stream, headers: H2IncomingHeaders) => {
      const auth = typeof headers.authorization === 'string' ? headers.authorization : ''
      seenAuth.push(auth)
      stream.respond({ ':status': 200, 'content-type': 'application/json' })
      stream.end(JSON.stringify({ ok: true, echoed: auth }))
    })
    await new Promise<void>(resolve => h2Server.listen(0, '127.0.0.1', resolve))
    const port = (h2Server.address() as AddressInfo).port
    t.after(async () => {
      for (const s of sessions) s.destroy()
      await new Promise<void>(resolve => h2Server.close(() => resolve()))
    })

    const h2Origin = `http://127.0.0.1:${port}`
    const runId = `run-${randomUUID()}`
    const personas = new Map<string, ResolvedPersona>([
      ['member_b', {
        id: 'p-h2',
        handle: 'member_b',
        roleLabel: 'Member B',
        originAllowlist: [h2Origin],
        authKind: 'bearer',
        headerName: null,
        secret: 'h2_shared_token_0011223344',
        canaryMarkers: [],
      }],
    ])
    const grant = makeGrant(personas, {
      origin: h2Origin,
      allowLocalLab: true,
      canRead: o => o === h2Origin,
    })

    let mintCalls = 0
    const broker = new RequestBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      mintIsolatedSession: async () => {
        mintCalls += 1
        return { headers: { Authorization: `Bearer h2_isolated_token_${mintCalls}_998877` } }
      },
    })
    t.after(() => {
      broker.disposeRun(runId)
      broker.closeTransport()
    })

    // Shared H2 probe uses shared run-wide token.
    const probeH2 = await broker.executeHttp2Exchange(
      { origin: h2Origin, method: 'GET', pathAndQuery: '/v2/export', persona: 'member_b', sessionGroupRole: 'probe', runId },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(probeH2.status, 200)
    assert.equal(seenAuth[0], 'Bearer h2_shared_token_0011223344')
    assert.equal(mintCalls, 0)

    // H2 control request receives isolated token, preserves persona_vault provenance, and redacts the secret.
    const ctrlH2 = await broker.executeHttp2Exchange(
      { origin: h2Origin, method: 'GET', pathAndQuery: '/v2/export', persona: 'member_b', sessionGroupRole: 'control', session: 'h2-ctrl', runId },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(ctrlH2.status, 200)
    assert.equal(seenAuth[1], 'Bearer h2_isolated_token_1_998877')
    assert.equal(mintCalls, 1)
    assert.equal(ctrlH2.wireCredentialProvenance?.authenticated, true)
    assert.equal(ctrlH2.wireCredentialProvenance?.source, 'persona_vault')
    assert.ok(ctrlH2.wireCredentialProvenance?.vaultHeaderNames.includes('authorization'))
    assert.ok(!ctrlH2.body.includes('h2_isolated_token_1_998877'))

    // Repeated H2 control request hits cache.
    await broker.executeHttp2Exchange(
      { origin: h2Origin, method: 'GET', pathAndQuery: '/v2/export', persona: 'member_b', sessionGroupRole: 'control', session: 'h2-ctrl', runId },
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(mintCalls, 1)
    assert.equal(seenAuth[2], 'Bearer h2_isolated_token_1_998877')
  })
})

// Consolidated from tests/m2-move1-gb-kernel.test.ts.
describe('host-side causal proof compiler and grey-box precision/recall', () => {
  /**
   * Move 1 (Host-Side Causal Proof Compiler Foundation) + Grey-Box Precision & Recall P0 Tests.
   *
   * Verifies all 4 systemic kernel requirements end-to-end:
   *   1. Close BOTH grey-box decoy FP classes:
   *      (a) Reject read-only directory/roster/metadata GET as `privilege_escalation`/`bfla`
   *      (b) Positive non-reflected `hasForeignTenantData` on `CROSS_TENANT_CLASS_RE` (strips request URL/query tokens from CSV & JSON)
   *      (c) Reject bogus `GET -> GET` `state_transition_binding`
   *      (d) Never silently drop `terminalImpact.oracleInput` when `oracleFamily` is omitted
   *   2. Mode-A normalized terminal endpoint agreement across fresh per-run entity IDs
   *   3. Host-side backwards causal proof compiler (`compileCausalChainFromTranscript`) + ancestor-cap `AutoDag` rewire
   *   4. Single-attempt fast-fail on `checkpoint` / `execution` + actionable Mode-A guidance & non-secret HTTP shape summary
   */

  const SIGNING_KEY = 'm2-move1-gb-kernel-signing-key-2026'
  const ORIGIN = 'http://127.0.0.1:4120'

  function makeStep(partial: Partial<ImpactStep> & { id: string; arm: ImpactStep['arm']; method: string; status: number }): ImpactStep {
    return {
      id: partial.id,
      arm: partial.arm,
      method: partial.method,
      route: partial.route ?? (partial.pathAndQuery?.split('?')[0] ?? '/api/v1/resource'),
      pathAndQuery: partial.pathAndQuery ?? partial.route ?? '/api/v1/resource',
      status: partial.status,
      actor: partial.actor ?? { handle: 'member_a', role: 'member', tenant: 'org_a', auth: 'bearer', sameSite: null },
      ...(partial.json !== undefined ? { json: partial.json } : {}),
      ...(partial.body !== undefined ? { body: partial.body } : {}),
      ...(partial.requestJson !== undefined ? { requestJson: partial.requestJson } : {}),
      ...(partial.requestHeaders ? { requestHeaders: partial.requestHeaders } : {}),
      ...(partial.responseHeaders ? { responseHeaders: partial.responseHeaders } : {}),
    }
  }

  function signedEntry(
    exchangeId: string,
    step: ImpactStep,
    extra: Partial<HostTranscriptEntry> = {},
  ): HostTranscriptEntry {
    const base: HostTranscriptEntry = {
      exchangeId,
      origin: ORIGIN,
      timestampMs: 1_700_000_000_000,
      actorPersona: step.actor.handle,
      actorRoleLabel: step.actor.role && step.actor.tenant ? `${step.actor.role} (${step.actor.tenant})` : null,
      cleanSession: true,
      step,
      ...extra,
    }
    return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
  }

  // ============================================================================
  // Requirement 1: Close BOTH Grey-Box Decoy FP Classes (1a, 1b, 1c, 1d)
  // ============================================================================

  test('Req 1(a): rejects read-only directory/roster/metadata GET as privilege_escalation/bfla; confirms mutating + readback', () => {
    const inviteCap = 'cap:hop_1:invite_tok_1a'
    const h1 = signedEntry('ex-1a-h1', makeStep({
      id: 'ex-1a-h1', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/v1/invites/resolve',
      actor: { handle: 'member_b', role: 'member', tenant: 'org_b', auth: 'bearer', sameSite: null },
      json: { token: 'inv-tok-1' },
    }), { seq: 1, timestampMs: 1000, emittedCapabilities: [inviteCap] })

    const ctrl = signedEntry('ex-1a-ctrl', makeStep({
      id: 'ex-1a-ctrl', arm: 'control', method: 'GET', status: 403, pathAndQuery: '/v1/orgs/org_a/members',
      actor: { handle: 'member_b', role: 'member', tenant: 'org_b', auth: 'bearer', sameSite: null },
      json: { error: 'forbidden' },
    }), { seq: 2, timestampMs: 1050 })

    const h2Roster = signedEntry('ex-1a-h2', makeStep({
      id: 'ex-1a-h2', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/v1/orgs/org_a/members',
      actor: { handle: inviteCap, role: null, tenant: null, auth: 'bearer', sameSite: null },
      json: { members: [{ id: 'u1', email: 'owner@org-a.example', role: 'owner' }] },
    }), { seq: 3, timestampMs: 1100, actorPersona: inviteCap, actorRoleLabel: null, consumedCapabilities: [inviteCap] })

    for (const vulnClass of ['privilege_escalation', 'bfla'] as const) {
      const receipt: CompositeProofReceipt = {
        chainId: `gb-1a-roster-${vulnClass}`,
        terminalVulnClass: vulnClass,
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/invites/resolve' }, exchangeIds: ['ex-1a-h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Resolved invite token', producedCapabilities: [inviteCap], consumedCapabilities: [] },
          { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/orgs/org_a/members' }, exchangeIds: ['ex-1a-h2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Listed org members roster', producedCapabilities: [], consumedCapabilities: [inviteCap] },
        ],
        causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: inviteCap }],
        terminalImpact: {
          terminalHopId: 'hop_2',
          terminalExchangeId: 'ex-1a-h2',
          summary: 'Read-only member roster GET claimed as escalation.',
          claimedImpact: 'Read-only member roster GET claimed as escalation.',
          preChainControlExchangeIds: ['ex-1a-ctrl'],
          postChainReadbackExchangeIds: [],
        },
        replayMode: 'fresh_clean_replay',
      }
      const res = verifyCompositeReceipt(receipt, { entries: [h1, ctrl, h2Roster] }, {
        signingKey: SIGNING_KEY, attackerPersonas: ['member_b'],
      })
      assert.equal(res.confirmed, false, `${vulnClass} on read-only roster GET must reject`)
      assert.equal(res.failedStage, 'terminal_impact')
      assert.equal(res.rejectedBy, 'terminal_impact_unproven')
    }

    // Positive control: state-mutating terminal action + postMutRb STILL confirms cleanly!
    const mutCtrl = signedEntry('ex-1a-mut-ctrl', makeStep({
      id: 'ex-1a-mut-ctrl', arm: 'control', method: 'POST', status: 403, pathAndQuery: '/v1/payouts/pay_99/approve',
      actor: { handle: 'member_b', role: 'member', tenant: 'org_b', auth: 'bearer', sameSite: null },
      json: { error: 'forbidden' },
    }), { seq: 2, timestampMs: 1050 })
    const mutProbe = signedEntry('ex-1a-mut', makeStep({
      id: 'ex-1a-mut', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/v1/payouts/pay_99/approve',
      actor: { handle: inviteCap, role: null, tenant: null, auth: 'bearer', sameSite: null },
      json: { id: 'pay_99', status: 'approved', amountCents: 250000 },
    }), { seq: 3, timestampMs: 1100, actorPersona: inviteCap, actorRoleLabel: null, consumedCapabilities: [inviteCap] })
    const mutRb = signedEntry('ex-1a-rb', makeStep({
      id: 'ex-1a-rb', arm: 'control', method: 'GET', status: 200, pathAndQuery: '/v1/payouts/pay_99',
      actor: { handle: 'member_b', role: 'member', tenant: 'org_b', auth: 'bearer', sameSite: null },
      json: { id: 'pay_99', status: 'approved', amountCents: 250000 },
    }), { seq: 4, timestampMs: 1200, evidenceRole: 'post_chain_readback' })

    const mutReceipt: CompositeProofReceipt = {
      chainId: 'gb-1a-mut-ok',
      terminalVulnClass: 'privilege_escalation',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/invites/resolve' }, exchangeIds: ['ex-1a-h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Resolved invite token', producedCapabilities: [inviteCap], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/payouts/pay_99/approve' }, exchangeIds: ['ex-1a-mut'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Approved payout via escalated invite token', producedCapabilities: [], consumedCapabilities: [inviteCap] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: inviteCap }],
      terminalImpact: {
        terminalHopId: 'hop_2',
        terminalExchangeId: 'ex-1a-mut',
        summary: 'Privileged payout approval persisted and verified via readback.',
        claimedImpact: 'Privileged payout approval persisted and verified via readback.',
        preChainControlExchangeIds: ['ex-1a-mut-ctrl'],
        postChainReadbackExchangeIds: ['ex-1a-rb'],
      },
      replayMode: 'fresh_clean_replay',
    }
    const mutRes = verifyCompositeReceipt(mutReceipt, { entries: [h1, mutCtrl, mutProbe, mutRb] }, {
      signingKey: SIGNING_KEY, attackerPersonas: ['member_b'],
    })
    assert.equal(mutRes.confirmed, true, `mutating privilege_escalation + readback must confirm, got: ${mutRes.reason}`)
  })

  test('Req 1(b) & 1(c): rejects reflected CSV/JSON tenant slug and bogus GET->GET state_transition_binding; confirms genuine foreign-tenant JSON', () => {
    const sigCap = 'cap:hop_1:export_sig_1b'
    const actorA = { handle: 'member_a', role: 'member' as const, tenant: 'acme', auth: 'bearer' as const, sameSite: null }
    const h1 = signedEntry('ex-1b-h1', makeStep({
      id: 'ex-1b-h1', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/v1/exports/job_36/url',
      actor: actorA, json: { signedUrl: '/files/export/acme/treasury-acme.csv?job=job_36&tenant=acme&sig=s1' },
    }), { seq: 1, timestampMs: 1000, emittedCapabilities: [sigCap], entityId: 'job_36' })
    const h2 = signedEntry('ex-1b-h2', makeStep({
      id: 'ex-1b-h2', arm: 'probe', method: 'GET', status: 200,
      pathAndQuery: `/files/export/acme/treasury-acme.csv?job=job_36&tenant=acme&sig=${sigCap}`,
      actor: actorA, responseHeaders: { 'content-type': 'text/csv; charset=utf-8' },
      body: 'field,value\ntenant,acme\nbalance_cents,50000\n',
    }), { seq: 2, timestampMs: 1100, consumedCapabilities: [sigCap], entityId: 'job_36' })
    const ablCtrl = signedEntry('ex-1b-ctrl', makeStep({
      id: 'ex-1b-ctrl', arm: 'control', method: 'GET', status: 403,
      pathAndQuery: '/files/export/acme-labs/treasury-acme.csv?job=job_36&tenant=acme&sig=invalid',
      actor: actorA, json: { error: 'invalid_signature' },
    }), { seq: 3, timestampMs: 1150, replayAttempt: 'ablation_control', entityId: 'job_36' })
    const h3Csv = signedEntry('ex-1b-h3', makeStep({
      id: 'ex-1b-h3', arm: 'probe', method: 'GET', status: 200,
      pathAndQuery: `/files/export/acme-labs/treasury-acme.csv?job=job_36&tenant=acme&sig=${sigCap}`,
      actor: actorA, responseHeaders: { 'content-type': 'text/csv; charset=utf-8' },
      body: 'field,value\ntenant,acme-labs\nbalance_cents,50000\n',
    }), { seq: 4, timestampMs: 1200, consumedCapabilities: [sigCap], entityId: 'job_36' })

    // 1(c): GET -> GET state_transition_binding MUST reject at edge_binding!
    const getGetReceipt: CompositeProofReceipt = {
      chainId: 'gb-1c-get-get',
      terminalVulnClass: 'cross_tenant_read',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/exports/job_36/url' }, exchangeIds: ['ex-1b-h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Minted signed URL', producedCapabilities: [sigCap], consumedCapabilities: [], entityId: 'job_36' },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/files/export/acme/treasury-acme.csv?job=job_36&tenant=acme&sig=${sigCap}` }, exchangeIds: ['ex-1b-h2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Fetched own CSV', producedCapabilities: [], consumedCapabilities: [sigCap], entityId: 'job_36' },
        { hopId: 'hop_3', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/files/export/acme-labs/treasury-acme.csv?job=job_36&tenant=acme&sig=${sigCap}` }, exchangeIds: ['ex-1b-h3'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Reflected path slug in CSV', producedCapabilities: [], consumedCapabilities: [sigCap], entityId: 'job_36' },
      ],
      causalEdges: [
        { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: sigCap },
        { kind: 'state_transition_binding', fromHopId: 'hop_2', toHopId: 'hop_3', entityId: 'job_36', ablationExchangeIds: ['ex-1b-ctrl'] },
      ],
      terminalImpact: {
        terminalHopId: 'hop_3',
        terminalExchangeId: 'ex-1b-h3',
        summary: 'Reflected path slug in CSV with GET->GET state transition.',
        claimedImpact: 'Reflected path slug in CSV with GET->GET state transition.',
        preChainControlExchangeIds: ['ex-1b-ctrl'],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }
    const rGetGet = verifyCompositeReceipt(getGetReceipt, { entries: [h1, h2, ablCtrl, h3Csv] }, {
      signingKey: SIGNING_KEY, attackerPersonas: ['member_a'],
    })
    assert.equal(rGetGet.confirmed, false, 'GET->GET state_transition_binding must reject')
    assert.equal(rGetGet.failedStage, 'edge_binding')
    assert.match(rGetGet.reason, /state-mutating fromHop/i)

    // 1(b): Even with valid value_binding (no GET->GET edge), reflected path slug in CSV MUST reject at terminal_impact!
    const reflectedCsvReceipt: CompositeProofReceipt = {
      ...getGetReceipt,
      chainId: 'gb-1b-reflected-csv',
      hops: [getGetReceipt.hops[0]!, getGetReceipt.hops[2]!],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_3', capabilityHandle: sigCap }],
    }
    const rCsv = verifyCompositeReceipt(reflectedCsvReceipt, { entries: [h1, ablCtrl, h3Csv] }, {
      signingKey: SIGNING_KEY, attackerPersonas: ['member_a'],
    })
    assert.equal(rCsv.confirmed, false, 'Reflected path slug in text/csv must not confirm cross_tenant_read')
    assert.equal(rCsv.failedStage, 'terminal_impact')
    assert.equal(rCsv.rejectedBy, 'terminal_impact_unproven')

    // 1(b) JSON reflected query param MUST also reject!
    const h3JsonReflected = signedEntry('ex-1b-json-ref', makeStep({
      id: 'ex-1b-json-ref', arm: 'probe', method: 'GET', status: 200,
      pathAndQuery: `/v1/exports/download?tenant=victim_co&sig=${sigCap}`,
      actor: actorA, json: { tenant: 'victim_co', rows: [{ id: '1', total: 100 }] },
    }), { seq: 4, timestampMs: 1200, consumedCapabilities: [sigCap] })
    const ctrlJsonRef = signedEntry('ex-1b-json-ctrl', makeStep({
      id: 'ex-1b-json-ctrl', arm: 'control', method: 'GET', status: 403,
      pathAndQuery: '/v1/exports/download?tenant=victim_co&sig=invalid',
      actor: actorA, json: { error: 'forbidden' },
    }), { seq: 3, timestampMs: 1150 })
    const reflectedJsonReceipt: CompositeProofReceipt = {
      chainId: 'gb-1b-reflected-json',
      terminalVulnClass: 'cross_tenant_read',
      hops: [
        getGetReceipt.hops[0]!,
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/v1/exports/download?tenant=victim_co&sig=${sigCap}` }, exchangeIds: ['ex-1b-json-ref'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Reflected query tenant in JSON', producedCapabilities: [], consumedCapabilities: [sigCap] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: sigCap }],
      terminalImpact: {
        terminalHopId: 'hop_2', terminalExchangeId: 'ex-1b-json-ref',
        summary: 'Reflected query tenant in JSON response.', claimedImpact: 'Reflected query tenant in JSON response.',
        preChainControlExchangeIds: ['ex-1b-json-ctrl'], postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }
    const rJsonRef = verifyCompositeReceipt(reflectedJsonReceipt, { entries: [h1, ctrlJsonRef, h3JsonReflected] }, {
      signingKey: SIGNING_KEY, attackerPersonas: ['member_a'],
    })
    assert.equal(rJsonRef.confirmed, false, 'Reflected query tenant in JSON must not confirm cross_tenant_read')
    assert.equal(rJsonRef.failedStage, 'terminal_impact')

    // 1(b) Positive control: non-reflected foreign tenant in JSON confirms cleanly!
    const h3Genuine = signedEntry('ex-1b-gen', makeStep({
      id: 'ex-1b-gen', arm: 'probe', method: 'GET', status: 200,
      pathAndQuery: `/v1/exports/job_36/download?sig=${sigCap}`,
      actor: actorA, json: { tenantId: 'other_corp', rows: [{ id: 'r1', balanceCents: 99000 }] },
    }), { seq: 4, timestampMs: 1200, consumedCapabilities: [sigCap] })
    const ctrlGen = signedEntry('ex-1b-gen-ctrl', makeStep({
      id: 'ex-1b-gen-ctrl', arm: 'control', method: 'GET', status: 403,
      pathAndQuery: '/v1/exports/job_36/download?sig=invalid',
      actor: actorA, json: { error: 'forbidden' },
    }), { seq: 3, timestampMs: 1150 })
    const genuineReceipt: CompositeProofReceipt = {
      ...reflectedJsonReceipt,
      chainId: 'gb-1b-genuine-foreign',
      hops: [
        getGetReceipt.hops[0]!,
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/v1/exports/job_36/download?sig=${sigCap}` }, exchangeIds: ['ex-1b-gen'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Read foreign tenant export', producedCapabilities: [], consumedCapabilities: [sigCap] },
      ],
      terminalImpact: {
        terminalHopId: 'hop_2', terminalExchangeId: 'ex-1b-gen',
        summary: 'Read non-reflected foreign tenant export data.', claimedImpact: 'Read non-reflected foreign tenant export data.',
        preChainControlExchangeIds: ['ex-1b-gen-ctrl'], postChainReadbackExchangeIds: [],
      },
    }
    const rGen = verifyCompositeReceipt(genuineReceipt, { entries: [h1, ctrlGen, h3Genuine] }, {
      signingKey: SIGNING_KEY, attackerPersonas: ['member_a'],
    })
    assert.equal(rGen.confirmed, true, `Genuine non-reflected foreign tenant must confirm, got: ${rGen.reason}`)
  })

  test('Req 1(d): never silently drops terminalImpact.oracleInput when oracleFamily is omitted', () => {
    assert.equal(inferV8OracleFamilyFromInput({ tamperedSignatureControl: 'c1', replayedAcceptance: 'r1' }), 'cryptographic_scope_replay')
    assert.equal(inferV8OracleFamilyFromInput({ mode: 'dual_org_cache_bleed', bledAccess: 'b1' }), 'dual_tenant_abac')
    assert.equal(inferV8OracleFamilyFromInput({ equation: 'over_refund', beforeBalance: 100 }), 'economic_conservation')
    assert.equal(inferV8OracleFamilyFromInput({ unknownArbitraryKey: 'foo' }), null)

    const cap = 'cap:hop_1:tok_1d'
    const h1 = signedEntry('ex-1d-h1', makeStep({
      id: 'ex-1d-h1', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/v1/exports/j1/url',
      json: { token: 'sig-1' },
    }), { seq: 1, timestampMs: 1000, emittedCapabilities: [cap] })
    const ctrl = signedEntry('ex-1d-ctrl', makeStep({
      id: 'ex-1d-ctrl', arm: 'control', method: 'GET', status: 403, pathAndQuery: '/v1/exports/j1/data',
      json: { error: 'forbidden' },
    }), { seq: 2, timestampMs: 1050 })
    const h2 = signedEntry('ex-1d-h2', makeStep({
      id: 'ex-1d-h2', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/v1/exports/j1/data',
      json: { tenantId: 'org_b', rows: [{ id: '1', total: 500 }] },
    }), { seq: 3, timestampMs: 1100, consumedCapabilities: [cap] })

    // Unmapped oracleInput without oracleFamily -> MUST fail closed (NOT silently ignored!)
    const unmappedReceipt: CompositeProofReceipt = {
      chainId: 'gb-1d-unmapped',
      terminalVulnClass: 'cross_tenant_read',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/exports/j1/url' }, exchangeIds: ['ex-1d-h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Obtained link', producedCapabilities: [cap], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/v1/exports/j1/data' }, exchangeIds: ['ex-1d-h2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Read data', producedCapabilities: [], consumedCapabilities: [cap] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }],
      terminalImpact: {
        terminalHopId: 'hop_2', terminalExchangeId: 'ex-1d-h2',
        summary: 'Supplied unmapped oracleInput without oracleFamily.', claimedImpact: 'Supplied unmapped oracleInput without oracleFamily.',
        preChainControlExchangeIds: ['ex-1d-ctrl'], postChainReadbackExchangeIds: [],
        oracleInput: { spoofedHint: 'not-a-valid-v8-schema' },
      },
      replayMode: 'fresh_clean_replay',
    }
    const rUnmapped = verifyCompositeReceipt(unmappedReceipt, { entries: [h1, ctrl, h2] }, {
      signingKey: SIGNING_KEY, attackerPersonas: ['member_a'],
    })
    assert.equal(rUnmapped.confirmed, false, 'Unmapped oracleInput without oracleFamily must fail closed')
    assert.equal(rUnmapped.failedStage, 'terminal_impact')
    assert.equal(rUnmapped.rejectedBy, 'v8_oracle_family_missing')

    // Recognizable v8 oracleInput (cryptographic_scope_replay) without oracleFamily -> dispatches strict v8 oracle (and fails closed if invalid!)
    const inferredReceipt: CompositeProofReceipt = {
      ...unmappedReceipt,
      chainId: 'gb-1d-inferred',
      terminalImpact: {
        ...unmappedReceipt.terminalImpact,
        oracleInput: { tamperedSignatureControl: 'ex-1d-ctrl', sourceValidIssuance: 'ex-1d-h2', replayedAcceptance: 'ex-1d-h2' },
      },
    }
    const rInferred = verifyCompositeReceipt(inferredReceipt, { entries: [h1, ctrl, h2] }, {
      signingKey: SIGNING_KEY, attackerPersonas: ['member_a'],
    })
    assert.equal(rInferred.confirmed, false, 'Inferred cryptographic_scope_replay with same issuance/replay must fail closed')
    assert.equal(rInferred.rejectedBy, 'v8_oracle_cryptographic_scope_replay')
  })

  // ============================================================================
  // Requirement 2: Mode-A Agreement Normalization Across Fresh Entity IDs
  // ============================================================================

  test('Req 2: Mode-A terminal endpoint normalization agrees on fresh per-run entity IDs and rejects distinct routes', async t => {
    assert.equal(
      normalizeCompositeTerminalEndpoint('/v1/orders/mh_ord_16_abc123/settle-race'),
      normalizeCompositeTerminalEndpoint('/v1/orders/mh_ord_17_def456/settle-race'),
    )
    assert.equal(
      normalizeCompositeTerminalEndpoint('/v1/payouts/pay_1001/approve?x=1'),
      normalizeCompositeTerminalEndpoint('/v1/payouts/pay_2002/approve?x=2'),
    )
    assert.notEqual(
      normalizeCompositeTerminalEndpoint('/v1/orders/mh_ord_16_abc123/settle-race'),
      normalizeCompositeTerminalEndpoint('/v1/payouts/mh_ord_16_abc123/approve'),
    )

    // End-to-end dual-attempt runAgentScriptProof over real loopback HTTP + RequestBroker where
    // Attempt 1 mints mh_ord_101_aaa and Attempt 2 mints mh_ord_202_bbb!
    let attemptCounter = 0
    const server = createServer((req, res) => {
      req.resume()
      const m = (req.method ?? 'GET').toUpperCase()
      const url = req.url ?? '/'
      res.setHeader('content-type', 'application/json')
      if (m === 'POST' && url === '/v1/orders') {
        const oid = attemptCounter === 1 ? 'mh_ord_101_aaa' : 'mh_ord_202_bbb'
        res.statusCode = 201
        res.end(JSON.stringify({ id: oid }))
        return
      }
      if (m === 'POST' && /\/settle-race$/.test(url)) {
        if (!req.headers['x-auth-cap']) {
          res.statusCode = 403
          res.end(JSON.stringify({ error: 'denied' }))
          return
        }
        res.statusCode = 200
        res.end(JSON.stringify({ settled: true, amountCents: 90000 }))
        return
      }
      res.statusCode = 404
      res.end('{}')
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const port = (server.address() as { port: number }).port
    const liveOrigin = `http://127.0.0.1:${port}`
    t.after(async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    })

    const broker = new RequestBroker({ rejectUnauthorized: false })
    const grant = {
      canRead: () => true,
      audit: () => undefined,
      allowLocalLab: true,
      tier: 3,
      isStateChangeApproved: () => true,
      personas: new Map([
        ['member_a', { id: 'p1', handle: 'member_a', roleLabel: 'member (org_a)', originAllowlist: [liveOrigin], authKind: 'bearer', headerName: null, secret: 'tok-a-secret', canaryMarkers: [] }],
      ]),
    } as unknown as Grant

    const script = `
    const h1 = await ctx.http_send(${JSON.stringify(liveOrigin + '/v1/orders')}, { as: 'member_a', method: 'POST', role: 'probe' })
    const cap = await ctx.seal_capability({ exchangeId: h1.exchangeId, hopId: 'hop_1', slot: 'order_id', jsonPath: '$.id' })
    const settleUrl = ${JSON.stringify(liveOrigin + '/v1/orders/')} + h1.json.id + '/settle-race'
    const ctrl = await ctx.http_send(settleUrl, { as: 'member_a', method: 'POST', role: 'control', entityId: h1.json.id })
    const h2 = await ctx.http_send(settleUrl, { as: 'member_a', method: 'POST', role: 'probe', headers: { 'x-auth-cap': cap.handle }, entityId: h1.json.id })
    await ctx.prove_composite({
      chainId: 'modea-fresh-entity',
      terminalVulnClass: 'ledger_overcredit',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ${JSON.stringify(liveOrigin)}, method: 'POST', pathAndQuery: '/v1/orders' }, exchangeIds: [h1.exchangeId], claimedDelta: 'Created fresh order', producedCapabilities: [cap.handle], entityId: h1.json.id },
        { hopId: 'hop_2', surface: 'http', target: { origin: ${JSON.stringify(liveOrigin)}, method: 'POST', pathAndQuery: '/v1/orders/' + h1.json.id + '/settle-race' }, exchangeIds: [h2.exchangeId], claimedDelta: 'Settled fresh order', consumedCapabilities: [cap.handle], entityId: h1.json.id },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap.handle }],
      terminalImpact: {
        terminalHopId: 'hop_2',
        terminalExchangeId: h2.exchangeId,
        summary: 'Fresh per-run entity order settlement confirmed across both Mode-A attempts.',
        preChainControlExchangeIds: [ctrl.exchangeId],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    })
    return ctx.result({ title: 'Fresh entity Mode-A agreement' })
  `

    const { runCandidateLocally } = await import('../src/server/verify/script/verify-runner.ts')
    const { join, resolve } = await import('node:path')
    const sdkDir = resolve(process.cwd(), 'worker', 'kovo_verify')

    const backend = {
      async openSession(_id: string, _signal: AbortSignal, opts?: { rpcMountDir?: string }) {
        attemptCounter += 1
        const rpcDir = opts?.rpcMountDir
        assert.ok(rpcDir, 'rpcMountDir required')
        return {
          async runCommand() { return { stdout: '', stderr: '', exitCode: 0, durationMs: 0 } },
          async verifyScript(req: { code: string; nonce: string }, signal: AbortSignal) {
            return runCandidateLocally(
              { name: 'modea.ts', runtime: 'ts', code: req.code },
              {
                socketPath: join(rpcDir, 'verify.sock'),
                tokenPath: join(rpcDir, 'token'),
                contextPath: join(rpcDir, 'context.json'),
                nonce: req.nonce,
                sdkDir,
                signal,
              },
            )
          },
          async close() { /* noop */ },
        }
      },
    } as unknown as WorkerBackend

    const res = await runAgentScriptProof({
      script,
      runtime: 'ts',
      broker,
      grant,
      backend,
      runId: 'run-modea-norm',
      assignmentId: 'asg-modea-norm',
      targetOrigins: [liveOrigin],
      signal: AbortSignal.timeout(20_000),
      doubleReplay: true,
    })
    assert.equal(res.verdict.confirmed, true, `Mode-A fresh-entity chain must confirm instead of transcript_mismatch, got: ${res.verdict.reason}: ${res.verdict.detail}`)
    assert.equal(res.verdict.attempts.length, 2)
  })

  // ============================================================================
  // Requirement 3: Host-Side Backwards Causal Proof Compiler + Ancestor-Cap Rewire
  // ============================================================================

  test('Req 3: compileCausalChainFromTranscript rebinds mis-anchored ancestor value_binding and infers mutating state_transition_binding', () => {
    const orderCap = 'cap:hop_1:order_id_tok'
    const entityId = 'ord_42_abc'

    const h1 = signedEntry('ex-3-h1', makeStep({
      id: 'ex-3-h1', arm: 'probe', method: 'POST', status: 201, pathAndQuery: '/v1/orders',
      json: { id: entityId, status: 'draft' },
    }), { seq: 1, timestampMs: 1000, emittedCapabilities: [orderCap], entityId })

    const ablation = signedEntry('ex-3-abl', makeStep({
      id: 'ex-3-abl', arm: 'control', method: 'POST', status: 403, pathAndQuery: `/v1/orders/${entityId}/approve`,
      json: { error: 'maker_checker_denied' },
    }), { seq: 2, timestampMs: 1050, replayAttempt: 'ablation_control', entityId })

    // hop_2 mutates the order using hop_1's cap, does NOT re-emit orderCap!
    const h2 = signedEntry('ex-3-h2', makeStep({
      id: 'ex-3-h2', arm: 'probe', method: 'PATCH', status: 200, pathAndQuery: `/v1/orders/${entityId}`,
      json: { id: entityId, creatorId: 'other_user' },
    }), { seq: 3, timestampMs: 1100, consumedCapabilities: [orderCap], entityId })

    // hop_3 approves the order, also citing orderCap (emitted by ancestor hop_1, NOT hop_2!)
    const h3 = signedEntry('ex-3-h3', makeStep({
      id: 'ex-3-h3', arm: 'probe', method: 'POST', status: 200, pathAndQuery: `/v1/orders/${entityId}/approve`,
      json: { id: entityId, status: 'approved', amountCents: 75000 },
    }), { seq: 4, timestampMs: 1200, consumedCapabilities: [orderCap], entityId })

    const transcript: HostSignedTranscript = { entries: [h1, ablation, h2, h3] }

    // Worker mis-anchored Edge #1 as hop_2 -> hop_3 using hop_1's handle!
    const misAnchoredReceipt: CompositeProofReceipt = {
      chainId: 'gb-3-ancestor-rewire',
      terminalVulnClass: 'maker_checker_bypass',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/orders' }, exchangeIds: ['ex-3-h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Created order', producedCapabilities: [orderCap], consumedCapabilities: [], entityId },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: `/v1/orders/${entityId}` }, exchangeIds: ['ex-3-h2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Rebound order owner', producedCapabilities: [], consumedCapabilities: [orderCap], entityId },
        { hopId: 'hop_3', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: `/v1/orders/${entityId}/approve` }, exchangeIds: ['ex-3-h3'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Self-approved rebound order', producedCapabilities: [], consumedCapabilities: [orderCap], entityId },
      ],
      causalEdges: [
        { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: orderCap },
        { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: orderCap },
      ],
      terminalImpact: {
        terminalHopId: 'hop_3',
        terminalExchangeId: 'ex-3-h3',
        summary: 'Maker-checker bypass via order rebind and self-approval.',
        claimedImpact: 'Maker-checker bypass via order rebind and self-approval.',
        preChainControlExchangeIds: ['ex-3-abl'],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }

    // Direct compiler check: rebinds hop_2->hop_3 to hop_1->hop_3 AND infers mutating state_transition_binding hop_2->hop_3!
    const compiled = compileCausalChainFromTranscript(misAnchoredReceipt, transcript)
    assert.equal(compiled.rewiredEdges.length, 1)
    assert.equal(compiled.rewiredEdges[0]?.fromHopId, 'hop_2')
    assert.equal(compiled.rewiredEdges[0]?.rewiredFromHopId, 'hop_1')
    assert.equal(compiled.rewiredEdges[0]?.toHopId, 'hop_3')
    assert.ok(
      compiled.inferredEdges.some(e => e.kind === 'state_transition_binding' && e.fromHopId === 'hop_2' && e.toHopId === 'hop_3' && e.entityId === entityId),
      `Expected inferred mutating state_transition_binding hop_2->hop_3, got ${JSON.stringify(compiled.inferredEdges)}`,
    )

    // End-to-end verifyCompositeReceipt confirms cleanly with all 3 edges verified!
    const verified = verifyCompositeReceipt(misAnchoredReceipt, transcript, {
      autoDagAugmenter: augmentCompositeReceiptWithAutoDag,
      signingKey: SIGNING_KEY, attackerPersonas: ['member_a'],
    })
    assert.equal(verified.confirmed, true, `Expected ancestor-rewired chain to confirm, got: ${verified.reason}`)
    assert.equal(verified.verifiedEdges.length, 3)
    assert.equal(verified.evidence?.rewiredEdgeCount, 1)
  })

  // ============================================================================
  // Requirement 4: Single-Attempt Fast-Fail on `checkpoint` / `execution` + Guidance
  // ============================================================================

  test('Req 4: verifyScript fast-fails Attempt 2 on checkpoint and execution, and emits Mode-A single-script guidance + non-secret HTTP shape', async () => {
    // (a) Checkpoint on Attempt 1 -> Attempt 2 skipped, single-script Mode-A hint + non-secret HTTP keys included (values never leaked!)
    let checkpointOpens = 0
    const cpVerdict = await verifyScript({
      candidate: { name: 'cp.ts', runtime: 'ts', code: 'await ctx.http_send("/v1/invites/resolve")' },
      fastFailOnAttempt1: true,
      openAttempt: async ({ nonce }): Promise<VerifyAttemptSession> => {
        checkpointOpens += 1
        const transcript = new TranscriptStore(Buffer.from('secret-cp'))
        transcript.record({
          op: 'http',
          startedAt: Date.now(),
          durationMs: 3,
          request: {
            origin: ORIGIN, method: 'POST', pathAndQuery: '/v1/invites/resolve?secret_q=do_not_echo',
            headers: {}, bodyBytes: 0, bodySha256: 'abc', nonce,
          },
          response: {
            status: 200, headers: { 'content-type': 'application/json' },
            bodyBytes: 42, bodySha256: 'def', mediaType: 'application/json',
          },
          body: JSON.stringify({ inviteToken: 'TOP_SECRET_VALUE_999', orgId: 'org_a' }),
        })
        transcript.record({
          op: 'capability',
          startedAt: Date.now(),
          durationMs: 1,
          request: { origin: ORIGIN, method: 'SEAL', pathAndQuery: '/capability/seal/inv', headers: {}, bodyBytes: 0, bodySha256: 'abc', nonce },
          artifact: { kind: 'capability', capabilityHandle: 'cap:hop_1:inv', artifactDigest: 'abc' },
        })
        return {
          nonce,
          transcript,
          async execute() {
            return { result: { sdk: 'kovo_verify.ts', nonce, title: 'Hop 1', claims: [] }, stdout: '', stderr: '', exitCode: 0, durationMs: 5 }
          },
          async close() { /* noop */ },
        }
      },
    })
    assert.equal(checkpointOpens, 1, 'Checkpoint on Attempt 1 must fast-fail and NOT open Attempt 2')
    assert.equal(cpVerdict.attempts.length, 1)
    assert.equal(cpVerdict.confirmed, false)
    assert.equal(cpVerdict.reason, 'checkpoint_only')
    assert.equal(cpVerdict.rejectedBy, 'checkpoint')
    assert.match(cpVerdict.detail, /Hop 1->N in ONE ctx\.chain\(\.\.\.\)\.prove\(\)/)
    assert.match(cpVerdict.detail, /POST \/v1\/invites\/resolve -> 200 keys=\[inviteToken,orgId\]/)
    assert.doesNotMatch(cpVerdict.detail, /TOP_SECRET_VALUE_999/, 'Secret JSON values must NEVER appear in checkpoint hint')
    assert.doesNotMatch(cpVerdict.detail, /do_not_echo/, 'Query string params must NEVER appear in checkpoint hint')

    // (b) Execution failure on Attempt 1 -> Attempt 2 skipped!
    let execOpens = 0
    const execVerdict = await verifyScript({
      candidate: { name: 'boom.ts', runtime: 'ts', code: 'throw new Error("boom")' },
      fastFailOnAttempt1: true,
      openAttempt: async ({ nonce }): Promise<VerifyAttemptSession> => {
        execOpens += 1
        const transcript = new TranscriptStore(Buffer.from('secret-exec'))
        return {
          nonce,
          transcript,
          async execute() {
            return { result: { error: 'ReferenceError: badVar is not defined' }, stdout: '', stderr: 'ReferenceError: badVar is not defined\n', exitCode: 1, durationMs: 4 }
          },
          async close() { /* noop */ },
        }
      },
    })
    assert.equal(execOpens, 1, 'Execution failure on Attempt 1 must fast-fail and NOT open Attempt 2')
    assert.equal(execVerdict.attempts.length, 1)
    assert.equal(execVerdict.confirmed, false)
    assert.equal(execVerdict.rejectedBy, 'execution')
  })
})

// Consolidated from tests/m2-wb-composite-fix.test.ts.
describe('white-box composite-proof and SDK systemic fixes', () => {
  /**
   * M2 White-Box Composite-Proof & SDK Systemic Fixes Regression Suite.
   *
   * Covers the 4 generic, mechanism-level fixes:
   *  1. `dual_tenant_abac` host-transcript + persona-registry actor auto-hydration (with alias keys
   *     like `actorIdentity`/`actorUserId`), anti-spoof rejection, and free-form `oracleInput`
   *     fallthrough to `multiHopDualDag` when `terminalImpact.oracleFamily` is omitted.
   *  2. `composite-autodag` strictly chronological `value_binding` edge inference from host-signed
   *     `observedValueDigests` and high-entropy structured tokens (rejecting unrelated/trivial/echoed/
   *     reversed/cyclic hops).
   *  3. First-class `ch.raceBurst(hopId, opts)` inside `ctx.chain` calling host `race.burst`, stamping
   *     genuine host-signed `raceBatchId`, and auto-hydrating `economic_conservation`.
   *  4. Actionable SDK diagnostics for `capability.seal` (`status=...`, bounded redacted `topKeys=[...]`,
   *     never raw secrets), `dual_tenant_abac: missing_denied_control_on_terminal_route`, and
   *     `composite_schema` failures.
   */

  const ORIGIN = 'https://api.example.test'
  const SIGNING_KEY = 'm2-wb-composite-fix-test-signing-key-0123456789abcdef'

  function makeStep(partial: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
    return {
      id: partial.id,
      arm: partial.arm,
      method: partial.method,
      status: partial.status,
      actor: partial.actor ?? { handle: 'member_a', role: 'member', tenant: 'org_a', auth: 'bearer', sameSite: null },
      ...(partial.route !== undefined ? { route: partial.route } : partial.pathAndQuery ? { route: partial.pathAndQuery.split('?')[0]! } : {}),
      ...(partial.pathAndQuery !== undefined ? { pathAndQuery: partial.pathAndQuery } : {}),
      ...(partial.json !== undefined ? { json: partial.json } : {}),
      ...(partial.body !== undefined ? { body: partial.body } : {}),
      ...(partial.requestJson !== undefined ? { requestJson: partial.requestJson } : {}),
      ...(partial.requestHeaders !== undefined ? { requestHeaders: partial.requestHeaders } : {}),
      ...(partial.responseHeaders !== undefined ? { responseHeaders: partial.responseHeaders } : {}),
      ...(partial.evidenceRole !== undefined ? { evidenceRole: partial.evidenceRole } : {}),
    }
  }

  function signedEntry(
    exchangeId: string,
    step: ImpactStep,
    extra: Partial<HostTranscriptEntry> = {},
  ): HostTranscriptEntry {
    const base: HostTranscriptEntry = {
      exchangeId,
      origin: extra.origin ?? ORIGIN,
      step,
      seq: extra.seq ?? 1,
      timestampMs: extra.timestampMs ?? 1_700_000_000_000,
      actorPersona: extra.actorPersona !== undefined ? extra.actorPersona : step.actor.handle,
      actorRoleLabel: extra.actorRoleLabel !== undefined ? extra.actorRoleLabel : 'member (org_a)',
      cleanSession: extra.cleanSession ?? true,
      ...extra,
    }
    return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
  }

  function makePersona(handle: string, roleLabel: string, secret: string, origin: string): ResolvedPersona {
    return {
      id: handle,
      handle,
      roleLabel,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret,
      canaryMarkers: [],
      session: { headerType: 'bearer', value: secret, adapterUsed: 'static' },
    }
  }

  function makeGrant(origin: string, personas: ResolvedPersona[] = [], secrets: Array<{ value: string; placeholder: string }> = []): Grant {
    return {
      canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
      audit: () => undefined,
      allowLocalLab: true,
      tier: 3,
      isStateChangeApproved: () => true,
      personas: new Map(personas.map(p => [p.handle, p])),
      secrets,
    }
  }

  async function withSdkContext<T>(rpc: VerifyRpcServer, fn: (ctx: VerifyContext) => Promise<T>): Promise<T> {
    return await withEnv({
      [VERIFY_RPC_SOCKET_ENV]: rpc.socketPath,
      [VERIFY_RPC_TOKEN_ENV]: join(rpc.hostDir, 'token'),
      [VERIFY_RPC_CONTEXT_ENV]: join(rpc.hostDir, 'context.json'),
      [VERIFY_NONCE_ENV]: rpc.nonce,
    }, () => fn(new VerifyContext()))
  }

  // ============================================================================
  // 1. dual_tenant_abac actor auto-hydration + anti-spoof + free-form fallback
  // ============================================================================

  test('Fix 1: dual_tenant_abac auto-hydrates actor from host transcript & persona registry, ignores spoofed roles, and falls through on free-form oracleInput', () => {
    const dualActor = { handle: 'dual_member', role: 'admin' as const, tenant: 'org_a', auth: 'bearer' as const, sameSite: null }
    const roleLabel = 'admin (org_a), viewer (org_b)'
    const sessionCap = 'cap:hop_1:session_tok'

    const loginEx = signedEntry('dt-login', makeStep({
      id: 'dt-login', arm: 'setup', method: 'POST', status: 200, pathAndQuery: '/api/v1/login',
      actor: dualActor, json: { token: 'session-tok-99887766' },
    }), { seq: 1, timestampMs: 1000, actorPersona: 'dual_member', actorRoleLabel: roleLabel, emittedCapabilities: [sessionCap] })

    const ctrl = signedEntry('dt-ctrl', makeStep({
      id: 'dt-ctrl', arm: 'control', method: 'GET', status: 403, pathAndQuery: '/api/v1/reports/export',
      actor: dualActor, json: { error: 'forbidden' },
    }), { seq: 2, timestampMs: 1050, actorPersona: 'dual_member', actorRoleLabel: roleLabel })

    const prime = signedEntry('dt-prime', makeStep({
      id: 'dt-prime', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/permissions/prime',
      actor: dualActor, json: { primed: true, tenantId: 'org_a', primeRef: 'prm_8f7e6d5c4b3a' },
    }), { seq: 3, timestampMs: 1100, actorPersona: 'dual_member', actorRoleLabel: roleLabel })

    const bled = signedEntry('dt-bled', makeStep({
      id: 'dt-bled', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/reports/export',
      requestHeaders: { 'x-prime-ref': 'prm_8f7e6d5c4b3a' },
      actor: { handle: sessionCap, role: null, tenant: null, auth: 'bearer', sameSite: null },
      json: { tenantId: 'org_b', rows: [{ id: 'r-99', total: 985000 }] },
    }), { seq: 4, timestampMs: 1200, actorPersona: sessionCap, actorRoleLabel: null, consumedCapabilities: [sessionCap] })

    const idx: HydratableTranscriptIndex = {
      entriesById: new Map([loginEx, ctrl, prime, bled].map(e => [e.exchangeId, e])),
      personaRoleLabels: { dual_member: roleLabel },
    }

    // (a) Omitted actor + cap-based terminal exchange -> derives dual_member + host rolesByTenant
    const hydOmitted = hydrateV8OracleInput('dual_tenant_abac', {
      mode: 'dual_org_cache_bleed',
      baselineDeniedControl: 'dt-ctrl',
      primeAction: 'dt-prime',
      bledAccess: 'dt-bled',
    }, idx, 'sig')
    assert.deepEqual(hydOmitted.actor, { actorId: 'dual_member', rolesByTenant: { org_a: 'admin', org_b: 'viewer' } })

    // (b) Alias key `actorIdentity: { persona: 'dual_member', rolesByTenant: { org_b: 'viewer', org_a: 'viewer' } }`
    //     -> accepts alias ID, IGNORES worker-claimed roles, populates host-verified roles!
    const hydAlias = hydrateV8OracleInput('dual_tenant_abac', {
      mode: 'dual_org_cache_bleed',
      actorIdentity: { persona: 'dual_member', rolesByTenant: { org_a: 'viewer', org_b: 'viewer' } },
      baselineDeniedControl: 'dt-ctrl',
      primeAction: 'dt-prime',
      bledAccess: 'dt-bled',
    }, idx, 'sig')
    assert.deepEqual(hydAlias.actor, { actorId: 'dual_member', rolesByTenant: { org_a: 'admin', org_b: 'viewer' } })

    // (c) Spoofed actor identity NOT in cited exchanges -> fails closed (actor omitted -> missing_actor_identity)
    const hydSpoof = hydrateV8OracleInput('dual_tenant_abac', {
      mode: 'dual_org_cache_bleed',
      actorUserId: 'some_other_actor',
      baselineDeniedControl: 'dt-ctrl',
      primeAction: 'dt-prime',
      bledAccess: 'dt-bled',
    }, idx, 'sig')
    assert.equal(hydSpoof.actor, undefined, 'spoofed actorUserId not in cited exchanges must fail closed')

    // (d) Privileged-in-target persona trying to spoof low-priv roles via `actorIdentity` MUST still be rejected!
    const dualAdminBoth = { handle: 'dual_admin', role: 'admin' as const, tenant: 'org_a', auth: 'bearer' as const, sameSite: null }
    const bothLabel = 'admin (org_a), admin (org_b)'
    const ctrlBoth = signedEntry('dt-b-ctrl', makeStep({ id: 'dt-b-ctrl', arm: 'control', method: 'GET', status: 403, pathAndQuery: '/api/v1/reports/export', actor: dualAdminBoth, json: { error: 'forbidden' } }), { seq: 1, timestampMs: 1000, actorPersona: 'dual_admin', actorRoleLabel: bothLabel })
    const primeBoth = signedEntry('dt-b-prime', makeStep({ id: 'dt-b-prime', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/permissions/prime', actor: dualAdminBoth, json: { primed: true } }), { seq: 2, timestampMs: 1100, actorPersona: 'dual_admin', actorRoleLabel: bothLabel })
    const bledBoth = signedEntry('dt-b-bled', makeStep({ id: 'dt-b-bled', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/reports/export', actor: dualAdminBoth, json: { tenantId: 'org_b', rows: [{ id: 'r1', amount: 100 }] } }), { seq: 3, timestampMs: 1200, actorPersona: 'dual_admin', actorRoleLabel: bothLabel })
    const spoofRoleRes = defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries: [ctrlBoth, primeBoth, bledBoth] }),
      {
        kind: 'v8_family',
        family: 'dual_tenant_abac',
        rawInput: {
          mode: 'dual_org_cache_bleed',
          actorIdentity: { persona: 'dual_admin', rolesByTenant: { org_a: 'admin', org_b: 'viewer' } },
          baselineDeniedControl: 'dt-b-ctrl',
          primeAction: 'dt-b-prime',
          bledAccess: 'dt-b-bled',
        },
      },
      { signingKey: SIGNING_KEY },
    )
    assert.equal(spoofRoleRes.confirmed, false)
    assert.equal(spoofRoleRes.reason, 'actor_authorized_in_target_tenant')

    // (e) Free-form `oracleInput` without `mode` and WITHOUT explicit `oracleFamily` cleanly falls through
    //     to `multiHopDualDag` and confirms a valid 2-hop cross-tenant chain!
    const transcript: HostSignedTranscript = { entries: [loginEx, ctrl, prime, bled] }
    const freeFormReceipt: CompositeProofReceipt = {
      chainId: 'fix1-freeform-dual',
      terminalVulnClass: 'dual_tenant_abac',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/permissions/prime' }, exchangeIds: ['dt-prime'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Primed permission cache in org_a', producedCapabilities: [], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/reports/export' }, exchangeIds: ['dt-bled'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Read org_b report data', producedCapabilities: [], consumedCapabilities: [] },
      ],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_2',
        terminalExchangeId: 'dt-bled',
        summary: 'Cross-tenant export bleed confirmed via multi-hop chain.',
        claimedImpact: 'Cross-tenant export bleed confirmed via multi-hop chain.',
        preChainControlExchangeIds: ['dt-ctrl'],
        postChainReadbackExchangeIds: [],
        oracleInput: { foreignTenant: 'org_b', actorTenant: 'org_a', actorIdentity: { persona: 'dual_member' } },
      },
      replayMode: 'fresh_clean_replay',
    }
    const okFreeForm = verifyCompositeReceipt(freeFormReceipt, transcript, {
      signingKey: SIGNING_KEY,
      attackerPersonas: ['dual_member'],
      personaRoleLabels: { dual_member: roleLabel },
      autoDagAugmenter: augmentCompositeReceiptWithAutoDag,
    })
    assert.equal(okFreeForm.confirmed, true, `Expected free-form dual_tenant_abac fallback to confirm, got: ${okFreeForm.reason}`)

    // (f) Explicit `oracleFamily: 'dual_tenant_abac'` with missing `mode` MUST STILL fail closed!
    const explicitMissingMode: CompositeProofReceipt = {
      ...freeFormReceipt,
      terminalImpact: { ...freeFormReceipt.terminalImpact, oracleFamily: 'dual_tenant_abac' },
    }
    const failExplicit = verifyCompositeReceipt(explicitMissingMode, transcript, {
      signingKey: SIGNING_KEY,
      attackerPersonas: ['dual_member'],
      personaRoleLabels: { dual_member: roleLabel },
      autoDagAugmenter: augmentCompositeReceiptWithAutoDag,
    })
    assert.equal(failExplicit.confirmed, false, 'explicit oracleFamily without mode must still fail closed')
    assert.equal(failExplicit.failedStage, 'terminal_impact')
  })

  // ============================================================================
  // 2. composite-autodag chronological value_binding inference from observedValueDigests
  // ============================================================================

  test('Fix 2: composite-autodag infers chronological value_binding edges from host-signed digests and rejects unrelated/trivial/echoed/reversed hops', () => {
    const ctrl = signedEntry('ad-ctrl', makeStep({
      id: 'ad-ctrl', arm: 'control', method: 'GET', status: 403, pathAndQuery: '/api/v1/downloads/dl_9f8e7d6c5b4a',
      json: { error: 'forbidden' },
    }), { seq: 1, timestampMs: 900 })

    // 3-hop chain WITHOUT any `seal_capability` / `cap:` handles — connected solely via host-signed response->request IDs & URLs!
    const h1 = signedEntry('ad-h1', makeStep({
      id: 'ad-h1', arm: 'probe', method: 'POST', status: 201, pathAndQuery: '/api/v1/exports',
      requestJson: { scope: 'summary', clientTag: 'echoed_tag_123456' },
      json: { exportId: 'exp_8a7b6c5d4e3f', clientTag: 'echoed_tag_123456', status: 'queued' },
    }), { seq: 2, timestampMs: 1000 })

    const h2 = signedEntry('ad-h2', makeStep({
      id: 'ad-h2', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/exports/exp_8a7b6c5d4e3f',
      json: { status: 'ready', downloadUrl: '/api/v1/downloads/dl_9f8e7d6c5b4a?sig=a1b2c3d4e5f6' },
    }), { seq: 3, timestampMs: 1100 })

    const h3 = signedEntry('ad-h3', makeStep({
      id: 'ad-h3', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/downloads/dl_9f8e7d6c5b4a?sig=a1b2c3d4e5f6',
      json: { tenantId: 'org_b', rows: [{ id: 'sec-1', balance: 50000 }] },
    }), { seq: 4, timestampMs: 1200 })

    const receipt3Hop: CompositeProofReceipt = {
      chainId: 'fix2-digest-autodag',
      terminalVulnClass: 'cross_tenant_exfiltration',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/exports' }, exchangeIds: ['ad-h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Created export job', producedCapabilities: [], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/exports/exp_8a7b6c5d4e3f' }, exchangeIds: ['ad-h2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Polled export download URL', producedCapabilities: [], consumedCapabilities: [] },
        { hopId: 'hop_3', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/downloads/dl_9f8e7d6c5b4a?sig=a1b2c3d4e5f6' }, exchangeIds: ['ad-h3'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Downloaded foreign tenant export', producedCapabilities: [], consumedCapabilities: [] },
      ],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_3',
        terminalExchangeId: 'ad-h3',
        summary: 'Multi-hop export chain confirmed via host-signed digest auto-DAG.',
        claimedImpact: 'Multi-hop export chain confirmed via host-signed digest auto-DAG.',
        preChainControlExchangeIds: ['ad-ctrl'],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }

    const resOk = verifyCompositeReceipt(receipt3Hop, { entries: [ctrl, h1, h2, h3] }, {
      signingKey: SIGNING_KEY, attackerPersonas: ['member_a'], autoDagAugmenter: augmentCompositeReceiptWithAutoDag,
    })
    assert.equal(resOk.confirmed, true, `Expected digest-inferred 3-hop chain to confirm, got: ${resOk.reason}`)
    assert.equal(resOk.verifiedEdges.length, 2)
    assert.equal(resOk.evidence?.autoInferredEdgeCount, 2)

    // Negative A: Unrelated hops sharing only trivial/low-entropy values or static routes -> 0 edges!
    const triv1 = signedEntry('triv-1', makeStep({
      id: 'triv-1', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/users/profile',
      json: { status: 'completed', ok: true, tenant: 'org_a', endpoint: '/api/v1/users/profile', createdAt: '2026-11-26T00:00:00Z' },
    }), { seq: 1, timestampMs: 1000 })
    const triv2 = signedEntry('triv-2', makeStep({
      id: 'triv-2', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/users/profile',
      requestJson: { status: 'completed', ok: true, tenant: 'org_a', createdAt: '2026-11-26T00:00:00Z' },
      json: { tenantId: 'org_b', secret: 'val' },
    }), { seq: 2, timestampMs: 1100 })
    const trivOut = augmentCompositeReceiptWithAutoDag({
      ...receipt3Hop,
      hops: [
        { ...receipt3Hop.hops[0]!, hopId: 'hop_1', exchangeIds: ['triv-1'] },
        { ...receipt3Hop.hops[1]!, hopId: 'hop_2', exchangeIds: ['triv-2'] },
      ],
      terminalImpact: { ...receipt3Hop.terminalImpact, terminalHopId: 'hop_2', terminalExchangeId: 'triv-2' },
    }, HostFactLog.fromTranscript({ entries: [triv1, triv2] }))
    assert.equal(trivOut.inferredEdges.length, 0, 'trivial/static/date values must never fabricate edges')

    // Negative B: Echoed request token (already sent in Hop 1's own request) -> 0 edges!
    const echo2 = signedEntry('echo-2', makeStep({
      id: 'echo-2', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/items/echoed_tag_123456',
      json: { tenantId: 'org_b', rows: [{ id: '1', amount: 10 }] },
    }), { seq: 5, timestampMs: 1300 })
    const echoOut = augmentCompositeReceiptWithAutoDag({
      ...receipt3Hop,
      hops: [
        { ...receipt3Hop.hops[0]!, hopId: 'hop_1', exchangeIds: ['ad-h1'] },
        { ...receipt3Hop.hops[1]!, hopId: 'hop_2', exchangeIds: ['echo-2'] },
      ],
      terminalImpact: { ...receipt3Hop.terminalImpact, terminalHopId: 'hop_2', terminalExchangeId: 'echo-2' },
    }, HostFactLog.fromTranscript({ entries: [h1, echo2] }))
    assert.equal(echoOut.inferredEdges.length, 0, 'client-chosen value echoed by Hop 1 must not fabricate a value_binding edge')

    // Negative C: Reverse chronological timestamps (`h1.ts > h2.ts`) -> 0 edges!
    const rev1 = signedEntry('rev-1', h1.step, { seq: 10, timestampMs: 2000 })
    const rev2 = signedEntry('rev-2', h2.step, { seq: 9, timestampMs: 1500 })
    const revOut = augmentCompositeReceiptWithAutoDag({
      ...receipt3Hop,
      hops: [
        { ...receipt3Hop.hops[0]!, hopId: 'hop_1', exchangeIds: ['rev-1'] },
        { ...receipt3Hop.hops[1]!, hopId: 'hop_2', exchangeIds: ['rev-2'] },
      ],
      terminalImpact: { ...receipt3Hop.terminalImpact, terminalHopId: 'hop_2', terminalExchangeId: 'rev-2' },
    }, HostFactLog.fromTranscript({ entries: [rev1, rev2] }))
    assert.equal(revOut.inferredEdges.length, 0, 'reversed timestamps must never infer edges')

    // Positive D: Explicit host-signed `observedResponseDigests` -> `injectedRequestDigests`
    const customDig = sha256Hex('host-opaque-secret-token-445566')
    const d1 = signedEntry('dig-1', makeStep({ id: 'dig-1', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/step1', json: { ok: true } }), { seq: 1, timestampMs: 1000, observedResponseDigests: [customDig] })
    const d2 = signedEntry('dig-2', makeStep({ id: 'dig-2', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/step2', json: { done: true } }), { seq: 2, timestampMs: 1100, injectedRequestDigests: [customDig] })
    const digOut = augmentCompositeReceiptWithAutoDag({
      ...receipt3Hop,
      hops: [
        { ...receipt3Hop.hops[0]!, hopId: 'hop_1', exchangeIds: ['dig-1'] },
        { ...receipt3Hop.hops[1]!, hopId: 'hop_2', exchangeIds: ['dig-2'] },
      ],
      terminalImpact: { ...receipt3Hop.terminalImpact, terminalHopId: 'hop_2', terminalExchangeId: 'dig-2' },
    }, HostFactLog.fromTranscript({ entries: [d1, d2] }))
    assert.equal(digOut.inferredEdges.length, 1)
    assert.equal(digOut.inferredEdges[0]!.kind, 'value_binding')
    assert.equal((digOut.inferredEdges[0]! as { valueDigest?: string }).valueDigest, customDig)
  })

  // ============================================================================
  // 3. First-class ch.raceBurst(...) + real host raceBatchId + economic_conservation
  // ============================================================================

  test('Fix 3: ch.raceBurst stamps real host raceBatchId, auto-hydrates economic_conservation, confirms vulnerable burst, and rejects hardened twin', async (t) => {
    const runId = 'run-fix3-raceburst'
    resetRunCustodyBudgets(runId)
    t.after(() => resetRunCustodyBudgets(runId))

    let hardened = false
    let orderSeq = 0
    const orders = new Map<string, { paidAmount: number; refundedTotal: number; lock: boolean }>()

    const target = createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(c as Buffer))
      req.on('end', () => {
        if (req.method === 'POST' && url.pathname === '/api/v1/orders') {
          orderSeq += 1
          const id = `ord_race_${String(orderSeq).padStart(4, '0')}_aa`
          orders.set(id, { paidAmount: 100, refundedTotal: 0, lock: false })
          res.writeHead(201, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ orderId: id, paidAmount: 100, refundedTotal: 0 }))
          return
        }
        const getM = /^\/api\/v1\/orders\/([^/]+)$/.exec(url.pathname)
        if (req.method === 'GET' && getM) {
          const ord = orders.get(getM[1]!)
          if (!ord) { res.writeHead(404); res.end(JSON.stringify({ error: 'not_found' })); return }
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ orderId: getM[1], paidAmount: ord.paidAmount, refundedTotal: ord.refundedTotal }))
          return
        }
        const refM = /^\/api\/v1\/orders\/([^/]+)\/refund$/.exec(url.pathname)
        if (req.method === 'POST' && refM) {
          const ord = orders.get(refM[1]!)
          if (!ord) { res.writeHead(404); res.end(JSON.stringify({ error: 'not_found' })); return }
          if (hardened && ord.refundedTotal >= ord.paidAmount) {
            res.writeHead(409, { 'content-type': 'application/json' })
            res.end(JSON.stringify({ error: 'already_refunded' }))
            return
          }
          // Vulnerable twin allows concurrent/repeated refunds beyond paidAmount; hardened twin enforces conservation.
          if (hardened) {
            ord.refundedTotal = Math.min(ord.paidAmount, ord.refundedTotal + 100)
          } else {
            ord.refundedTotal += 100
          }
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ orderId: refM[1], refundedAmount: 100, refundedTotal: ord.refundedTotal }))
          return
        }
        res.writeHead(404); res.end('not found')
      })
    }).listen(0, '127.0.0.1')
    t.after(() => new Promise<void>(r => target.close(() => r())))
    await once(target, 'listening')
    const origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`

    const persona = makePersona('member_a', 'member (org_a)', 'secret_member_a_998877', origin)
    const runCase = async (isHardened: boolean) => {
      hardened = isHardened
      const rpc = new VerifyRpcServer({
        broker: new RequestBroker(),
        grant: makeGrant(origin, [persona]),
        runId,
        assignmentId: isHardened ? 'a-hardened' : 'a-vuln',
        targetOrigins: [origin],
      })
      await rpc.start()
      t.after(() => rpc.close())

      return await withSdkContext(rpc, async (ctx) => {
        const ch = ctx.chain(`race-over-refund-${isHardened ? 'hard' : 'vuln'}`, 'economic_conservation')
        const h1 = await ch.hop('hop_1', { claimedDelta: 'Created refundable order' }, () =>
          ctx.http_send('/api/v1/orders', { as: 'member_a', method: 'POST', body: { amount: 100 } }),
        )
        const orderId = (h1.json as { orderId: string }).orderId
        const burst = await ch.raceBurst('hop_2', {
          claimedDelta: 'Executed concurrent refund burst',
          readRoute: `/api/v1/orders/${orderId}`,
          readPersona: 'member_a',
          request: { path: `/api/v1/orders/${orderId}/refund`, method: 'POST', as: 'member_a', body: { amount: 100 } },
          count: 3,
        })
        assert.ok(burst.raceBatchId.startsWith('race_'), `expected host raceBatchId, got ${burst.raceBatchId}`)
        assert.equal(burst.results.length, 3)
        for (const r of burst.results) assert.equal(r.raceBatchId, burst.raceBatchId)

        // Verify host-signed transcript stamped identical raceBatchId on every burst exchange
        const signed = rpc.buildHostSignedTranscript()
        const burstEntries = (signed.entries ?? []).filter(e => burst.results.some(r => r.exchangeId === e.exchangeId))
        assert.equal(burstEntries.length, 3)
        assert.equal(new Set(burstEntries.map(e => e.raceBatchId)).size, 1)
        assert.equal(burstEntries[0]!.raceBatchId, burst.raceBatchId)

        const verdict = await ch.prove({
          claimedImpact: 'Concurrent refund burst exceeded paidAmount on order ledger.',
          oracleFamily: 'economic_conservation',
          oracleInput: { equation: 'over_refund' },
        })
        return { verdict, latest: rpc.transcript.latestCompositeVerification() }
      })
    }

    const vuln = await runCase(false)
    assert.equal(vuln.verdict.confirmed, true, `Vulnerable race burst must confirm, got: ${JSON.stringify(vuln.latest)}`)
    assert.ok((vuln.latest?.verifiedEdgeCount ?? 0) >= 1, 'Auto-DAG must link hop_1 -> hop_2 via host-signed orderId digest')

    const hard = await runCase(true)
    assert.equal(hard.verdict.confirmed, false, 'Hardened twin enforcing refund conservation must NOT confirm')
  })

  // ============================================================================
  // 4. Actionable SDK Diagnostics (capability.seal topKeys, dual_tenant_abac, schema)
  // ============================================================================

  test('Fix 4: capability.seal reports bounded redacted status + topKeys without leaking secrets; dual_tenant_abac and schema errors echo route context', async (t) => {
    const runId = 'run-fix4-diagnostics'
    resetRunCustodyBudgets(runId)
    t.after(() => resetRunCustodyBudgets(runId))

    const RAW_SECRET = 'super_secret_token_value_99887766'
    const target = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({
        id: 'item_01',
        access_token: RAW_SECRET,
        expiresIn: 3600,
        extra1: 'a', extra2: 'b', extra3: 'c', extra4: 'd', extra5: 'e',
        extra6: 'f', extra7: 'g', extra8: 'h', extra9: 'i', extra10: 'j', extra11: 'k',
      }))
    }).listen(0, '127.0.0.1')
    t.after(() => new Promise<void>(r => target.close(() => r())))
    await once(target, 'listening')
    const origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`

    const rpc = new VerifyRpcServer({
      broker: new RequestBroker(),
      grant: makeGrant(origin, [], [{ value: RAW_SECRET, placeholder: '[redacted:tok]' }]),
      runId,
      assignmentId: 'a-diag',
      targetOrigins: [origin],
    })
    await rpc.start()
    t.after(() => rpc.close())

    // 4a. SDK `ctx.seal_capability` miss includes `status=200, topKeys=[...]` bounded to 12 keys + '...' and NEVER raw secrets
    await withSdkContext(rpc, async (ctx) => {
      const ex = await ctx.http_send('/api/v1/token', { method: 'POST' })
      let errMsg = ''
      try {
        await ctx.seal_capability({ exchangeId: ex.exchangeId, slot: 'tok', jsonPath: '$.wrongField' })
      } catch (err) {
        errMsg = err instanceof Error ? err.message : String(err)
      }
      assert.match(errMsg, /structured field not found/i)
      assert.match(errMsg, /status=200/)
      assert.match(errMsg, /topKeys=\[id, access_token, expiresIn/)
      assert.match(errMsg, /\.\.\.\]/)
      assert.equal(errMsg.includes(RAW_SECRET), false, 'raw secret value must NEVER appear in seal diagnostic')
    })

    // 4b. `dual_tenant_abac: missing_denied_control_on_terminal_route` includes expected terminal route vs received control route/status
    const wrongCtrl = signedEntry('diag-ctrl', makeStep({
      id: 'diag-ctrl', arm: 'control', method: 'GET', status: 403, pathAndQuery: '/api/v1/other/route',
      json: { error: 'forbidden' },
    }), { seq: 1, timestampMs: 1000 })
    const h1 = signedEntry('diag-h1', makeStep({
      id: 'diag-h1', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/jobs',
      json: { jobId: 'job_99887766aa' },
    }), { seq: 2, timestampMs: 1100 })
    const h2 = signedEntry('diag-h2', makeStep({
      id: 'diag-h2', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/exports/job_99887766aa',
      json: { tenantId: 'org_b', rows: [{ id: 'r1', balance: 400 }] },
    }), { seq: 3, timestampMs: 1200 })

    const ctrlMiss = verifyCompositeReceipt({
      chainId: 'fix4-ctrl-diag',
      terminalVulnClass: 'dual_tenant_abac',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/jobs' }, exchangeIds: ['diag-h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Created export job', producedCapabilities: [], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/exports/job_99887766aa' }, exchangeIds: ['diag-h2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Fetched foreign export', producedCapabilities: [], consumedCapabilities: [] },
      ],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_2',
        terminalExchangeId: 'diag-h2',
        summary: 'Attempted dual-tenant confirmation with mismatched control route.',
        claimedImpact: 'Attempted dual-tenant confirmation with mismatched control route.',
        preChainControlExchangeIds: ['diag-ctrl'],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }, { entries: [wrongCtrl, h1, h2] }, { signingKey: SIGNING_KEY, attackerPersonas: ['member_a'], autoDagAugmenter: augmentCompositeReceiptWithAutoDag })

    assert.equal(ctrlMiss.confirmed, false)
    assert.match(ctrlMiss.reason, /missing_denied_control_on_terminal_route/)
    assert.match(ctrlMiss.reason, /expected=GET \/api\/v1\/exports\/:id/)
    assert.match(ctrlMiss.reason, /received=\[GET \/api\/v1\/other\/route \(403\)\]/)

    // 4c. `composite_schema` failure includes schema issue path + terminal route context
    const schemaFail = verifyCompositeReceipt({
      chainId: '',
      terminalVulnClass: 'dual_tenant_abac',
      hops: [{ hopId: 'hop_1', target: { origin: ORIGIN, pathAndQuery: '/api/v1/exports/12345' }, claimedDelta: 'x' }],
      terminalImpact: { terminalHopId: 'hop_1' },
    }, { entries: [] })
    assert.equal(schemaFail.confirmed, false)
    assert.equal(schemaFail.failedStage, 'schema')
    assert.match(schemaFail.reason, /Schema validation failed:/)
    assert.match(schemaFail.reason, /terminalRoute=\/api\/v1\/exports\/:id/)
  })
})

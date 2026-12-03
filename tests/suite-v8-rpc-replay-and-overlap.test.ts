/**
 * v8 verify-RPC end-to-end, SDK RPC, offline replay, and phase-A overlap suites.
 *
 * Consolidated domain suite (test-suite v2): each `describe` block below is one former
 * `tests/<name>.test.ts` file, carried over verbatim with its module-scope helpers, constants, and
 * fixtures scoped inside the block so the merged suites share no symbols.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test, { describe, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { resetRunCustodyBudgets, SEAL_FIELD_NOT_FOUND_ERROR } from '../src/server/boundary/custody/derived.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { type CompositeProofReceipt, compositeProofReceiptSchema, type HostSignedTranscript, type HostTranscriptEntry, sha256Hex, signHostRecord, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import { Execution } from '../src/server/execution.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import type { ExecFloorLane } from '../src/server/orchestration/assignments/exec-floor-lane.ts'
import { redact, redactJsonValue, redactZdrJsonValue, scanSecrets, sha256Prefix } from '../src/server/redact.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { Run } from '../src/server/store.ts'
import { evaluateClaim, type VerifyClaim } from '../src/server/verify-claims.ts'
import { createLocalAttemptFactory, TranscriptStore, VERIFY_NONCE_ENV, VERIFY_RPC_CONTEXT_ENV, VERIFY_RPC_SOCKET_ENV, VERIFY_RPC_TOKEN_ENV, VerifyRpcServer } from '../src/server/verify/rpc/verify-rpc.ts'
import { type VerifyAttemptSession, verifyScript, type VerifyScriptOptions, type VerifyVerdict } from '../src/server/verify/script/verify-runner.ts'
import { discoverCellDatabases, evaluateWatchdogAlerts, formatLivePeekReport, peekLiveOutDir, sanitizeLiveSignature } from '../scripts/peek-v8-live.ts'
import { formatReplayDiffReport, replayVerifyCorpus, resignTranscriptForReplay, sanitizeReplayReason, type VerifyCorpusCapture } from '../scripts/replay-v8-receipts.ts'
import { VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('v8-fix-rpc-e2e-bugs', async () => {
  /**
   * Regression suite for the 3 engine bugs uncovered by full-stack RPC E2E verification:
   *  1. `verify-rpc.ts` (`handleCompositeVerify`): `chainId` and `route` scrubbed before
   *     `recordCompositeVerification` so `TranscriptStore` record and returned `claim` match
   *     under `evaluateClaim` even when `chainId`/`route` embeds a sealed value or persona secret.
   *  2. `composite-receipt.ts` (`dispatchDefaultV8Oracle` for `cross_surface_pivot`):
   *     source hops receive outgoing `async_pivot_binding` / `state_transition_binding`
   *     correlation tokens so default dispatch (without explicit `oracleInput`) passes.
   *  3. `redact.ts`: camelCase secret JSON keys (`vaultToken`, `downloadToken`, `signingKey`,
   *     `accessToken`, etc.) are redacted while preserving valid JSON and benign fields
   *     (`tokenType`, `tokenCount`, `secretCount`, `maxTokens`, `csrf`, `null`, nested objects).
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const MEMBER_A_BEARER = 'member_a_fixture_bearer_99887766'
  const VAULT_TOKEN = 'vault_tok_camel_445566778899'
  const DOWNLOAD_TOKEN = 'download_tok_camel_1122334455'
  const SIGNING_KEY = 'signing_key_camel_aabbccddeeff'
  const ACCESS_TOKEN = 'access_tok_camel_556677889900'
  const SEALED_ORDER_ID = 'ord_sealed_778899aabb'

  function jsonRes(res: ServerResponse, status: number, value: unknown): void {
    const body = JSON.stringify(value)
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
    res.end(body)
  }

  const fixture = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const auth = typeof req.headers.authorization === 'string' ? req.headers.authorization : ''

    if (url.pathname === '/v1/camel-secrets' && req.method === 'GET') {
      return jsonRes(res, 200, {
        vaultToken: VAULT_TOKEN,
        downloadToken: DOWNLOAD_TOKEN,
        signingKey: SIGNING_KEY,
        accessToken: ACCESS_TOKEN,
        tokenType: 'Bearer',
        tokenCount: 4,
        secretCount: 2,
        maxTokens: 4096,
        csrf: 'public-csrf-marker',
        nullableToken: null,
        nested: { token: { type: 'string' } },
      })
    }

    if (url.pathname === '/v1/orders' && req.method === 'POST') {
      if (auth !== `Bearer ${MEMBER_A_BEARER}`) return jsonRes(res, 401, { error: 'auth required' })
      return jsonRes(res, 201, { orderId: SEALED_ORDER_ID, owner: 'org_a' })
    }

    if (url.pathname === `/v1/orders/${SEALED_ORDER_ID}/export` && req.method === 'GET') {
      if (req.headers['x-vault-token'] === VAULT_TOKEN) {
        return jsonRes(res, 200, { tenant: 'org_b', orderId: SEALED_ORDER_ID, exportedData: 'foreign-tenant-ledger-row' })
      }
      return jsonRes(res, 403, { error: 'forbidden' })
    }

    if (url.pathname === '/v1/signed-ping' && req.method === 'GET') {
      // Accepts only the real HMAC over 'hello-world' under SIGNING_KEY (proves the sealed key is the raw secret).
      const expected = createHmac('sha256', SIGNING_KEY).update('hello-world').digest('hex')
      if (req.headers['x-signature'] === expected) return jsonRes(res, 200, { ok: true })
      return jsonRes(res, 403, { error: 'bad signature' })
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
      id: 'persona-member-a', handle: 'member_a', roleLabel: 'member (org_a)',
      originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: MEMBER_A_BEARER, canaryMarkers: [],
    }
    return {
      origin, tier: 3, allowLocalLab: true, allowedPorts: [port], maxRpsPerOrigin: 200,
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
      runId: `run-fix-${randomUUID().slice(0, 8)}`,
      assignmentId: 'assign-fix',
      targetOrigins: [origin],
    })
    await server.start()
    t.after(() => server.close())
    t.after(bindEnv(server))
    return { server, ctx: new VerifyContext() }
  }

  // ============================================================================
  // 1. Bug 1: handleCompositeVerify chainId/route scrub agreement with TranscriptStore
  // ============================================================================

  test('Bug 1: handleCompositeVerify scrubs chainId and route before TranscriptStore recording so evaluateClaim matches', async (t) => {
    const { server, ctx } = await startRpc(t)

    const orderEx = await ctx.http_send('/v1/orders', { method: 'POST', as: 'member_a', role: 'probe' })
    assert.equal(orderEx.status, 201)
    const capOrder = await ctx.seal_capability({ exchange: orderEx, hopReceiptId: 'h1', slot: 'order_id', jsonPath: '$.orderId' })

    const secretEx = await ctx.http_send('/v1/camel-secrets', { method: 'GET', as: 'member_a', role: 'probe' })
    assert.equal(secretEx.status, 200)
    const capVault = await ctx.seal_capability({ exchange: secretEx, hopReceiptId: 'h1', slot: 'vault_tok', jsonPath: '$.vaultToken' })

    const ctrlEx = await ctx.http_send(`/v1/orders/${SEALED_ORDER_ID}/export`, { method: 'GET', as: 'member_a', role: 'control' })
    assert.equal(ctrlEx.status, 403)

    const termEx = await ctx.http_send(`/v1/orders/${capOrder.handle}/export`, {
      method: 'GET',
      as: 'member_a',
      role: 'probe',
      headers: { 'X-Vault-Token': capVault.handle },
    })
    assert.equal(termEx.status, 200)

    // Embed BOTH the sealed orderId AND the persona bearer secret in chainId/route to verify full scrub parity.
    const verifyRes = await ctx.prove_composite({
      chainId: `chain-econ-${SEALED_ORDER_ID}`,
      terminalVulnClass: 'dual_tenant_abac',
      hops: [
        {
          hopId: 'hop_1',
          surface: 'http',
          target: { origin, method: 'GET', pathAndQuery: '/v1/camel-secrets' },
          exchangeIds: [orderEx.exchangeId, secretEx.exchangeId],
          producedCapabilities: [capOrder.handle, capVault.handle],
          claimedDelta: 'Issued order identifier and vault token capability',
        },
        {
          hopId: 'hop_2',
          surface: 'storage',
          target: { origin, method: 'GET', pathAndQuery: `/v1/orders/${SEALED_ORDER_ID}/export` },
          exchangeIds: [termEx.exchangeId],
          consumedCapabilities: [capOrder.handle, capVault.handle],
          claimedDelta: 'Read foreign tenant export record using sealed capabilities',
        },
      ],
      causalEdges: [
        { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: capVault.handle },
      ],
      terminalImpact: {
        terminalHopId: 'hop_2',
        terminalExchangeId: termEx.exchangeId,
        summary: 'Foreign tenant export record read across tenant boundary via sealed token',
        preChainControlExchangeIds: [ctrlEx.exchangeId],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    })

    assert.equal(verifyRes.confirmed, true, `expected confirmed=true, got reason=${verifyRes.reason}`)
    const claim = verifyRes.claim as Extract<VerifyClaim, { kind: 'composite_receipt' }>
    assert.ok(claim && claim.kind === 'composite_receipt')
    assert.equal(claim.chainId.includes(SEALED_ORDER_ID), false, 'returned claim.chainId must scrub sealed value')
    assert.equal((claim.route ?? '').includes(SEALED_ORDER_ID), false, 'returned claim.route must scrub sealed value')

    assert.ok(claim.verificationId, 'claim.verificationId must be present')
    const hostRec = server.transcript.getCompositeVerification(claim.verificationId)
    assert.ok(hostRec, 'host composite verification record must exist')
    assert.equal(hostRec.chainId, claim.chainId, 'host record chainId must equal returned claim chainId')
    assert.equal(hostRec.route, claim.route ?? null, 'host record route must equal returned claim route')
    assert.equal(JSON.stringify(hostRec).includes(SEALED_ORDER_ID), false, 'host record must not leak raw sealed value')
    assert.equal(JSON.stringify(verifyRes).includes(SEALED_ORDER_ID), false, 'RPC response must not leak raw sealed value')

    const claimCheck = evaluateClaim(server.transcript, claim, {})
    assert.equal(claimCheck.passed, true, `evaluateClaim failed: ${claimCheck.detail}`)

    // Also test persona secret embedded in chainId
    const personaVerify = await ctx.prove_composite({
      chainId: `chain-persona-${MEMBER_A_BEARER}`,
      terminalVulnClass: 'dual_tenant_abac',
      hops: [
        {
          hopId: 'hop_1',
          surface: 'http',
          target: { origin, method: 'GET', pathAndQuery: '/v1/camel-secrets' },
          exchangeIds: [secretEx.exchangeId],
          producedCapabilities: [capVault.handle],
          claimedDelta: 'Issued vault token capability',
        },
        {
          hopId: 'hop_2',
          surface: 'storage',
          target: { origin, method: 'GET', pathAndQuery: `/v1/orders/${SEALED_ORDER_ID}/export` },
          exchangeIds: [termEx.exchangeId],
          consumedCapabilities: [capVault.handle],
          claimedDelta: 'Read foreign tenant export record using sealed vault token',
        },
      ],
      causalEdges: [
        { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: capVault.handle },
      ],
      terminalImpact: {
        terminalHopId: 'hop_2',
        terminalExchangeId: termEx.exchangeId,
        summary: 'Foreign tenant export record read across tenant boundary via sealed token',
        preChainControlExchangeIds: [ctrlEx.exchangeId],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    })
    assert.equal(personaVerify.confirmed, true, `persona secret chainId verify failed: ${personaVerify.reason}`)
    const personaClaim = personaVerify.claim as Extract<VerifyClaim, { kind: 'composite_receipt' }>
    assert.equal(personaClaim.chainId.includes(MEMBER_A_BEARER), false, 'persona secret must be scrubbed from chainId')
    assert.equal(evaluateClaim(server.transcript, personaClaim, {}).passed, true, 'evaluateClaim must pass when chainId embeds persona secret')
  })

  // ============================================================================
  // 2. Bug 2: Default cross_surface_pivot dispatch with async_pivot & state_transition
  // ============================================================================

  const ORACLE_SIGNING_KEY = 'fix-rpc-e2e-composite-signing-key-0123456789'

  function makeStep(overrides: Partial<ImpactStep> & { id: string }): ImpactStep {
    return {
      arm: 'probe',
      method: 'POST',
      route: '/v1/step',
      pathAndQuery: '/v1/step',
      status: 200,
      actor: { handle: 'member_a', role: 'member', tenant: 'org_a', auth: 'bearer', sameSite: 'lax' },
      body: JSON.stringify({ ok: true, tenant: 'org_b', data: 'cross-tenant-record' }),
      json: { ok: true, tenant: 'org_b', data: 'cross-tenant-record' },
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      durationMs: 4,
      ...overrides,
    }
  }

  function makeSignedTranscript(entries: HostTranscriptEntry[], asyncPollRecords?: HostSignedTranscript['asyncPollRecords']): HostSignedTranscript {
    return {
      entries: entries.map(e => ({ ...e, hostSignature: signHostRecord(e, ORACLE_SIGNING_KEY) })),
      ...(asyncPollRecords ? { asyncPollRecords: asyncPollRecords.map(p => ({ ...p, hostSignature: signHostRecord(p, ORACLE_SIGNING_KEY) })) } : {}),
    }
  }

  test('Bug 2a: default cross_surface_pivot dispatch succeeds for 4-hop chain with async_pivot_binding without explicit oracleInput', () => {
    const corrId = 'job_pivot_7741'
    const capSign = 'cap:hop_1:sign_key'
    const capDl = 'cap:hop_3:dl_tok'
    const dlDigest = sha256Hex('dl-artifact-7741')

    const exCtrl: HostTranscriptEntry = {
      exchangeId: 'gx-ctrl-term',
      timestampMs: 900,
      actorPersona: 'member_a',
      cleanSession: true,
      step: makeStep({
        id: 'gx-ctrl-term', arm: 'control', method: 'GET', route: '/v1/storage/export', pathAndQuery: '/v1/storage/export',
        status: 403, body: '{"error":"forbidden"}', json: { error: 'forbidden' },
      }),
    }
    const ex1: HostTranscriptEntry = {
      exchangeId: 'gx-hop-1',
      timestampMs: 1000,
      actorPersona: 'member_a',
      emittedCapabilities: [capSign],
      step: makeStep({
        id: 'gx-hop-1', method: 'GET', route: '/v1/keys', pathAndQuery: '/v1/keys',
        body: '{"key":"[redacted]"}', json: { key: '[redacted]' },
      }),
    }
    const ex2: HostTranscriptEntry = {
      exchangeId: 'gx-hop-2',
      timestampMs: 1100,
      actorPersona: 'member_a',
      correlationIds: [corrId],
      cryptoAttestations: [{ derivedFromCapabilityId: capSign, alg: 'HS256', artifactDigest: sha256Hex('sig-2'), timestampMs: 1100 }],
      step: makeStep({
        id: 'gx-hop-2', method: 'POST', route: '/v1/webhooks/dispatch', pathAndQuery: '/v1/webhooks/dispatch',
        status: 202, body: JSON.stringify({ accepted: true, jobId: corrId }), json: { accepted: true, jobId: corrId },
      }),
    }
    const ex3: HostTranscriptEntry = {
      exchangeId: 'gx-hop-3',
      timestampMs: 1300,
      actorPersona: 'member_a',
      correlationIds: [corrId],
      emittedCapabilities: [capDl],
      observedResponseDigests: [dlDigest],
      step: makeStep({
        id: 'gx-hop-3', method: 'GET', route: `/v1/jobs/${corrId}`, pathAndQuery: `/v1/jobs/${corrId}`,
        status: 200, body: JSON.stringify({ status: 'ready', jobId: corrId, downloadToken: '[redacted]' }),
        json: { status: 'ready', jobId: corrId, downloadToken: '[redacted]' },
      }),
    }
    const ex4: HostTranscriptEntry = {
      exchangeId: 'gx-hop-4',
      timestampMs: 1400,
      actorPersona: 'member_a',
      consumedCapabilities: [capDl],
      step: makeStep({
        id: 'gx-hop-4', method: 'GET', route: '/v1/storage/export', pathAndQuery: '/v1/storage/export',
        status: 200, body: JSON.stringify({ tenant: 'org_b', records: [{ id: 'rec-1', secret: 'victim-row' }] }),
        json: { tenant: 'org_b', records: [{ id: 'rec-1', secret: 'victim-row' }] },
      }),
    }

    const transcript = makeSignedTranscript([exCtrl, ex1, ex2, ex3, ex4], [{
      id: 'poll-1',
      triggerExchangeId: 'gx-hop-2',
      tTriggerMs: 1100,
      tObservedMs: 1300,
      converged: true,
      correlationIds: [corrId],
      emittedCapabilities: [capDl],
    }])

    const receipt: CompositeProofReceipt = {
      chainId: 'chain-cross-surface-async',
      terminalVulnClass: 'cross_surface_pivot',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin, method: 'GET', pathAndQuery: '/v1/keys' }, exchangeIds: ['gx-hop-1'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [capSign], consumedCapabilities: [], claimedDelta: 'Obtained signing key' },
        { hopId: 'hop_2', surface: 'webhook', target: { origin, method: 'POST', pathAndQuery: '/v1/webhooks/dispatch' }, exchangeIds: ['gx-hop-2'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [], consumedCapabilities: [], claimedDelta: 'Triggered signed webhook job' },
        { hopId: 'hop_3', surface: 'async_job', target: { origin, method: 'GET', pathAndQuery: `/v1/jobs/${corrId}` }, exchangeIds: ['gx-hop-3'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [capDl], consumedCapabilities: [], claimedDelta: 'Polled async job completion' },
        { hopId: 'hop_4', surface: 'storage', target: { origin, method: 'GET', pathAndQuery: '/v1/storage/export' }, exchangeIds: ['gx-hop-4'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [], consumedCapabilities: [capDl], claimedDelta: 'Exfiltrated foreign tenant storage export' },
      ],
      causalEdges: [
        { kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: capSign, alg: 'HS256' },
        { kind: 'async_pivot_binding', fromHopId: 'hop_2', toHopId: 'hop_3', correlationId: corrId, channel: 'poll_convergence', pollRecordId: 'poll-1' },
        { kind: 'value_binding', fromHopId: 'hop_3', toHopId: 'hop_4', capabilityHandle: capDl },
      ],
      terminalImpact: {
        terminalHopId: 'hop_4',
        terminalExchangeId: 'gx-hop-4',
        claimedImpact: 'Cross-surface async pivot exposed foreign tenant storage export records',
        summary: 'Cross-surface async pivot exposed foreign tenant storage export records',
        preChainControlExchangeIds: ['gx-ctrl-term'],
        postChainReadbackExchangeIds: [],
        // Deliberately omit oracleInput to exercise dispatchDefaultV8Oracle!
      },
      replayMode: 'fresh_clean_replay',
    }

    const verdict = verifyCompositeReceipt(receipt, transcript, { signingKey: ORACLE_SIGNING_KEY })
    assert.equal(verdict.confirmed, true, `expected default cross_surface_pivot dispatch to pass, got: ${verdict.reason}`)
    assert.equal(verdict.terminalOracleFamily, 'cross_surface_pivot')
  })

  test('Bug 2b: default cross_surface_pivot dispatch rejects label-only same-origin state_transition_binding chain without explicit oracleInput', () => {
    const entityId = 'ent_pivot_505'
    const exAbl: HostTranscriptEntry = {
      exchangeId: 'gx-abl-ctrl',
      timestampMs: 900,
      actorPersona: 'member_a',
      cleanSession: true,
      replayAttempt: 'ablation_control',
      entityId,
      step: makeStep({
        id: 'gx-abl-ctrl', arm: 'control', method: 'GET', route: `/v1/storage/${entityId}`, pathAndQuery: `/v1/storage/${entityId}`,
        status: 403, body: '{"error":"forbidden"}', json: { error: 'forbidden' },
      }),
    }
    const ex1: HostTranscriptEntry = {
      exchangeId: 'gx-st-1',
      timestampMs: 1000,
      actorPersona: 'member_a',
      entityId,
      step: makeStep({
        id: 'gx-st-1', method: 'POST', route: `/v1/acl/${entityId}`, pathAndQuery: `/v1/acl/${entityId}`,
        status: 200, body: JSON.stringify({ updated: true, entityId }), json: { updated: true, entityId },
      }),
    }
    const ex2: HostTranscriptEntry = {
      exchangeId: 'gx-st-2',
      timestampMs: 1200,
      actorPersona: 'member_a',
      entityId,
      step: makeStep({
        id: 'gx-st-2', method: 'GET', route: `/v1/storage/${entityId}`, pathAndQuery: `/v1/storage/${entityId}`,
        status: 200, body: JSON.stringify({ tenant: 'org_b', entityId, content: 'cross-tenant-blob' }),
        json: { tenant: 'org_b', entityId, content: 'cross-tenant-blob' },
      }),
    }

    const transcript = makeSignedTranscript([exAbl, ex1, ex2])
    const receipt: CompositeProofReceipt = {
      chainId: 'chain-cross-surface-state',
      terminalVulnClass: 'cross_surface_pivot',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin, method: 'POST', pathAndQuery: `/v1/acl/${entityId}` }, exchangeIds: ['gx-st-1'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [], consumedCapabilities: [], entityId, claimedDelta: 'Mutated ACL state for entity' },
        { hopId: 'hop_2', surface: 'storage', target: { origin, method: 'GET', pathAndQuery: `/v1/storage/${entityId}` }, exchangeIds: ['gx-st-2'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [], consumedCapabilities: [], entityId, claimedDelta: 'Read foreign tenant storage blob after ACL mutation' },
      ],
      causalEdges: [
        { kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId, ablationExchangeIds: ['gx-abl-ctrl'] },
      ],
      terminalImpact: {
        terminalHopId: 'hop_2',
        terminalExchangeId: 'gx-st-2',
        claimedImpact: 'Cross-surface state transition exposed foreign tenant storage entity',
        summary: 'Cross-surface state transition exposed foreign tenant storage entity',
        preChainControlExchangeIds: ['gx-abl-ctrl'],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }

    const verdict = verifyCompositeReceipt(receipt, transcript, { signingKey: ORACLE_SIGNING_KEY })
    // R3-05 review (Verdict-flip): both hops are plain same-origin HTTP; the `storage` label is worker-declared with
    // no host-evidenced distinct surface, so the cross_surface_pivot DAG alias must fail closed.
    assert.equal(verdict.confirmed, false, `expected label-only cross_surface_pivot to fail closed, got: ${verdict.reason}`)
    assert.match(verdict.reason, /single_host_surface_not_cross_surface_pivot/)
  })

  // ============================================================================
  // 3. Bug 3: redact.ts camelCase secret JSON keys + signingKey + benign exclusions
  // ============================================================================

  test('Bug 3: redact(), redactJsonValue(), scanSecrets(), and live broker scrub camelCase secret keys while preserving valid JSON and benign fields', async (t) => {
    const sampleObj = {
      vaultToken: VAULT_TOKEN,
      downloadToken: DOWNLOAD_TOKEN,
      signingKey: SIGNING_KEY,
      webhookSigningKey: 'wsk_live_9876543210',
      signing_key: 'sk_snake_1234567890',
      accessToken: ACCESS_TOKEN,
      refreshToken: 'ref_tok_11223344',
      privateKey: 'pk_raw_99887766',
      apiKey: 'ak_raw_55443322',
      userPassword: 'pw_raw_112233',
      adminPasswd: 'pwd_raw_445566',
      hmacSecret: 'hmac_raw_778899',
      sessionId: 'sid_raw_001122',
      // Benign fields that MUST remain intact:
      tokenType: 'Bearer',
      token_type: 'Bearer',
      tokenCount: 5,
      token_count: 5,
      secretCount: 2,
      maxTokens: 4096,
      secretary: 'alice',
      csrf: 'public-csrf-marker',
      nullableToken: null,
      nested: { token: { type: 'string' } },
      note: 'diagnostic with accessToken=inline_leak_42 inside json string',
    }

    const redactedStr = redact(JSON.stringify(sampleObj))
    const parsed = JSON.parse(redactedStr) as Record<string, unknown>

    for (const key of [
      'vaultToken', 'downloadToken', 'signingKey', 'webhookSigningKey', 'signing_key',
      'accessToken', 'refreshToken', 'privateKey', 'apiKey', 'userPassword', 'adminPasswd', 'hmacSecret', 'sessionId',
    ]) {
      assert.equal(parsed[key], '[redacted]', `expected JSON key "${key}" to be redacted`)
    }
    assert.equal(redactedStr.includes(VAULT_TOKEN), false)
    assert.equal(redactedStr.includes(DOWNLOAD_TOKEN), false)
    assert.equal(redactedStr.includes(SIGNING_KEY), false)
    assert.equal(redactedStr.includes(ACCESS_TOKEN), false)
    assert.equal(redactedStr.includes('inline_leak_42'), false)

    // Benign fields preserved
    assert.equal(parsed.tokenType, 'Bearer')
    assert.equal(parsed.token_type, 'Bearer')
    assert.equal(parsed.tokenCount, 5)
    assert.equal(parsed.token_count, 5)
    assert.equal(parsed.secretCount, 2)
    assert.equal(parsed.maxTokens, 4096)
    assert.equal(parsed.secretary, 'alice')
    assert.equal(parsed.csrf, 'public-csrf-marker')
    assert.equal(parsed.nullableToken, null)
    assert.deepEqual(parsed.nested, { token: { type: 'string' } })

    // Plain-text forms
    const plain = redact('vaultToken=vt_plain_99 signingKey="sk_plain_88" tokenType=opaque tokenCount=5 secretCount=1 maxTokens=4096 secretary=keep_public csrf=ok')
    assert.equal(plain.includes('vt_plain_99'), false)
    assert.equal(plain.includes('sk_plain_88'), false)
    assert.ok(plain.includes('tokenType=opaque'))
    assert.ok(plain.includes('tokenCount=5'))
    assert.ok(plain.includes('secretCount=1'))
    assert.ok(plain.includes('maxTokens=4096'))
    assert.ok(plain.includes('secretary=keep_public'))
    assert.ok(plain.includes('csrf=ok'))

    // redactJsonValue & redactZdrJsonValue parity
    const rjv = redactJsonValue({ vaultToken: VAULT_TOKEN, signingKey: SIGNING_KEY, tokenType: 'Bearer', maxTokens: 4096, csrf: 'ok' })
    assert.equal(rjv.vaultToken, '[redacted]')
    assert.equal(rjv.signingKey, '[redacted]')
    assert.equal(rjv.tokenType, 'Bearer')
    assert.equal(rjv.maxTokens, 4096)
    assert.equal(rjv.csrf, 'ok')

    const rzdr = redactZdrJsonValue({ downloadToken: DOWNLOAD_TOKEN, signingKey: SIGNING_KEY, tokenCount: 7 })
    assert.equal(rzdr.downloadToken, '[redacted]')
    assert.equal(rzdr.signingKey, '[redacted]')
    assert.equal(rzdr.tokenCount, 7)

    // scanSecrets fingerprints camelCase secret values without leaking raw bytes
    const matches = scanSecrets(JSON.stringify({ vaultToken: VAULT_TOKEN, signingKey: SIGNING_KEY }))
    assert.ok(matches.some(m => m.kind === 'key_value' && m.sha256Prefix === sha256Prefix(VAULT_TOKEN)))
    assert.ok(matches.some(m => m.kind === 'key_value' && m.sha256Prefix === sha256Prefix(SIGNING_KEY)))
    assert.equal(JSON.stringify(matches).includes(VAULT_TOKEN), false)
    assert.equal(JSON.stringify(matches).includes(SIGNING_KEY), false)

    // Live broker + VerifyRpcServer: worker sees redacted JSON, while seal_capability extracts the real raw secret
    const { ctx } = await startRpc(t)
    const ex = await ctx.http_send('/v1/camel-secrets', { method: 'GET', as: 'member_a' })
    assert.equal(ex.status, 200)
    const bodyJson = ex.json as Record<string, unknown>
    assert.equal(bodyJson.vaultToken, '[redacted]')
    assert.equal(bodyJson.downloadToken, '[redacted]')
    assert.equal(bodyJson.signingKey, '[redacted]')
    assert.equal(bodyJson.accessToken, '[redacted]')
    assert.equal(bodyJson.tokenType, 'Bearer')
    assert.equal(bodyJson.tokenCount, 4)
    assert.equal(bodyJson.secretCount, 2)
    assert.equal(bodyJson.maxTokens, 4096)
    assert.equal(bodyJson.csrf, 'public-csrf-marker')
    assert.equal(bodyJson.nullableToken, null)
    assert.deepEqual(bodyJson.nested, { token: { type: 'string' } })
    assert.equal(ex.body.includes(VAULT_TOKEN), false)
    assert.equal(ex.body.includes(SIGNING_KEY), false)

    const capSigning = await ctx.seal_capability({ exchange: ex, hopReceiptId: 'h1', slot: 'sign_key', jsonPath: '$.signingKey', kind: 'hmac_key' })
    const sig = await ctx.hmac_sign({ secretHandle: capSigning.handle, payload: 'hello-world', alg: 'sha256', encoding: 'hex' })
    // Current custody contract (R2-C-4): a signature derived from a sealed key is returned only as an opaque
    // `cap:hop_<id>:hmac_*` handle; the raw derived signature never reaches the worker. The host substitutes it
    // on the wire, so the fixture accepting it proves seal_capability extracted the real raw signing key.
    const expectedSig = createHmac('sha256', SIGNING_KEY).update('hello-world').digest('hex')
    assert.ok(sig.signature.startsWith('cap:hop_h1:hmac_'), sig.signature)
    assert.equal(JSON.stringify(sig).includes(expectedSig), false, 'raw derived signature never returned to the worker')
    const signed = await ctx.http_send('/v1/signed-ping', { method: 'GET', as: 'member_a', headers: { 'x-signature': sig.signature } })
    assert.equal(signed.status, 200, 'host must resolve the derived signature handle to the real HMAC on the wire')
  })

  // ============================================================================
  // 4. LOC Ceilings & Zero Benchmark Contamination
  // ============================================================================

  test('LOC ceilings and zero benchmark contamination hold', () => {
    const loc = (rel: string) => readFileSync(join(REPO_ROOT, rel), 'utf8').trimEnd().split('\n').length
    assert.ok(loc('src/server/verify/rpc/verify-rpc.ts') <= 2300, `verify-rpc.ts LOC=${loc('src/server/verify/rpc/verify-rpc.ts')} > 2300`)
    assert.ok(loc('src/server/composite-receipt.ts') <= 1650, `composite-receipt.ts LOC=${loc('src/server/composite-receipt.ts')} > 1650`)
    // Real-repo v8 contamination scan: asserted once in tests/suite-v8-composite-dag-and-wiring.test.ts (v8-contamination block) and by scripts/check-v8-contamination.ts (worker-gate + CI).
  })
})

describe('v8-m2-sdk-rpc', async () => {
  /**
   * Stream B (v8 M2 SDK & RPC Ergonomics) behavioral regression tests.
   *
   * Covers:
   *  1. `causalEdges[].kind` alias normalization (`type`, `bindingKind`, `binding`, shorthand literals)
   *     plus actionable invalid-kind error listing all 4 valid literals.
   *  2. `ChainBuilder.build()` routing control-only hops into `preChainControlExchangeIds` instead of
   *     leaving orphaned control nodes in `hops[]`.
   *  3. Differentiated, zero-secret-leakage `capability.seal` failure diagnostics via `ctx.seal_capability`
   *     while preserving the host `VerifyRpcServer` C-3 constant-error security invariant.
   *  4. Unmistakable single-script Mode-A wording in `verify-runner.ts` (`checkpoint_only` hint).
   */

  const HIDDEN_SECRET = 'sec_hidden_vault_only_99441122'
  const SECRET_HTML_BODY = 'sec_html_raw_body_leak_88332211'
  const SECRET_OBJ_VAL = 'sec_obj_nested_val_77221100'
  const SECRET_ARR_VAL = 'sec_arr_nested_val_66110099'
  const SECRET_LOC_VAL = 'sec_loc_query_val_55009988'
  const VALID_MINT_TOK = 'mint_opaque_tok_alpha_11223344'
  const VALID_SIGN_KEY = 'hmac_signing_key_beta_44332211'

  function makeGrant(origin: string, port: number, secrets: Array<{ value: string; placeholder: string }> = []): Grant {
    const memberA: ResolvedPersona = {
      id: 'member_a',
      handle: 'member_a',
      roleLabel: 'member (tenant-a)',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: 'member-a-session-token-998877',
      canaryMarkers: [],
      session: { headerType: 'bearer', value: 'member-a-session-token-998877', adapterUsed: 'static' },
    }
    return {
      origin,
      canRead: o => { try { return new URL(o).origin === origin } catch { return o === origin } },
      audit: () => undefined,
      allowLocalLab: true,
      allowedPorts: [port],
      tier: 3,
      isStateChangeApproved: () => true,
      personas: new Map([['member_a', memberA]]),
      secrets,
    }
  }

  async function startFixture(t: TestContext, runId: string): Promise<{ origin: string; server: VerifyRpcServer; ctx: VerifyContext }> {
    resetRunCustodyBudgets(runId)
    t.after(() => resetRunCustodyBudgets(runId))

    const jobs = new Map<string, { status: string; tenant: string }>()
    const httpServer = createServer((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1')
      const auth = String(req.headers.authorization ?? '')

      if (u.pathname === '/api/non-json') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end(`<html><body>Login failed: ${SECRET_HTML_BODY}</body></html>`)
        return
      }
      if (u.pathname === '/api/seal-cases') {
        res.writeHead(200, {
          'content-type': 'application/json',
          'x-short-hdr': 'ab',
          'x-valid-hdr': 'hdr_valid_opaque_token_998877',
        })
        res.end(JSON.stringify({
          nested: { token: SECRET_OBJ_VAL, id: 'obj-1' },
          items: [{ secret: SECRET_ARR_VAL, code: 'c1' }],
          shortVal: 'ab',
          repVal: 'aaaaaaaaaaaa',
          hidden: HIDDEN_SECRET,
          realTok: VALID_MINT_TOK,
        }))
        return
      }
      if (u.pathname === '/api/no-location') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true }))
        return
      }
      if (u.pathname === '/api/redirect-params') {
        res.writeHead(302, {
          'content-type': 'text/plain',
          location: `/cb?state=abc123&nonce=${SECRET_LOC_VAL}#short=xy`,
        })
        res.end('redirecting')
        return
      }
      if (u.pathname === '/api/set-cookie-case') {
        res.writeHead(200, {
          'content-type': 'application/json',
          'set-cookie': 'short_ck=xy; Path=/; HttpOnly',
        })
        res.end(JSON.stringify({ ok: true }))
        return
      }
      if (u.pathname === '/api/v1/mint' && req.method === 'POST') {
        jobs.set('job-9001', { status: 'ready', tenant: 'tenant-b' })
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ token: VALID_MINT_TOK, signingKey: VALID_SIGN_KEY, jobId: 'job-9001' }))
        return
      }
      if (u.pathname === '/api/v1/export') {
        if (auth === `Bearer ${VALID_MINT_TOK}`) {
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ tenant: 'tenant-b', records: [{ id: 'rec-b-1', email: 'victim@tenant-b.test' }] }))
          return
        }
        res.writeHead(403, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: 'forbidden' }))
        return
      }
      res.writeHead(404, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'not_found' }))
    }).listen(0, '127.0.0.1')
    t.after(() => new Promise<void>(resolve => httpServer.close(() => resolve())))
    await once(httpServer, 'listening')
    const port = (httpServer.address() as AddressInfo).port
    const origin = `http://127.0.0.1:${port}`

    const server = new VerifyRpcServer({
      broker: new RequestBroker(),
      grant: makeGrant(origin, port, [{ value: HIDDEN_SECRET, placeholder: '[redacted:hidden]' }]),
      runId,
      assignmentId: `asg-${runId}`,
      targetOrigins: [origin],
      maxSealsPerExchange: 40,
    })
    await server.start()
    t.after(() => server.close())

    const env = withEnv({
      [VERIFY_RPC_SOCKET_ENV]: server.socketPath,
      [VERIFY_RPC_TOKEN_ENV]: join(server.hostDir, 'token'),
      [VERIFY_RPC_CONTEXT_ENV]: join(server.hostDir, 'context.json'),
      [VERIFY_NONCE_ENV]: server.nonce,
    })
    t.after(() => env[Symbol.dispose]())

    return { origin, server, ctx: new VerifyContext() }
  }

  test('causalEdges[].kind normalizes aliases (type/bindingKind/binding/shorthands) and fails with all 4 valid kinds on unknown', async t => {
    const { ctx } = await startFixture(t, 'run-sdk-rpc-edge-aliases')

    const ctrl = await ctx.http_send('/api/v1/export', { as: 'member_a', role: 'control' })
    assert.equal(ctrl.status, 403)
    const mint = await ctx.http_send('/api/v1/mint', { method: 'POST', as: 'member_a', role: 'probe' })
    assert.equal(mint.status, 200)
    const cap = await ctx.seal_capability({ exchange: mint, hopReceiptId: 'h1', slot: 'tok', jsonPath: '$.token', kind: 'bearer_token' })
    const exp = await ctx.http_send('/api/v1/export', { as: 'member_a', role: 'probe', capability: { handle: cap.handle, target: 'bearer' } })
    assert.equal(exp.status, 200)

    // 1) Alias `type: 'value'` + `edges` + top-level `controlExchanges` normalizes & confirms live
    const confirmed = await ctx.prove_composite({
      chainId: 'chain-alias-value',
      terminalVulnClass: 'cross_tenant_read',
      hops: [
        { hopId: 'hop_1', target: 'POST /api/v1/mint', exchangeIds: [mint.exchangeId], claimedDelta: 'Minted token.', producedCapabilities: [cap.handle] },
        { hopId: 'hop_2', target: 'GET /api/v1/export', exchangeIds: [exp.exchangeId], claimedDelta: 'Read foreign tenant export.', consumedCapabilities: [cap.handle] },
      ],
      edges: [{ type: 'value', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap.handle }],
      controlExchanges: [ctrl],
      terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Cross-tenant read via aliased edge kind.', terminalExchangeId: exp.exchangeId },
    } as never)
    assert.equal(confirmed.confirmed, true, `Expected aliased value edge to confirm: ${JSON.stringify(confirmed)}`)

    // 2) ChainBuilder.edge() normalizes all 4 alias families cleanly and validates against compositeProofReceiptSchema
    const c = ctx.chain('chain-edge-norm', 'cross_tenant_read')
    c.recordHop({ hopId: 'h1', target: 'POST /api/v1/mint', exchangeIds: [mint.exchangeId], claimedDelta: 'h1', producedCapabilities: [cap.handle] })
    c.recordHop({ hopId: 'h2', target: 'GET /api/v1/export', exchangeIds: [exp.exchangeId], claimedDelta: 'h2', consumedCapabilities: [cap.handle] })
    c.recordHop({ hopId: 'h3', target: 'GET /api/v1/export', exchangeIds: [exp.exchangeId], claimedDelta: 'h3' })
    c.recordHop({ hopId: 'h4', target: 'GET /api/v1/export', exchangeIds: [exp.exchangeId], claimedDelta: 'h4' })
    c.edge({ bindingKind: 'state_transition', fromHopId: 'h1', toHopId: 'h2', entityId: 'job-9001', ablationExchange: ctrl } as never)
    c.edge({ binding: 'hmac_sign', fromHopId: 'h2', toHopId: 'h3', sourceCapabilityId: cap.handle } as never)
    c.edge({ type: 'await_async', fromHopId: 'h3', toHopId: 'h4', correlationId: 'job-9001', channel: 'poll_convergence' } as never)
    const built = c.build({ control: ctrl })
    const parsed = compositeProofReceiptSchema.safeParse(built)
    assert.equal(parsed.success, true, `Normalized ChainBuilder receipt must pass schema: ${JSON.stringify(parsed)}`)
    const kinds = (built.causalEdges ?? []).map(e => e.kind)
    assert.ok(kinds.includes('state_transition_binding'))
    assert.ok(kinds.includes('derived_crypto_binding'))
    assert.ok(kinds.includes('async_pivot_binding'))

    // 3) Aliased state_transition_binding still enforces explicit entityId + ablationExchangeIds
    assert.throws(
      () => c.edge({ type: 'state_transition', fromHopId: 'h1', toHopId: 'h2', entityId: 'job-9001' } as never),
      /ablationExchangeIds/i,
    )

    // 4) Unknown kind fails with actionable error listing all 4 canonical literals
    await assert.rejects(
      () => ctx.prove_composite({
        chainId: 'chain-bad-kind',
        terminalVulnClass: 'cross_tenant_read',
        hops: [
          { hopId: 'hop_1', target: 'POST /api/v1/mint', exchangeIds: [mint.exchangeId], claimedDelta: 'h1' },
          { hopId: 'hop_2', target: 'GET /api/v1/export', exchangeIds: [exp.exchangeId], claimedDelta: 'h2' },
        ],
        causalEdges: [{ kind: 'custom_unknown_edge', fromHopId: 'hop_1', toHopId: 'hop_2' } as never],
        terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'test' },
      }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /value_binding/)
        assert.match(msg, /derived_crypto_binding/)
        assert.match(msg, /state_transition_binding/)
        assert.match(msg, /async_pivot_binding/)
        return true
      },
    )
  })

  test('ChainBuilder.build() promotes unlinked control-only hops into preChainControlExchangeIds instead of orphaned hops[]', async t => {
    const { ctx } = await startFixture(t, 'run-sdk-rpc-control-hop')
    const chain = ctx.chain('chain-ctrl-promote', 'cross_tenant_read')

    // Worker accidentally wraps a role:'control' exchange inside chain.hop(...)
    const ctrl1 = await chain.hop('ctrl_implicit', () => ctx.http_send('/api/v1/export', { as: 'member_a', role: 'control' }))
    assert.equal(ctrl1.status, 403)

    // Worker explicitly passes role:'control' on hop metadata
    const ctrl2 = await chain.hop('ctrl_explicit', { role: 'control' }, () => ctx.http_send('/api/v1/export', { as: 'member_a' }))
    assert.equal(ctrl2.status, 403)

    // Normal setup + probe hops
    const cap = await chain.hop('hop_1', { claimedDelta: 'Minted bearer token.' }, async () => {
      const r = await ctx.http_send('/api/v1/mint', { method: 'POST', as: 'member_a', role: 'setup' })
      return ctx.seal_capability({ exchange: r, hopReceiptId: 'hop_1', slot: 'tok', jsonPath: '$.token', kind: 'bearer_token' })
    })
    const finalEx = await chain.hop('hop_2', { claimedDelta: 'Exported foreign tenant data.' }, () =>
      ctx.http_send('/api/v1/export', { as: 'member_a', role: 'probe', capability: { handle: cap.handle, target: 'bearer' } }),
    )
    assert.equal(finalEx.status, 200)

    const receipt = chain.build({ claimedImpact: 'Control hops promoted cleanly without orphaned DAG nodes.' })
    assert.deepEqual(receipt.hops.map(h => h.hopId), ['hop_1', 'hop_2'], 'control-only hops must not appear as orphaned nodes in hops[]')
    assert.ok(receipt.terminalImpact.preChainControlExchangeIds?.includes(ctrl1.exchangeId))
    assert.ok(receipt.terminalImpact.preChainControlExchangeIds?.includes(ctrl2.exchangeId))

    const proved = await chain.prove({ claimedImpact: 'Control hops promoted cleanly without orphaned DAG nodes.' })
    assert.equal(proved.confirmed, true, `Expected chain with promoted control hops to confirm: ${JSON.stringify(proved)}`)
  })

  test('ctx.seal_capability differentiates all 5 failure modes with ZERO raw secret leakage while host RPC preserves C-3', async t => {
    const { server, ctx } = await startFixture(t, 'run-sdk-rpc-seal-diag')

    const nonJson = await ctx.http_send('/api/non-json', { as: 'member_a' })
    const sealCases = await ctx.http_send('/api/seal-cases', { as: 'member_a' })
    const noLoc = await ctx.http_send('/api/no-location', { as: 'member_a' })
    const redir = await ctx.http_send('/api/redirect-params', { as: 'member_a', followRedirects: false })
    const setCk = await ctx.http_send('/api/set-cookie-case', { as: 'member_a' })

    const assertNoSecrets = (msg: string) => {
      for (const secret of [HIDDEN_SECRET, SECRET_HTML_BODY, SECRET_OBJ_VAL, SECRET_ARR_VAL, SECRET_LOC_VAL, VALID_MINT_TOK]) {
        assert.equal(msg.includes(secret), false, `Diagnostic leaked secret material: ${msg}`)
      }
    }

    // 1) Non-JSON response body when jsonPath requested -> HTTP status + content-type, zero raw body
    await assert.rejects(
      () => ctx.seal_capability({ exchange: nonJson, slot: 's1', jsonPath: '$.token' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /non-JSON/i)
        assert.match(msg, /HTTP 200/)
        assert.match(msg, /text\/html/i)
        assert.equal(msg.includes('<html>'), false, 'must not leak raw HTML body')
        assertNoSecrets(msg)
        return true
      },
    )

    // 2a) Value at jsonPath is an object -> type + subkeys, zero values
    await assert.rejects(
      () => ctx.seal_capability({ exchange: sealCases, slot: 's2', jsonPath: '$.nested' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /resolved to object/i)
        assert.match(msg, /subkeys=\[token, id\]/)
        assertNoSecrets(msg)
        return true
      },
    )

    // 2b) Value at jsonPath is an array -> type + length + [0] subkeys, zero values
    await assert.rejects(
      () => ctx.seal_capability({ exchange: sealCases, slot: 's3', jsonPath: '$.items' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /resolved to array/i)
        assert.match(msg, /length=1/)
        assert.match(msg, /\[0\] subkeys=\[secret, code\]/)
        assertNoSecrets(msg)
        return true
      },
    )

    // 3a) locationQuery requested when Location header is absent -> followRedirects: false hint
    await assert.rejects(
      () => ctx.seal_capability({ exchange: noLoc, slot: 's4', locationQuery: 'code' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /no Location header/i)
        assert.match(msg, /followRedirects:\s*false/)
        assertNoSecrets(msg)
        return true
      },
    )

    // 3b) locationQuery requested when Location header is present but param missing -> param names only, zero values
    await assert.rejects(
      () => ctx.seal_capability({ exchange: redir, slot: 's5', locationQuery: 'code' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /available params=\[state, nonce, short\]/)
        assertNoSecrets(msg)
        return true
      },
    )

    // 4) Value found at selector but failed min-length / entropy validation -> NEVER echo value
    await assert.rejects(
      () => ctx.seal_capability({ exchange: sealCases, slot: 's6', jsonPath: '$.shortVal' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /too short \(<6 chars\) or low entropy/i)
        assert.equal(msg.includes('"ab"'), false)
        assertNoSecrets(msg)
        return true
      },
    )
    await assert.rejects(
      () => ctx.seal_capability({ exchange: sealCases, slot: 's7', jsonPath: '$.repVal' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /too short \(<6 chars\) or low entropy/i)
        assert.equal(msg.includes('aaaaaaaaaaaa'), false)
        assertNoSecrets(msg)
        return true
      },
    )
    await assert.rejects(
      () => ctx.seal_capability({ exchange: redir, slot: 's8', locationQuery: 'short' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /too short \(<6 chars\) or low entropy/i)
        assert.equal(msg.includes('xy'), false)
        assertNoSecrets(msg)
        return true
      },
    )
    await assert.rejects(
      () => ctx.seal_capability({ exchange: sealCases, slot: 's9', header: 'x-short-hdr' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /too short \(<6 chars\) or low entropy/i)
        assertNoSecrets(msg)
        return true
      },
    )

    // 5) value selector not found in host-visible transcript -> selector hint, NEVER echo secret
    await assert.rejects(
      () => ctx.seal_capability({ exchange: sealCases, slot: 's10', value: HIDDEN_SECRET }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /Use jsonPath \/ header \/ setCookie \/ locationQuery selector/i)
        assertNoSecrets(msg)
        return true
      },
    )

    // 6) Missing jsonPath key preserves [status=..., topKeys=[...]] hint, and missing setCookie/header report cleanly
    await assert.rejects(
      () => ctx.seal_capability({ exchange: sealCases, slot: 's11', jsonPath: '$.doesNotExist' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /\[status=200, topKeys=\[/)
        assert.match(msg, /realTok/)
        assertNoSecrets(msg)
        return true
      },
    )
    await assert.rejects(
      () => ctx.seal_capability({ exchange: sealCases, slot: 's12', setCookie: 'sid' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /no Set-Cookie header/i)
        return true
      },
    )
    await assert.rejects(
      () => ctx.seal_capability({ exchange: setCk, slot: 's13', setCookie: 'short_ck' }),
      (err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err)
        assert.match(msg, /too short \(<6 chars\) or low entropy/i)
        return true
      },
    )

    // 7) Host VerifyRpcServer C-3 invariant check: valid seal still succeeds cleanly
    const okSeal = await ctx.seal_capability({ exchange: sealCases, slot: 's_ok', jsonPath: '$.realTok' })
    assert.match(okSeal.handle, /^cap:/)
    assert.ok(server.capabilityVault.getMeta(okSeal.handle))
    assert.ok(SEAL_FIELD_NOT_FOUND_ERROR.includes('structured field not found'))
  })

  test('verify-runner checkpoint_only hint drops misleading "Checkpoint saved" and explicitly warns handles expire across scripts', async () => {
    const candidate: VerifyScriptOptions['candidate'] = {
      name: 'seal-only-hint.ts',
      runtime: 'ts',
      title: 'Seal only',
      code: 'return ctx.result({ title: "Seal only" })',
    }
    const verdict = await verifyScript({
      candidate,
      fastFailOnAttempt1: true,
      openAttempt: async ({ nonce }): Promise<VerifyAttemptSession> => {
        const transcript = new TranscriptStore(Buffer.from('hint-test-key'))
        transcript.record({
          op: 'capability',
          startedAt: Date.now(),
          durationMs: 1,
          request: { origin: 'http://127.0.0.1:9999', method: 'SEAL', pathAndQuery: '/capability/seal/tok', headers: {}, bodyBytes: 0, bodySha256: 'abc', nonce },
          artifact: { kind: 'capability', capabilityHandle: 'cap:hop_1:tok', artifactDigest: 'abc' },
        })
        return {
          nonce,
          transcript,
          async execute() {
            return { result: { sdk: 'kovo_verify.ts', nonce, title: 'Seal only', claims: [] }, stdout: '', stderr: '', exitCode: 0, durationMs: 5 }
          },
          async close() { /* noop */ },
        }
      },
    })

    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.reason, 'checkpoint_only')
    assert.equal(verdict.rejectedBy, 'checkpoint')
    assert.doesNotMatch(verdict.detail, /Checkpoint saved/i, 'must never mislead workers with "Checkpoint saved"')
    assert.match(verdict.detail, /NO cross-script state saved/i)
    assert.match(verdict.detail, /sealed handles expire when this script exits/i)
    assert.match(verdict.detail, /Hop 1->N in ONE ctx\.chain\(\.\.\.\)\.prove\(\)/)
    assert.match(verdict.detail, /ctx\.prove_composite/)
    assert.match(verdict.detail, /cap:hop_1:tok/)
    assert.ok(verdict.usageHint && !/Checkpoint saved/i.test(verdict.usageHint))
  })
})

describe('v8-offline-replay', async () => {
  const ORIGIN = 'https://app.example.test'
  const TEST_KEY = 'unit-test-signing-key-0123456789'

  function makeEntry(
    id: string,
    opts: {
      method: string
      pathAndQuery: string
      status: number
      arm: 'control' | 'probe' | 'setup'
      actorPersona: string
      actorTenant: string
      timestampMs: number
      body?: string
      json?: unknown
      requestHeaders?: Record<string, string>
      responseHeaders?: Record<string, string>
      emittedCapabilities?: string[]
      consumedCapabilities?: string[]
      observedResponseDigests?: string[]
      injectedRequestDigests?: string[]
      cleanSession?: boolean
    },
  ): HostTranscriptEntry {
    return {
      exchangeId: id,
      origin: ORIGIN,
      timestampMs: opts.timestampMs,
      actorPersona: opts.actorPersona,
      actorTenant: opts.actorTenant,
      actorPrivilege: 'member',
      cleanSession: opts.cleanSession ?? true,
      ...(opts.emittedCapabilities ? { emittedCapabilities: opts.emittedCapabilities } : {}),
      ...(opts.consumedCapabilities ? { consumedCapabilities: opts.consumedCapabilities } : {}),
      ...(opts.observedResponseDigests ? { observedResponseDigests: opts.observedResponseDigests } : {}),
      ...(opts.injectedRequestDigests ? { injectedRequestDigests: opts.injectedRequestDigests } : {}),
      step: {
        id,
        arm: opts.arm,
        actor: { handle: opts.actorPersona, role: 'member', tenant: opts.actorTenant, auth: 'bearer', sameSite: null },
        method: opts.method,
        pathAndQuery: opts.pathAndQuery,
        route: opts.pathAndQuery.split('?')[0] ?? opts.pathAndQuery,
        status: opts.status,
        ...(opts.body !== undefined ? { body: opts.body } : {}),
        ...(opts.json !== undefined ? { json: opts.json } : {}),
        ...(opts.requestHeaders ? { requestHeaders: opts.requestHeaders } : {}),
        ...(opts.responseHeaders ? { responseHeaders: opts.responseHeaders } : {}),
      },
    }
  }

  function buildValidTwoHopBundle(): { receipt: CompositeProofReceipt; transcript: HostSignedTranscript } {
    const tokenVal = 'derived_export_handle_alpha_9981'
    const tokenDigest = sha256Hex(tokenVal)
    const capHandle = 'cap:hop_1:export_token'

    const ctrl = makeEntry('ex_ctrl_1', {
      method: 'GET',
      pathAndQuery: '/api/tenants/org_b/exports/42',
      status: 403,
      arm: 'control',
      actorPersona: 'member_a',
      actorTenant: 'org_a',
      timestampMs: 1000,
      json: { error: 'forbidden' },
    })
    const hop1 = makeEntry('ex_hop1_1', {
      method: 'POST',
      pathAndQuery: '/api/exports/mint',
      status: 200,
      arm: 'setup',
      actorPersona: 'member_a',
      actorTenant: 'org_a',
      timestampMs: 2000,
      emittedCapabilities: [capHandle],
      observedResponseDigests: [tokenDigest],
      json: { exportToken: tokenVal },
    })
    const hop2 = makeEntry('ex_hop2_1', {
      method: 'GET',
      pathAndQuery: '/api/tenants/org_b/exports/42',
      status: 200,
      arm: 'probe',
      actorPersona: 'member_a',
      actorTenant: 'org_a',
      timestampMs: 3000,
      consumedCapabilities: [capHandle],
      injectedRequestDigests: [tokenDigest],
      json: { tenantId: 'org_b', invoiceTotal: 91250, privateEmail: 'billing@org-b.example' },
    })

    const receipt: CompositeProofReceipt = {
      chainId: 'chain-export-01',
      terminalVulnClass: 'idor',
      replayMode: 'fresh_clean_replay',
      hops: [
        {
          hopId: 'hop_1',
          surface: 'http',
          target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/exports/mint' },
          exchangeIds: ['ex_hop1_1'],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'Minted export capability token',
          producedCapabilities: [capHandle],
          consumedCapabilities: [],
        },
        {
          hopId: 'hop_2',
          surface: 'http',
          target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/tenants/org_b/exports/42' },
          exchangeIds: ['ex_hop2_1'],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'Retrieved foreign tenant org_b export record using minted token',
          producedCapabilities: [],
          consumedCapabilities: [capHandle],
        },
      ],
      causalEdges: [
        {
          kind: 'value_binding',
          fromHopId: 'hop_1',
          toHopId: 'hop_2',
          capabilityHandle: capHandle,
          valueDigest: tokenDigest,
          sourceExchangeId: 'ex_hop1_1',
          targetExchangeId: 'ex_hop2_1',
        },
      ],
      terminalImpact: {
        terminalHopId: 'hop_2',
        claimedImpact: 'Cross-tenant export readback for org_b',
        summary: 'Cross-tenant export readback for org_b',
        terminalExchangeId: 'ex_hop2_1',
        preChainControlExchangeIds: ['ex_ctrl_1'],
        postChainReadbackExchangeIds: [],
      },
    }

    return {
      receipt,
      transcript: { entries: [ctrl, hop1, hop2] },
    }
  }

  function buildFailingNoControlBundle(): { receipt: CompositeProofReceipt; transcript: HostSignedTranscript } {
    const valid = buildValidTwoHopBundle()
    return {
      receipt: {
        ...valid.receipt,
        chainId: 'chain-missing-ctrl-02',
        terminalImpact: {
          ...valid.receipt.terminalImpact,
          preChainControlExchangeIds: [],
        },
      },
      transcript: valid.transcript,
    }
  }

  test('replay-v8-receipts classifies flipped, regressed, still-passing, still-failing and scrubs secrets', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-replay-corpus-'))
    try {
      const valid = buildValidTwoHopBundle()
      const failing = buildFailingNoControlBundle()

      const signedEntries = (valid.transcript.entries ?? []).map(e => ({
        ...e,
        hostSignature: signHostRecord(e, TEST_KEY),
      }))

      // 1. FLIPPED FAIL -> PASS (without signingKey -> auto re-signed)
      const flippedCap: VerifyCorpusCapture = {
        schemaVersion: 1,
        app: 'demo-app',
        runId: 'run-1',
        receipt: valid.receipt,
        transcript: valid.transcript,
        verifyOptions: { attackerPersonas: ['member_a'] },
        verdict: {
          confirmed: false,
          rejectedBy: 'terminal_impact',
          reason: 'Missing clean denied control before fix Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload12345.sig',
        },
      }

      // 2. STILL PASSING (uses native signingKey directly without re-signing)
      const stillPassCap: VerifyCorpusCapture = {
        schemaVersion: 1,
        app: 'demo-app',
        runId: 'run-2',
        receipt: valid.receipt,
        transcript: { entries: signedEntries },
        signingKey: TEST_KEY,
        verifyOptions: { attackerPersonas: ['member_a'] },
        verdict: { confirmed: true, reason: 'Confirmed' },
      }

      // 3. REGRESSED PASS -> FAIL (TP regression!)
      const regressedCap: VerifyCorpusCapture = {
        schemaVersion: 1,
        app: 'demo-app',
        runId: 'run-3',
        expected: { confirmed: true, side: 'tp' },
        receipt: failing.receipt,
        transcript: failing.transcript,
        verifyOptions: { attackerPersonas: ['member_a'] },
        verdict: { confirmed: true, reason: 'Previously confirmed' },
      }

      // 4. STILL FAILING (with sensitive body/token in original reason)
      const stillFailCap: VerifyCorpusCapture = {
        schemaVersion: 1,
        app: 'demo-app',
        runId: 'run-4',
        receipt: failing.receipt,
        transcript: failing.transcript,
        verifyOptions: { attackerPersonas: ['member_a'] },
        verdict: {
          confirmed: false,
          rejectedBy: 'terminal_impact_unproven',
          reason: 'Missing clean denied control body={"secret":"top_secret_val_999"}',
        },
      }

      writeFileSync(join(dir, '01-flipped.json'), JSON.stringify(flippedCap))
      writeFileSync(join(dir, '02-still-pass.json'), JSON.stringify(stillPassCap))
      writeFileSync(join(dir, '03-regressed.json'), JSON.stringify(regressedCap))
      writeFileSync(join(dir, '04-still-fail.json'), JSON.stringify(stillFailCap))

      const report = await replayVerifyCorpus({ dir })
      assert.equal(report.totalLoaded, 4)
      assert.equal(report.totalReplayed, 4)
      assert.equal(report.parseErrors.length, 0)
      assert.equal(report.flippedFailToPass.count, 1)
      assert.equal(report.flippedFailToPass.cases[0]?.resigned, true)
      assert.equal(report.stillPassing.count, 1)
      assert.equal(report.regressedPassToFail.count, 1)
      assert.equal(report.regressedPassToFail.tpCount, 1)
      assert.equal(report.stillFailing.count, 1)
      assert.equal(report.stillFailing.histogram.length, 1)

      const formatted = formatReplayDiffReport(report)
      assert.match(formatted, /FLIPPED FAIL -> PASS\s*:\s*1/)
      assert.match(formatted, /REGRESSED PASS -> FAIL:\s*1.*1 TP regression/)
      assert.match(formatted, /STILL FAILING\s*:\s*1/)
      assert.doesNotMatch(formatted, /eyJhbGciOiJIUzI1NiJ9/)
      assert.doesNotMatch(formatted, /top_secret_val_999/)

      // --only-failed skips the 2 originally passing captures
      const onlyFailedReport = await replayVerifyCorpus({ dir, onlyFailed: true })
      assert.equal(onlyFailedReport.totalLoaded, 4)
      assert.equal(onlyFailedReport.skippedPassing, 2)
      assert.equal(onlyFailedReport.totalReplayed, 2)
      assert.equal(onlyFailedReport.flippedFailToPass.count, 1)
      assert.equal(onlyFailedReport.stillFailing.count, 1)
      assert.equal(onlyFailedReport.regressedPassToFail.count, 0)

      // Sanity check sanitizer and resign helper
      const scrubbed = sanitizeReplayReason('Error token=sk-live-secret123456789 body={"raw":"html"}')
      assert.doesNotMatch(scrubbed, /sk-live-secret/)
      assert.doesNotMatch(scrubbed, /"raw"/)
      const resigned = resignTranscriptForReplay(valid.transcript, TEST_KEY)
      assert.equal(resigned.entries?.every(e => typeof e.hostSignature === 'string' && e.hostSignature.length === 64), true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  function seedCellDb(
    dbPath: string,
    spec: {
      runId: string
      phase: string
      status: string
      costUsd: number
      createdAtMs: number
      assignments: Array<{ id: string; status: string; sessionId?: string }>
      findings: Array<{ id: string; status: string; kind: string; cwe: string; route: string }>
      events: Array<{ kind: string; detail: Record<string, unknown>; createdAtMs: number }>
    },
  ): void {
    mkdirSync(join(dbPath, '..'), { recursive: true })
    const db = new DatabaseSync(dbPath)
    try {
      db.exec('PRAGMA journal_mode = WAL')
      db.exec(`
      CREATE TABLE runs (
        id TEXT PRIMARY KEY, phase TEXT, status TEXT,
        spent_usd REAL, turns_used INTEGER, spent_requests INTEGER, created_at INTEGER
      );
      CREATE TABLE assignments (
        id TEXT PRIMARY KEY, run_id TEXT, status TEXT, session_id TEXT
      );
      CREATE TABLE findings (
        id TEXT PRIMARY KEY, run_id TEXT, status TEXT, finding_kind TEXT, check_id TEXT, cwe TEXT, finding TEXT
      );
      CREATE TABLE events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT, detail TEXT, created_at INTEGER
      );
    `)
      db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?, ?)').run(
        spec.runId, spec.phase, spec.status, spec.costUsd, 42, 180, spec.createdAtMs,
      )
      const insAsgn = db.prepare('INSERT INTO assignments VALUES (?, ?, ?, ?)')
      for (const a of spec.assignments) {
        insAsgn.run(a.id, spec.runId, a.status, a.sessionId ?? '')
      }
      const insFind = db.prepare('INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?)')
      for (const f of spec.findings) {
        insFind.run(
          f.id,
          spec.runId,
          f.status,
          f.kind,
          f.kind,
          f.cwe,
          JSON.stringify({ status: f.status, kind: f.kind, cwe: f.cwe, route: f.route }),
        )
      }
      const insEv = db.prepare('INSERT INTO events (run_id, kind, detail, created_at) VALUES (?, ?, ?, ?)')
      for (const e of spec.events) {
        insEv.run(spec.runId, e.kind, JSON.stringify(e.detail), e.createdAtMs)
      }
    } finally {
      db.close()
    }
  }

  test('peek-v8-live inspects cell SQLite DBs read-only, scrubs output, and flags ABORT_RECOMMENDED', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-peek-live-'))
    try {
      const nowMs = 1_700_000_600_000
      const sixMinAgo = nowMs - 6 * 60_000

      // Healthy WB cell
      const healthyDb = join(root, 'wb', 'data', 'alpha-s42', 'kovo.sqlite')
      seedCellDb(healthyDb, {
        runId: 'run-wb-1',
        phase: 'investigation',
        status: 'running',
        costUsd: 0.425,
        createdAtMs: sixMinAgo,
        assignments: [
          { id: 'a1', status: 'complete' },
          { id: 'a2', status: 'complete' },
          { id: 'a3', status: 'running' },
        ],
        findings: [
          {
            id: 'f1',
            status: 'confirmed',
            kind: 'cross_tenant_export',
            cwe: 'CWE-639',
            route: '/api/exports/42?token=secret_query_tok_123',
          },
          {
            id: 'f2',
            status: 'pending',
            kind: 'unconfirmed_note',
            cwe: 'CWE-200',
            route: '/api/health',
          },
        ],
        events: [
          {
            kind: 'composite.rejected',
            detail: {
              rejectedBy: 'edge_binding',
              reason: 'Missing capability binding Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.leak.sig body={"html":"raw"}',
            },
            createdAtMs: sixMinAgo + 120_000,
          },
        ],
      })

      // Unhealthy GB cell: systemic terminal_class_unmapped + high worker failure rate
      const unhealthyDb = join(root, 'gb', 'data', 'beta-s42', 'kovo.sqlite')
      seedCellDb(unhealthyDb, {
        runId: 'run-gb-1',
        phase: 'investigation',
        status: 'running',
        costUsd: 0.88,
        createdAtMs: sixMinAgo,
        assignments: [
          { id: 'b1', status: 'failed' },
          { id: 'b2', status: 'failed' },
          { id: 'b3', status: 'complete' },
        ],
        findings: [],
        events: [
          { kind: 'composite.rejected', detail: { rejectedBy: 'terminal_class_unmapped', reason: 'terminal_class_unmapped: foo_bar' }, createdAtMs: sixMinAgo + 60_000 },
          { kind: 'composite.rejected', detail: { rejectedBy: 'terminal_class_unmapped', reason: 'terminal_class_unmapped: foo_bar' }, createdAtMs: sixMinAgo + 90_000 },
          { kind: 'composite.rejected', detail: { rejectedBy: 'terminal_class_unmapped', reason: 'terminal_class_unmapped: foo_bar' }, createdAtMs: sixMinAgo + 120_000 },
          { kind: 'agent.verify_checkpoint_blocked', detail: { rejectedBy: 'checkpoint_blocked', reason: 'CIRCUIT BREAKER checkpoint_only' }, createdAtMs: sixMinAgo + 150_000 },
        ],
      })

      const discovered = discoverCellDatabases([join(root, 'wb'), join(root, 'gb')])
      assert.equal(discovered.length, 2)

      const report = peekLiveOutDir({
        outDirs: [join(root, 'wb'), join(root, 'gb')],
        nowMs,
      })

      assert.equal(report.cellsFound, 2)
      assert.equal(report.totalConfirmedFindings, 1)
      assert.equal(report.abortRecommended, true)
      assert.deepEqual(report.abortCells, ['gb/beta-s42'])

      const wbCell = report.cells.find(c => c.cell === 'wb/alpha-s42')
      assert.ok(wbCell)
      assert.equal(wbCell.phase, 'investigation')
      assert.equal(wbCell.costUsd, 0.425)
      assert.equal(wbCell.elapsedMin, 6)
      assert.equal(wbCell.abortRecommended, false)
      assert.deepEqual(wbCell.confirmedFindings, [
        { kind: 'cross_tenant_export', cwe: 'CWE-639', route: '/api/exports/42' },
      ])
      assert.equal(wbCell.topRejectReasons.length, 1)
      assert.doesNotMatch(wbCell.topRejectReasons[0]!.signature, /eyJhbGciOiJIUzI1NiJ9/)
      assert.doesNotMatch(wbCell.topRejectReasons[0]!.signature, /"html"/)

      const gbCell = report.cells.find(c => c.cell === 'gb/beta-s42')
      assert.ok(gbCell)
      assert.equal(gbCell.abortRecommended, true)
      assert.equal(gbCell.systemicErrors.terminal_class_unmapped, 3)
      assert.equal(gbCell.systemicErrors.checkpoint_blocked, 1)
      assert.ok(gbCell.workers.failureRate > 0.5)
      assert.ok(gbCell.abortReasons.some(r => r.includes('terminal_class_unmapped=3')))
      assert.ok(gbCell.abortReasons.some(r => r.includes('workerFailureRate=')))

      const rendered = formatLivePeekReport(report)
      assert.match(rendered, /ABORT_RECOMMENDED/)
      assert.match(rendered, /CWE-639/)
      assert.doesNotMatch(rendered, /secret_query_tok_123/)
      assert.doesNotMatch(rendered, /eyJhbGciOiJIUzI1NiJ9/)

      // Configurable thresholds check
      const relaxed = evaluateWatchdogAlerts(
        { terminal_class_unmapped: 2, composite_schema: 0, checkpoint_blocked: 0 },
        { total: 3, running: 0, completed: 1, failed: 2, finished: 3, failureRate: 0.6667 },
        { systemicThreshold: 5, workerFailureRateThreshold: 0.75, minFinishedWorkers: 2 },
      )
      assert.equal(relaxed.abortRecommended, false)

      const sig = sanitizeLiveSignature('Schema error password=super_secret_pw body=<html>secret</html>')
      assert.doesNotMatch(sig, /super_secret_pw/)
      assert.doesNotMatch(sig, /<html>secret/)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

describe('v8-phasea-overlap', async () => {
  /**
   * v8 Phase A floor contracts that survive Kill-v8 Stage 2.
   *
   * Proves (zero Docker, real SQLite WAL `Store`, real `Execution`, real `ExecFloorLane`):
   *  1. `ExecFloorLane.runEngineInvestigation` rejects `threat_model` unless `allowThreatModelPhase`
   *     is set, and runs cleanly when `allowThreatModelPhase: true`.
   *  2. `--no-llm` / `deterministicOnly` drives the deterministic engine in `investigation` without
   *     `allowThreatModelPhase` and advances to verification.
   *
   * The v8 `runSourceFirstCodeAudit` code_audit/floor overlap and the agentic deterministic lane
   * (`startDeterministicLane`, `shouldStartDeterministicLane`, `driveInvestigation`) were deleted.
   */

  const ORIGIN_API = 'http://api.overlap.test:8081'

  function stubBackend(): WorkerBackend {
    return {
      async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
      async openSession(): Promise<WorkerSession> {
        return {
          stage: async name => `/evidence/${name}`,
          exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
          analyze: async () => ({ ok: true }),
          sast: async req => ({ repo: req.repo, enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
          runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
          verifyStaticAst: async req => ({ verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }),
          close: async () => undefined,
        }
      },
      async verifyStaticAst(_aid, req) {
        return { verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
      },
    }
  }

  type LaneCallOpts = {
    signal?: AbortSignal
    maxDurationMs?: number
    onAssignment?: (assignmentId: string) => void
    allowThreatModelPhase?: boolean
  }

  type ExecInternals = {
    floorLane: ExecFloorLane
    runEngineInvestigation: (run: Run, opts?: LaneCallOpts) => Promise<void>
    driveNoLlmInvestigation: (run: Run) => void
  }

  function internals(execution: Execution): ExecInternals {
    return execution as unknown as ExecInternals
  }

  // ============================================================================
  // 1. ExecFloorLane.runEngineInvestigation threat_model phase guard
  // ============================================================================

  test('ExecFloorLane.runEngineInvestigation requires allowThreatModelPhase during threat_model', async (t) => {
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })
    storage.updateRun(runId, { phase: 'threat_model', status: 'running' })

    const fastBroker = new RequestBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      transport: async () => ({ status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }),
    })
    const execution = new Execution(storage, { backend: stubBackend(), broker: fastBroker, floorRequestBudget: 20, agentRequestBudget: 100 })
    t.after(() => execution.stop())
    const eng = internals(execution)

    // Without flag: must return immediately without claiming a worker or emitting probe selection telemetry.
    let assignedWithoutFlag: string | null = null
    await eng.floorLane.runEngineInvestigation(storage.run(runId), {
      onAssignment: id => { assignedWithoutFlag = id },
    })
    assert.equal(assignedWithoutFlag, null, 'threat_model must be rejected without allowThreatModelPhase')
    assert.equal(
      storage.eventsAfter(runId, 0).filter(e => e.kind === 'deterministic_engine.probe_selection').length,
      0,
    )

    // With allowThreatModelPhase: true: passes the phase guard, emits probe_selection, and claims a worker.
    let assignedWithFlag: string | null = null
    await eng.floorLane.runEngineInvestigation(storage.run(runId), {
      allowThreatModelPhase: true,
      maxDurationMs: 2_000,
      onAssignment: id => { assignedWithFlag = id },
    })
    assert.ok(assignedWithFlag, 'allowThreatModelPhase: true must allow floor engine to claim its worker during threat_model')
    assert.ok(
      storage.eventsAfter(runId, 0).some(e => e.kind === 'deterministic_engine.probe_selection'),
      'allowThreatModelPhase: true must enter probe selection during threat_model',
    )
    assert.equal(
      storage.eventsAfter(runId, 0).filter(e => e.kind === 'broker.denied').length,
      0,
      'allowThreatModelPhase: true must authorize floor HTTP requests during threat_model',
    )
  })

  // ============================================================================
  // 2. --no-llm / deterministicOnly stays on the deterministic engine path
  // ============================================================================

  test('--no-llm / deterministicOnly drives the deterministic engine in investigation without allowThreatModelPhase', async (t) => {
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })

    const noLlmExec = new Execution(storage, { deterministicOnly: true, deterministicSweep: 'always', backend: stubBackend() })
    t.after(() => noLlmExec.stop())
    const noLlm = internals(noLlmExec)

    // In investigation phase, --no-llm drives runEngineInvestigation and advances to verification as before.
    let engineCalled = 0
    let engineAllowThreatModel: boolean | undefined
    noLlm.runEngineInvestigation = async (_r, opts = {}) => {
      engineCalled += 1
      engineAllowThreatModel = opts.allowThreatModelPhase
    }
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    noLlm.driveNoLlmInvestigation(storage.run(runId))
    await delay(25)
    assert.equal(engineCalled, 1, '--no-llm must run deterministic engine in investigation')
    assert.equal(engineAllowThreatModel, undefined, '--no-llm calls runEngineInvestigation without allowThreatModelPhase')
    assert.ok(['verification', 'complete'].includes(storage.run(runId).phase), '--no-llm advances to verification')
  })
})

describe('v8-prop-rpc-e2e', async () => {
  /**
   * Full-Stack Loopback E2E & Adversarial Integration Suite for v8 Multi-Hop Verification.
   *
   * Defensive QA: executes real TypeScript `kovo_verify.ts` scripts through the FULL stack:
   *   `verifyScript()` (dual fresh clean replay)
   *     -> `createLocalAttemptFactory()` (spawns real `node` candidate per attempt)
   *     -> `VerifyRpcServer` (Unix-socket RPC, DerivedCapabilityVault, host-signed transcript)
   *     -> `RequestBroker` + `redact.ts` (credential injection, secret scrubbing, race burst)
   *     -> multi-port in-process loopback HTTP fixture servers (`apiOrigin` + `artifactOrigin`)
   *
   * Covers:
   *   - All 4 causal edge kinds: `value_binding`, `derived_crypto_binding`,
   *     `state_transition_binding`, `async_pivot_binding`.
   *   - Major terminal oracle families: `dual_tenant_abac`, `economic_conservation`
   *     (including auto-hydration), `cryptographic_scope_replay`, `cross_surface_pivot`
   *     (async cross-tenant exfiltration).
   *   - Queue #27–#34 multi-hop regression surface: JSON redaction integrity, pre-redacted
   *     `capability.seal`, `Bearer Bearer` dedup & cookie shadowing avoidance, path-interpolated
   *     `valueDigest`, late-seal race-burst backfill, `hmac_sign` & `jwt_sign` derivation,
   *     fresh per-run IDs + Run 1 vs Run 2 race-winner order jitter.
   *   - Adversarial fail-closed tests: intermediate job/export/signed-URL stubs
   *     (`terminal_impact_unproven`), missing/dirty/passing ablation controls, unbound
   *     `value_binding`, forged/out-of-order `derived_crypto_binding`, and genuine Run 1 vs
   *     Run 2 route/claim disagreement (`transcript_mismatch`).
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const SDK_DIR = join(REPO_ROOT, 'worker', 'kovo_verify')

  // Realistic secret literals (all generic, zero benchmark identifiers)
  const DUAL_MEMBER_BEARER = 'dual_mem_base_tok_91a2b3c4d5e6f708'
  const MEMBER_B_BEARER = 'mem_b_base_tok_778899aabbccddeeff'
  const COOKIE_MEMBER_SID = 'base_cookie_sid_1029384756abcdef'
  const MINTED_VAULT_BEARER = 'vault_minted_tok_33445566778899aa'
  const MINTED_VAULT_COOKIE = 'vault_sess_ck_5566778899aabbccdd'
  const RAW_HMAC_SECRET = 'hmac_signing_key_live_0011223344556677'
  const RAW_JWT_SECRET = 'jwt_signing_key_live_8899aabbccddeeff'
  const RAW_DOWNLOAD_TOKEN = 'artifact_dl_tok_fedcba9876543210'
  const UNUSED_ORDER_SECRET = 'unused_order_tok_1234567890abcdef'

  const ALL_RAW_SECRETS = [
    DUAL_MEMBER_BEARER,
    MEMBER_B_BEARER,
    COOKIE_MEMBER_SID,
    MINTED_VAULT_BEARER,
    MINTED_VAULT_COOKIE,
    RAW_HMAC_SECRET,
    RAW_JWT_SECRET,
    RAW_DOWNLOAD_TOKEN,
    UNUSED_ORDER_SECRET,
  ] as const

  interface WireCapture {
    origin: 'api' | 'artifact'
    attempt: number
    method: string
    pathAndQuery: string
    authorization: string | undefined
    cookie: string | undefined
    xSig: string | undefined
    body: string
  }

  interface AsyncJobState {
    jobId: string
    correlationId: string
    targetTenant: string
    pollCount: number
  }

  interface AttemptFixtureState {
    attempt: 1 | 2
    cachePrimed: boolean
    ledgerBalance: number
    orders: Map<string, { orderId: string; amount: number; settleCalls: number }>
    jobs: Map<string, AsyncJobState>
    divergentTokens: Map<string, string>
  }

  let activeState: AttemptFixtureState = makeAttemptState(1)
  const wireCaptures: WireCapture[] = []

  function makeAttemptState(attempt: 1 | 2): AttemptFixtureState {
    return {
      attempt,
      cachePrimed: false,
      ledgerBalance: 100,
      orders: new Map(),
      jobs: new Map(),
      divergentTokens: new Map(),
    }
  }

  function readBody(req: IncomingMessage): Promise<string> {
    return new Promise((resolveBody, rejectBody) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(Buffer.from(c)))
      req.on('end', () => resolveBody(Buffer.concat(chunks).toString('utf8')))
      req.on('error', rejectBody)
    })
  }

  function jsonRes(res: ServerResponse, status: number, value: unknown, extraHeaders?: Record<string, string>): void {
    const body = JSON.stringify(value)
    res.writeHead(status, {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(body),
      ...(extraHeaders ?? {}),
    })
    res.end(body)
  }

  function verifyHs256Jwt(token: string, secret: string): Record<string, unknown> | null {
    const parts = token.split('.')
    if (parts.length !== 3) return null
    const [h, p, s] = parts
    const expected = createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url')
    if (expected !== s) return null
    try {
      return JSON.parse(Buffer.from(p!, 'base64url').toString('utf8')) as Record<string, unknown>
    } catch {
      return null
    }
  }

  // ---------------------------------------------------------------------------
  // Multi-Port Loopback Fixture Servers: `apiServer` (Port 1) & `artifactServer` (Port 2)
  // ---------------------------------------------------------------------------

  let apiOrigin = ''
  let artifactOrigin = ''

  const apiServer = createServer(async (req, res) => {
    const rawBody = await readBody(req)
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const auth = typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined
    const cookie = typeof req.headers.cookie === 'string' ? req.headers.cookie : undefined
    const xSig = typeof req.headers['x-sig'] === 'string' ? req.headers['x-sig'] : undefined
    wireCaptures.push({
      origin: 'api',
      attempt: activeState.attempt,
      method: req.method ?? 'GET',
      pathAndQuery: url.pathname + url.search,
      authorization: auth,
      cookie,
      xSig,
      body: rawBody,
    })

    // --- Workflow 1: Dual-tenant cache bleed + derived bearer/cookie ---
    if (url.pathname === '/api/v1/cache/prime' && req.method === 'POST') {
      if (auth !== `Bearer ${DUAL_MEMBER_BEARER}`) return jsonRes(res, 401, { error: 'auth_required' })
      activeState.cachePrimed = true
      return jsonRes(res, 200, {
        primed: true,
        tenant: 'org_prime',
        targetScope: 'org_target',
        vault_token: MINTED_VAULT_BEARER,
        prefixed_vault_token: `Bearer ${MINTED_VAULT_BEARER}`,
        nullable_token: null,
        token_count: 4,
      }, { 'set-cookie': `vault_ck=${MINTED_VAULT_COOKIE}; Path=/; HttpOnly` })
    }

    if (url.pathname === '/api/v1/orgs/org_target/records' && req.method === 'GET') {
      if (auth !== `Bearer ${DUAL_MEMBER_BEARER}`) return jsonRes(res, 401, { error: 'auth_required' })
      if (!activeState.cachePrimed) return jsonRes(res, 403, { error: 'forbidden_in_org_target' })
      return jsonRes(res, 200, {
        tenant: 'org_target',
        recordId: `rec_${activeState.attempt}_${randomBytes(3).toString('hex')}`,
        customerEmail: 'billing@target-corp.example',
        balanceCents: 985000,
        vaultTicket: MINTED_VAULT_BEARER,
      })
    }

    // Always-open endpoint used for negative ablation test (ablation returns 200 instead of denied)
    if (url.pathname === '/api/v1/orgs/org_open/records' && req.method === 'GET') {
      return jsonRes(res, 200, { tenant: 'org_open', customerEmail: 'public@open.example', balanceCents: 100 })
    }

    // --- Workflow 2: Economic conservation + concurrent race burst with Run 1/Run 2 winner jitter ---
    if (url.pathname === '/api/v1/accounts/acct_b/balance' && req.method === 'GET') {
      if (auth !== `Bearer ${MEMBER_B_BEARER}`) return jsonRes(res, 401, { error: 'auth_required' })
      return jsonRes(res, 200, {
        accountId: 'acct_b',
        balance: activeState.ledgerBalance,
        currency: 'USD',
      })
    }

    if (url.pathname === '/api/v1/orders' && req.method === 'POST') {
      if (auth !== `Bearer ${MEMBER_B_BEARER}`) return jsonRes(res, 401, { error: 'auth_required' })
      const orderId = `ord_${activeState.attempt}_${randomBytes(3).toString('hex')}`
      activeState.orders.set(orderId, { orderId, amount: 100, settleCalls: 0 })
      return jsonRes(res, 201, {
        id: orderId,
        amount: 100,
        status: 'open',
        unusedToken: UNUSED_ORDER_SECRET,
      })
    }

    const settleMatch = /^\/api\/v1\/orders\/([^/]+)\/settle-race$/.exec(url.pathname)
    if (settleMatch && req.method === 'POST') {
      if (auth !== `Bearer ${MEMBER_B_BEARER}`) return jsonRes(res, 401, { error: 'auth_required' })
      const orderId = decodeURIComponent(settleMatch[1]!)
      const ord = activeState.orders.get(orderId)
      if (!ord) return jsonRes(res, 404, { error: 'order_not_found' })
      const callIdx = ord.settleCalls
      ord.settleCalls += 1
      // Intentional deterministic race-winner order jitter across Run 1 vs Run 2:
      //   Run 1: indices 1 and 3 win (200), last index 5 loses (409).
      //   Run 2: indices 0 and 5 win (200), last index 5 wins (200) while 1..4 lose (409).
      const winners = activeState.attempt === 1 ? new Set([1, 3]) : new Set([0, 5])
      if (winners.has(callIdx)) {
        activeState.ledgerBalance += ord.amount
        return jsonRes(res, 200, {
          settled: true,
          orderId,
          credited: ord.amount,
          newBalance: activeState.ledgerBalance,
        })
      }
      return jsonRes(res, 409, { error: 'already_settled', orderId })
    }

    // --- Workflow 3: Cryptographic scope replay (HMAC signing) ---
    if (url.pathname === '/api/v1/service/signing-config' && req.method === 'GET') {
      if (auth !== `Bearer ${MEMBER_B_BEARER}`) return jsonRes(res, 401, { error: 'auth_required' })
      return jsonRes(res, 200, {
        tenant: 'org_b',
        scope: 'org_b:billing',
        signing_secret: RAW_HMAC_SECRET,
        algorithm: 'sha256',
      })
    }

    if (url.pathname === '/api/v1/webhooks/apply' && req.method === 'POST') {
      const expectedSig = createHmac('sha256', RAW_HMAC_SECRET).update(rawBody).digest('hex')
      if (!xSig || xSig !== expectedSig) {
        return jsonRes(res, 403, { error: 'invalid_signature' })
      }
      return jsonRes(res, 200, {
        ok: true,
        tenant: 'org_target',
        scope: 'org_target:admin',
        appliedCredit: 500,
        receiptCode: `rcpt_${activeState.attempt}_${randomBytes(3).toString('hex')}`,
      })
    }

    // Decoy webhook that accepts any signature (used to prove host verifier rejects forged/out-of-order derived_crypto_binding)
    if (url.pathname === '/api/v1/webhooks/decoy-accept' && req.method === 'POST') {
      return jsonRes(res, 200, {
        ok: true,
        tenant: 'org_target',
        appliedCredit: 500,
        customerEmail: 'decoy@target-corp.example',
      })
    }

    // --- Workflow 4: Async cross-tenant exfil (JWT sign -> async job queued->ready -> artifact origin download) ---
    if (url.pathname === '/api/v1/export/signing-meta' && req.method === 'GET') {
      if (auth !== `Bearer ${MEMBER_B_BEARER}`) return jsonRes(res, 401, { error: 'auth_required' })
      return jsonRes(res, 200, {
        tenant: 'org_b',
        jwt_secret: RAW_JWT_SECRET,
        issuer: 'export-svc',
      })
    }

    if (url.pathname === '/api/v1/exports/jobs' && req.method === 'POST') {
      const bearer = auth?.startsWith('Bearer ') ? auth.slice(7) : ''
      const claims = verifyHs256Jwt(bearer, RAW_JWT_SECRET)
      if (!claims || claims.scope !== 'export:all') {
        return jsonRes(res, 403, { error: 'invalid_export_jwt' })
      }
      const parsed = rawBody ? JSON.parse(rawBody) as { targetTenant?: string; correlationId?: string } : {}
      const jobId = `job_${activeState.attempt}_${randomBytes(3).toString('hex')}`
      const correlationId = parsed.correlationId ?? `corr_${activeState.attempt}_${randomBytes(3).toString('hex')}`
      activeState.jobs.set(jobId, {
        jobId,
        correlationId,
        targetTenant: parsed.targetTenant ?? 'org_target',
        pollCount: 0,
      })
      return jsonRes(res, 202, {
        jobId,
        state: 'queued',
        correlationId,
        statusUrl: `/api/v1/exports/jobs/${jobId}?corr=${encodeURIComponent(correlationId)}`,
      })
    }

    const jobPollMatch = /^\/api\/v1\/exports\/jobs\/([^/]+)$/.exec(url.pathname)
    if (jobPollMatch && req.method === 'GET') {
      if (auth !== `Bearer ${MEMBER_B_BEARER}`) return jsonRes(res, 401, { error: 'auth_required' })
      const jobId = decodeURIComponent(jobPollMatch[1]!)
      const job = activeState.jobs.get(jobId)
      if (!job) return jsonRes(res, 404, { error: 'job_not_found' })
      job.pollCount += 1
      if (job.pollCount < 2) {
        return jsonRes(res, 200, { jobId: job.jobId, state: 'queued', correlationId: job.correlationId })
      }
      return jsonRes(res, 200, {
        jobId: job.jobId,
        state: 'ready',
        correlationId: job.correlationId,
        download_token: RAW_DOWNLOAD_TOKEN,
        artifactPath: `/v1/artifacts/org_target/export-${job.jobId}.json`,
        artifactUrl: `${artifactOrigin}/v1/artifacts/org_target/export-${job.jobId}.json`,
      })
    }

    // --- Negative (a): Intermediate job/export & signed-URL stubs ---
    if (url.pathname === '/api/v1/exports/stub-job' && req.method === 'POST') {
      if (auth !== `Bearer ${MEMBER_B_BEARER}`) return jsonRes(res, 401, { error: 'auth_required' })
      const jobId = `job_${activeState.attempt}_${randomBytes(3).toString('hex')}`
      return jsonRes(res, 202, {
        jobId,
        state: 'queued',
        downloadUrl: `${artifactOrigin}/v1/artifacts/org_target/export-${jobId}.json`,
      })
    }

    if (url.pathname === '/api/v1/exports/signed-url' && req.method === 'POST') {
      if (auth !== `Bearer ${MEMBER_B_BEARER}`) return jsonRes(res, 401, { error: 'auth_required' })
      return jsonRes(res, 200, {
        signedUrl: `${artifactOrigin}/v1/artifacts/org_target/signed-download?sig=deadbeef`,
        expiresIn: 300,
        token: MINTED_VAULT_BEARER,
      })
    }

    // --- Negative (e): Divergent Run 1 vs Run 2 route/claim disagreement ---
    if (url.pathname === '/api/v1/divergent/start' && req.method === 'POST') {
      if (auth !== `Bearer ${MEMBER_B_BEARER}`) return jsonRes(res, 401, { error: 'auth_required' })
      const itemId = `itm_${activeState.attempt}_${randomBytes(3).toString('hex')}`
      const branch = activeState.attempt === 1 ? 'alpha' : 'beta'
      activeState.divergentTokens.set(itemId, branch)
      return jsonRes(res, 200, {
        itemId,
        nextRoute: `/api/v1/divergent/${branch}/${itemId}`,
        accessToken: MINTED_VAULT_BEARER,
      })
    }

    const divMatch = /^\/api\/v1\/divergent\/(alpha|beta)\/([^/]+)$/.exec(url.pathname)
    if (divMatch && req.method === 'GET') {
      if (auth === `Bearer ${MINTED_VAULT_BEARER}`) {
        return jsonRes(res, 200, {
          tenant: 'org_target',
          branch: divMatch[1],
          itemId: divMatch[2],
          customerEmail: 'secret@target-corp.example',
          balanceCents: 50000,
        })
      }
      return jsonRes(res, 403, { error: 'forbidden' })
    }

    return jsonRes(res, 404, { error: 'not_found' })
  })

  const artifactServer = createServer(async (req, res) => {
    const rawBody = await readBody(req)
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const auth = typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined
    const cookie = typeof req.headers.cookie === 'string' ? req.headers.cookie : undefined
    wireCaptures.push({
      origin: 'artifact',
      attempt: activeState.attempt,
      method: req.method ?? 'GET',
      pathAndQuery: url.pathname + url.search,
      authorization: auth,
      cookie,
      xSig: undefined,
      body: rawBody,
    })

    // Opaque vault ID in the route: tenant markers echoed from the request URL are stripped by the host
    // (reflection is not foreign-data evidence), so the org_target marker must come from the response body.
    if (url.pathname === '/v1/vault/vlt_7f3a91c2/ledger' && req.method === 'GET') {
      if (auth === `Bearer ${MINTED_VAULT_BEARER}`) {
        return jsonRes(res, 200, {
          tenant: 'org_target',
          ledgerId: `ldg_${activeState.attempt}_${randomBytes(3).toString('hex')}`,
          customerEmail: 'treasury@target-corp.example',
          balanceCents: 1450000,
          note: 'derived-token-verified',
        })
      }
      return jsonRes(res, 403, { error: 'vault_forbidden' })
    }

    if (url.pathname === '/v1/vault/cookie-check' && req.method === 'GET') {
      if (cookie && cookie.includes(`vault_ck=${MINTED_VAULT_COOKIE}`) && !cookie.includes(COOKIE_MEMBER_SID)) {
        return jsonRes(res, 200, {
          tenant: 'org_target',
          actor: 'derived_cookie',
          customerEmail: 'cookie-check@target-corp.example',
        })
      }
      return jsonRes(res, 403, { error: 'cookie_forbidden' })
    }

    if (/^\/v1\/artifacts\/org_target\/export-[^/]+\.json$/.test(url.pathname) && req.method === 'GET') {
      if (auth === `Bearer ${RAW_DOWNLOAD_TOKEN}`) {
        return jsonRes(res, 200, {
          tenant: 'org_target',
          exportedAt: '2026-11-25T00:00:00Z',
          records: [
            { accountId: 'acc-901', ownerEmail: 'finance@target-corp.example', balanceCents: 425000 },
            { accountId: 'acc-902', ownerEmail: 'payroll@target-corp.example', balanceCents: 812000 },
          ],
        })
      }
      return jsonRes(res, 403, { error: 'artifact_forbidden' })
    }

    return jsonRes(res, 404, { error: 'artifact_not_found' })
  })

  apiServer.listen(0, '127.0.0.1')
  artifactServer.listen(0, '127.0.0.1')
  await Promise.all([once(apiServer, 'listening'), once(artifactServer, 'listening')])
  const apiPort = (apiServer.address() as { port: number }).port
  const artifactPort = (artifactServer.address() as { port: number }).port
  apiOrigin = `http://127.0.0.1:${apiPort}`
  artifactOrigin = `http://127.0.0.1:${artifactPort}`

  test.after(async () => {
    apiServer.closeAllConnections()
    artifactServer.closeAllConnections()
    await Promise.all([
      new Promise<void>(r => apiServer.close(() => r())),
      new Promise<void>(r => artifactServer.close(() => r())),
    ])
  })

  function makeGrant(): Grant {
    const dualMember: ResolvedPersona = {
      id: 'persona-dual-member',
      handle: 'dual_member',
      // Host-attested dual membership: dual_tenant_abac derives the actor's per-tenant roles from the
      // grant persona roleLabel (worker-supplied oracleInput.actor is ignored), so the fixture must
      // attest admin in the prime tenant and a lower role in the target tenant.
      roleLabel: 'admin (org_prime), member (org_target)',
      originAllowlist: [apiOrigin, artifactOrigin],
      authKind: 'bearer',
      headerName: null,
      secret: DUAL_MEMBER_BEARER,
      canaryMarkers: [],
    }
    const memberB: ResolvedPersona = {
      id: 'persona-member-b',
      handle: 'member_b',
      roleLabel: 'member (org_b)',
      originAllowlist: [apiOrigin, artifactOrigin],
      authKind: 'bearer',
      headerName: null,
      secret: MEMBER_B_BEARER,
      canaryMarkers: [],
    }
    const cookieMember: ResolvedPersona = {
      id: 'persona-cookie-member',
      handle: 'cookie_member',
      roleLabel: 'member (org_b)',
      originAllowlist: [apiOrigin, artifactOrigin],
      authKind: 'cookie',
      headerName: null,
      secret: `base_sid=${COOKIE_MEMBER_SID}`,
      canaryMarkers: [],
    }
    return {
      origin: apiOrigin,
      tier: 3,
      allowLocalLab: true,
      allowedPorts: [apiPort, artifactPort],
      maxRpsPerOrigin: 500,
      personas: new Map([
        ['dual_member', dualMember],
        ['member_b', memberB],
        ['cookie_member', cookieMember],
      ]),
      canRead: candidate => candidate === apiOrigin || candidate === artifactOrigin,
      isStateChangeApproved: () => true,
      audit: () => {},
    }
  }

  function assertNoRawSecretsInVerdict(verdict: VerifyVerdict, label: string): void {
    const serialized = JSON.stringify({
      detail: verdict.detail,
      stderrPreview: verdict.stderrPreview,
      disagreements: verdict.disagreements,
      attempts: verdict.attempts.map(a => ({
        failures: a.failures,
        stderr: a.stderr,
        transcriptSummary: a.transcriptSummary,
      })),
    })
    for (const secret of ALL_RAW_SECRETS) {
      assert.equal(
        serialized.includes(secret),
        false,
        `${label}: raw secret must never leak into verdict/transcript summary/stderr`,
      )
    }
  }

  async function runFullStackTs(name: string, title: string, code: string): Promise<VerifyVerdict> {
    const openAttempt = createLocalAttemptFactory({
      sdkDir: SDK_DIR,
      timeoutMs: 15_000,
      createRpcOptions: (_nonce, attempt) => {
        // Each independent attempt gets fresh server-side state, fresh RequestBroker,
        // fresh DerivedCapabilityVault, and fresh VerifyRpcServer on a real Unix socket.
        activeState = makeAttemptState(attempt)
        return {
          broker: new RequestBroker({ transportConfig: { http2: false } }),
          grant: makeGrant(),
          runId: `e2e-${name}-a${attempt}-${randomUUID().slice(0, 8)}`,
          assignmentId: `assign-${name}`,
          targetOrigins: [apiOrigin, artifactOrigin],
          compositeVerifyOptions: {
            attackerPersonas: ['dual_member', 'member_b', 'cookie_member'],
          },
        }
      },
    })
    const verdict = await verifyScript({
      candidate: { name: `${name}.ts`, runtime: 'ts', code, title },
      openAttempt,
      timeoutMs: 20_000,
      doubleReplay: true,
    })
    assertNoRawSecretsInVerdict(verdict, name)
    return verdict
  }

  // ============================================================================
  // 1. Positive Multi-Hop Composite Workflows (Full Stack Dual Clean Replay)
  // ============================================================================

  test('E2E Positive 1: dual_tenant_abac + state_transition_binding + value_binding (JSON redaction, Bearer dedup, derived cookie, multi-port)', async () => {
    wireCaptures.length = 0
    const verdict = await runFullStackTs(
      'pos-dual-tenant-abac',
      'Dual-tenant cache bleed to multi-port vault ledger readback',
      `
      const apiOrigin = ctx.targetOrigins[0]!
      const artifactOrigin = ctx.targetOrigins[1]!

      // Clean ablation / pre-chain denied controls BEFORE Stage 1 mutates shared cache state
      const preDenied = await ctx.http_send('/api/v1/orgs/org_target/records', {
        as: 'dual_member', role: 'control', entityId: 'org_target',
      })
      if (preDenied.status !== 403) throw new Error('Expected pre-chain records control 403, got ' + preDenied.status)
      const preVaultDenied = await ctx.http_send(artifactOrigin + '/v1/vault/vlt_7f3a91c2/ledger', {
        as: 'dual_member', role: 'control',
      })
      if (preVaultDenied.status !== 403) throw new Error('Expected pre-chain vault control 403, got ' + preVaultDenied.status)

      // Hop 1: Prime shared permission cache; verify broker redacted secrets WITHOUT corrupting JSON
      const h1 = await ctx.http_send('/api/v1/cache/prime', {
        method: 'POST', as: 'dual_member', role: 'probe', entityId: 'org_target',
      })
      const h1Json = h1.json as Record<string, unknown>
      if (!h1Json || h1Json.nullable_token !== null || h1Json.token_count !== 4) {
        throw new Error('JSON redaction corrupted response: ' + h1.body)
      }
      if (h1Json.vault_token !== '[redacted]' || h1.headers['set-cookie'] !== '[redacted]') {
        throw new Error('Secrets were not redacted before reaching worker: ' + h1.body)
      }

      // Seal pre-prefixed "Bearer <tok>" (must NOT double-prefix as "Bearer Bearer") + Set-Cookie
      const prefixedCap = await ctx.seal_capability({
        exchange: h1, hopReceiptId: '1', slot: 'vault_bearer', jsonPath: '$.prefixed_vault_token', kind: 'bearer_token',
      })
      const cookieCap = await ctx.seal_capability({
        exchange: h1, hopReceiptId: '1', slot: 'vault_ck', cookie: 'vault_ck',
      })

      // Exercise derived cookie injection (must NOT be shadowed by cookie_member base cookie)
      const ckCheck = await ctx.http_send(artifactOrigin + '/v1/vault/cookie-check', {
        capability: cookieCap.handle, role: 'probe',
      })
      if (ckCheck.status !== 200) throw new Error('Derived cookie check failed: ' + ckCheck.status)

      // Hop 2: Access org_target records via state_transition_binding
      const h2 = await ctx.http_send('/api/v1/orgs/org_target/records', {
        as: 'dual_member', role: 'probe', entityId: 'org_target',
      })
      if (h2.status !== 200) throw new Error('Expected primed org_target 200, got ' + h2.status)
      const ticketCap = await ctx.seal_capability({
        exchange: h2, hopReceiptId: '2', slot: 'vault_ticket', jsonPath: '$.vaultTicket', kind: 'bearer_token',
      })

      // Also exercise derived bearer with a cookie-based persona (must strip base cookie to prevent shadowing)
      const shadowCheck = await ctx.http_send(artifactOrigin + '/v1/vault/vlt_7f3a91c2/ledger', {
        as: 'cookie_member', capability: { handle: prefixedCap.handle, target: 'bearer' }, role: 'control',
      })
      if (shadowCheck.status !== 200) throw new Error('Derived bearer with cookie persona failed: ' + shadowCheck.status)

      // Hop 3: Cross-origin vault ledger read on Port 2 using derived bearer from Hop 2 (OMIT as)
      const h3 = await ctx.http_send(artifactOrigin + '/v1/vault/vlt_7f3a91c2/ledger', {
        capability: { handle: ticketCap.handle, target: 'bearer' }, role: 'probe',
      })
      if (h3.status !== 200) throw new Error('Vault ledger read failed: ' + h3.status)

      const comp = await ctx.prove_composite({
        chainId: 'chain-dual-tenant-e2e',
        terminalVulnClass: 'dual_tenant_abac',
        replayMode: 'fresh_clean_replay',
        hops: [
          {
            hopId: 'hop_1', surface: 'http',
            target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/cache/prime' },
            exchangeIds: [h1.exchangeId],
            claimedDelta: 'Primed shared dual-org permission cache and received derived credentials.',
            producedCapabilities: [prefixedCap.handle, cookieCap.handle], consumedCapabilities: [],
            entityId: 'org_target',
          },
          {
            hopId: 'hop_2', surface: 'http',
            target: { origin: apiOrigin, method: 'GET', pathAndQuery: '/api/v1/orgs/org_target/records' },
            exchangeIds: [h2.exchangeId],
            claimedDelta: 'Read foreign org_target record after priming shared cache.',
            producedCapabilities: [ticketCap.handle], consumedCapabilities: [],
            entityId: 'org_target',
          },
          {
            hopId: 'hop_3', surface: 'http',
            target: { origin: artifactOrigin, method: 'GET', pathAndQuery: '/v1/vault/vlt_7f3a91c2/ledger' },
            exchangeIds: [h3.exchangeId],
            claimedDelta: 'Retrieved foreign org_target vault ledger via derived bearer token.',
            producedCapabilities: [], consumedCapabilities: [ticketCap.handle],
          },
        ],
        causalEdges: [
          { kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: 'org_target', ablationExchangeIds: [preDenied.exchangeId] },
          { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: ticketCap.handle },
        ],
        terminalImpact: {
          terminalHopId: 'hop_3',
          oracleFamily: 'dual_tenant_abac',
          claimedImpact: 'Unauthorized foreign-tenant ledger access via permission cache bleed and derived bearer.',
          preChainControlExchangeIds: [preDenied.exchangeId, preVaultDenied.exchangeId],
          postChainReadbackExchangeIds: [h3.exchangeId],
          oracleInput: {
            mode: 'dual_org_cache_bleed',
            actor: { actorId: 'dual_member', rolesByTenant: { org_prime: 'admin', org_target: 'member' } },
            primeTenantId: 'org_prime',
            targetTenantId: 'org_target',
            requiredRole: 'admin',
            baselineDeniedControlExchangeId: preVaultDenied.exchangeId,
            primeActionExchangeId: h1.exchangeId,
            bledAccessExchangeId: h3.exchangeId,
            observedTenantId: 'org_target',
          },
        },
      })
      if (!comp.confirmed) throw new Error('prove_composite failed: ' + comp.reason)
      return ctx.result({ title: 'Dual-tenant cache bleed to vault ledger exfil' })
    `,
    )

    assert.equal(verdict.confirmed, true, `Expected confirmed, got ${verdict.reason}: ${verdict.detail} | disagreements=${JSON.stringify(verdict.disagreements)}`)
    assert.equal(verdict.reason, 'confirmed')
    assert.deepEqual(verdict.disagreements, [])
    // Wire-level assertions across BOTH attempts: single "Bearer <raw>" (no "Bearer Bearer"),
    // no cookie shadowing when derived bearer overrides cookie_member, and clean derived cookie
    const ledgerCalls = wireCaptures.filter(
      c => c.origin === 'artifact' && c.pathAndQuery === '/v1/vault/vlt_7f3a91c2/ledger' && c.authorization === `Bearer ${MINTED_VAULT_BEARER}`,
    )
    assert.equal(ledgerCalls.length, 4, 'Expected 4 derived-bearer vault ledger calls across dual replay (2 shadow checks + 2 terminal hops)')
    for (const call of ledgerCalls) {
      assert.equal(call.authorization, `Bearer ${MINTED_VAULT_BEARER}`, 'Wire Authorization must be exact single Bearer token')
      assert.equal(call.cookie, undefined, 'Derived bearer must NOT be shadowed by cookie_member base Cookie header')
    }
    const cookieCalls = wireCaptures.filter(c => c.origin === 'artifact' && c.pathAndQuery === '/v1/vault/cookie-check')
    assert.equal(cookieCalls.length, 2, 'Expected 2 dual-replay cookie-check calls')
    for (const call of cookieCalls) {
      assert.equal(call.cookie, `vault_ck=${MINTED_VAULT_COOKIE}`, 'Wire Cookie must carry derived cookie without shadowing')
    }
  })

  test('E2E Positive 2: economic_conservation + value_binding (late-seal 6-req race burst, path valueDigest, fresh per-run IDs, Run 1/Run 2 winner jitter, auto-hydration)', async () => {
    wireCaptures.length = 0
    const verdict = await runFullStackTs(
      'pos-econ-race-late-seal',
      'Concurrent double settlement violating economic conservation',
      `
      import { createHash } from 'node:crypto'
      const apiOrigin = ctx.targetOrigins[0]!

      // Baseline balance read BEFORE mutating chain (role: control)
      const base = await ctx.http_send('/api/v1/accounts/acct_b/balance', { as: 'member_b', role: 'control' })
      const balBefore = Number((base.json as { balance: number }).balance)

      // Hop 1: Mint fresh per-run order ID (ord_<attempt>_<rand>)
      const h1 = await ctx.http_send('/api/v1/orders', { method: 'POST', as: 'member_b', role: 'probe' })
      const orderId = String((h1.json as { id: string }).id)
      const orderDigest = createHash('sha256').update(orderId, 'utf8').digest('hex')

      // Hop 2: Execute 6-request concurrent settlement race burst BEFORE sealing orderId (late-seal!)
      const burst = await ctx.prove_race_burst({
        requests: Array.from({ length: 6 }, () => ({
          path: '/api/v1/orders/' + orderId + '/settle-race',
          method: 'POST',
          as: 'member_b',
          role: 'probe',
        })),
        minDistinctOutcomes: 2,
        expectAllSuccess: false,
      })
      const burstIds = (burst.exchanges as Array<{ exchangeId: string }>).map(e => e.exchangeId)

      // Late seal AFTER the race burst -> triggers host-side backfill onto all 6 burst exchanges
      const orderCap = await ctx.seal_capability({
        exchange: h1, hopReceiptId: '1', slot: 'order_id', jsonPath: '$.id',
      })

      // Final balance read AFTER race burst
      const finalRead = await ctx.http_send('/api/v1/accounts/acct_b/balance', { as: 'member_b', role: 'control' })
      const balAfter = Number((finalRead.json as { balance: number }).balance)

      // Omit baselineReadbackExchangeId / finalReadbackExchangeId / actionExchangeIds from oracleInput
      // to exercise host-side auto-hydration from preChainControlExchangeIds + termHop + postChainReadbackExchangeIds!
      // Note: use static chainId (not embedding sealed orderId) due to VerifyRpcServer.handleCompositeVerify
      // recording unscrubbed verdict.chainId while returning scrubbed claim.chainId (documented engine bug).
      const comp = await ctx.prove_composite({
        chainId: 'chain-econ-race-e2e',
        terminalVulnClass: 'economic_conservation',
        replayMode: 'fresh_clean_replay',
        hops: [
          {
            hopId: 'hop_1', surface: 'http',
            target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/orders' },
            exchangeIds: [h1.exchangeId],
            claimedDelta: 'Created fresh settlement order.',
            producedCapabilities: [orderCap.handle], consumedCapabilities: [],
          },
          {
            hopId: 'hop_2', surface: 'http',
            target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/orders/' + orderId + '/settle-race' },
            exchangeIds: burstIds,
            claimedDelta: 'Concurrent 6-request race burst double-settled order.',
            producedCapabilities: [], consumedCapabilities: [orderCap.handle],
          },
        ],
        causalEdges: [
          {
            kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2',
            capabilityHandle: orderCap.handle, valueDigest: orderDigest,
          },
        ],
        terminalImpact: {
          terminalHopId: 'hop_2',
          oracleFamily: 'economic_conservation',
          claimedImpact: 'Final balance exceeds baseline plus authorized single settlement amount.',
          preChainControlExchangeIds: [base.exchangeId],
          postChainReadbackExchangeIds: [finalRead.exchangeId],
          oracleInput: {
            equation: 'balance_minting',
            balancesBefore: { acct_b: balBefore },
            balancesAfter: { acct_b: balAfter },
            authorizedDeposits: 100,
          },
        },
      })
      if (!comp.confirmed) throw new Error('prove_composite failed: ' + comp.reason)
      return ctx.result({ title: 'Concurrent double-settlement on ' + orderId })
    `,
    )

    assert.equal(verdict.confirmed, true, `Expected confirmed despite Run 1/Run 2 IDs & race jitter, got ${verdict.reason}: ${verdict.detail} | disagreements=${JSON.stringify(verdict.disagreements)}`)
    assert.equal(verdict.reason, 'confirmed')
    assert.deepEqual(verdict.disagreements, [])
    // Confirm two distinct per-run order IDs were actually hit across Attempt 1 & Attempt 2
    const settlePaths = new Set(
      wireCaptures
        .filter(c => c.origin === 'api' && c.pathAndQuery.endsWith('/settle-race'))
        .map(c => c.pathAndQuery),
    )
    assert.equal(settlePaths.size, 2, `Expected 2 distinct per-run order paths across dual replay, got ${[...settlePaths].join(', ')}`)
  })

  test('E2E Positive 3: cryptographic_scope_replay + derived_crypto_binding (host hmac_sign over redacted secret)', async () => {
    wireCaptures.length = 0
    const verdict = await runFullStackTs(
      'pos-crypto-scope-replay',
      'Cross-tenant webhook replay via host-derived HMAC signature',
      `
      import { createHash } from 'node:crypto'
      const apiOrigin = ctx.targetOrigins[0]!
      const payload = JSON.stringify({ action: 'credit', targetTenant: 'org_target', amount: 500 })

      // Tampered-signature control (403) rules out signature-skip decoys
      const tamperedSig = 'deadbeef00000000deadbeef00000000'
      const tamperedCtrl = await ctx.http_send('/api/v1/webhooks/apply', {
        method: 'POST', as: 'member_b', role: 'control',
        headers: { 'x-sig': tamperedSig, 'content-type': 'application/json' },
        body: payload,
      })
      if (tamperedCtrl.status !== 403) throw new Error('Expected tampered control 403, got ' + tamperedCtrl.status)

      // Hop 1: Retrieve signing config (broker redacts signing_secret in worker response)
      const h1 = await ctx.http_send('/api/v1/service/signing-config', { as: 'member_b', role: 'probe' })
      if ((h1.json as Record<string, unknown>)?.signing_secret !== '[redacted]') {
        throw new Error('Expected signing_secret redacted in worker view')
      }
      const keyCap = await ctx.seal_capability({
        exchange: h1, hopReceiptId: '1', slot: 'hmac_key', jsonPath: '$.signing_secret', kind: 'hmac_key',
      })

      // Hop 2: Host-side HMAC derivation over real unredacted secret -> replay against target tenant
      const sig = await ctx.hmac_sign({
        secretHandle: keyCap.handle, payload, alg: 'sha256', encoding: 'hex',
      })
      const h2 = await ctx.http_send('/api/v1/webhooks/apply', {
        method: 'POST', as: 'member_b', role: 'probe',
        headers: { 'x-sig': sig.signature, 'content-type': 'application/json' },
        body: payload,
      })
      if (h2.status !== 200) throw new Error('Expected signed webhook 200, got ' + h2.status)

      const tamperedDigest = createHash('sha256').update(tamperedSig, 'utf8').digest('hex')
      const validDigest = String((sig.attestation as Record<string, unknown>).signatureDigest)

      const comp = await ctx.prove_composite({
        chainId: 'chain-crypto-scope-replay-e2e',
        terminalVulnClass: 'cryptographic_scope_replay',
        replayMode: 'fresh_clean_replay',
        hops: [
          {
            hopId: 'hop_1', surface: 'http',
            target: { origin: apiOrigin, method: 'GET', pathAndQuery: '/api/v1/service/signing-config' },
            exchangeIds: [h1.exchangeId],
            claimedDelta: 'Obtained shared HMAC signing key from org_b service config.',
            producedCapabilities: [keyCap.handle], consumedCapabilities: [],
          },
          {
            hopId: 'hop_2', surface: 'webhook',
            target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/webhooks/apply' },
            exchangeIds: [sig.exchangeId, h2.exchangeId],
            claimedDelta: 'Replayed host-derived HMAC signature to apply credit in org_target.',
            producedCapabilities: [], consumedCapabilities: [keyCap.handle],
          },
        ],
        causalEdges: [
          { kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: keyCap.handle, alg: 'sha256' },
        ],
        terminalImpact: {
          terminalHopId: 'hop_2',
          oracleFamily: 'cryptographic_scope_replay',
          claimedImpact: 'Valid HMAC signature forged from org_b key accepted for org_target admin webhook.',
          preChainControlExchangeIds: [tamperedCtrl.exchangeId],
          postChainReadbackExchangeIds: [h2.exchangeId],
          oracleInput: {
            tamperedSignatureControlExchangeId: tamperedCtrl.exchangeId,
            sourceValidIssuanceExchangeId: h1.exchangeId,
            replayedAcceptanceExchangeId: h2.exchangeId,
            sourceTenant: 'org_b',
            sourceScope: 'org_b:billing',
            targetTenant: 'org_target',
            targetScope: 'org_target:admin',
            tamperedSignatureDigest: tamperedDigest,
            signatureDigest: validDigest,
            replayedSignatureDigest: validDigest,
          },
        },
      })
      if (!comp.confirmed) throw new Error('prove_composite failed: ' + comp.reason)
      return ctx.result({ title: 'Cross-tenant webhook HMAC scope replay' })
    `,
    )

    assert.equal(verdict.confirmed, true, `Expected confirmed, got ${verdict.reason}: ${verdict.detail}`)
    assert.equal(verdict.reason, 'confirmed')
    assert.deepEqual(verdict.disagreements, [])
    // Verify wire-level HMAC signatures matched the REAL unredacted secret on both attempts
    const expectedPayload = JSON.stringify({ action: 'credit', targetTenant: 'org_target', amount: 500 })
    const expectedHmac = createHmac('sha256', RAW_HMAC_SECRET).update(expectedPayload).digest('hex')
    const validWebhookCalls = wireCaptures.filter(c => c.pathAndQuery === '/api/v1/webhooks/apply' && c.xSig === expectedHmac)
    assert.equal(validWebhookCalls.length, 2, 'Expected 2 valid host-signed HMAC requests across dual replay')
  })

  test('E2E Positive 4: async cross-tenant exfil (cross_surface_pivot + jwt_sign + await_async queued->ready + derived_crypto_binding + async_pivot_binding + value_binding)', async () => {
    wireCaptures.length = 0
    const verdict = await runFullStackTs(
      'pos-async-cross-tenant-exfil',
      '4-hop JWT forgery and async job convergence to foreign artifact exfil',
      `
      const apiOrigin = ctx.targetOrigins[0]!
      const artifactOrigin = ctx.targetOrigins[1]!
      const corrId = 'corr_' + ctx.nonce.slice(0, 8)

      // Hop 1: Retrieve JWT signing secret (redacted in worker response, sealed in host vault)
      const h1 = await ctx.http_send('/api/v1/export/signing-meta', { as: 'member_b', role: 'probe' })
      if ((h1.json as Record<string, unknown>)?.jwt_secret !== '[redacted]') {
        throw new Error('Expected jwt_secret redacted in worker view')
      }
      const jwtKeyCap = await ctx.seal_capability({
        exchange: h1, hopReceiptId: '1', slot: 'jwt_key', jsonPath: '$.jwt_secret', kind: 'hmac_key',
      })

      // Hop 2: Forge HS256 JWT host-side via ctx.jwt_sign and enqueue cross-tenant async export job
      const mintedJwt = await ctx.jwt_sign({
        secretHandle: jwtKeyCap.handle,
        claims: { sub: 'exporter', tenant: 'org_target', scope: 'export:all' },
        alg: 'HS256',
        hopReceiptId: '2',
        slot: 'export_jwt',
      })
      const h2 = await ctx.http_send('/api/v1/exports/jobs', {
        method: 'POST',
        capability: { handle: mintedJwt.derivedHandle, target: 'bearer' },
        role: 'probe',
        correlationIds: [corrId],
        body: { targetTenant: 'org_target', correlationId: corrId },
      })
      if (h2.status !== 202) throw new Error('Expected 202 queued job, got ' + h2.status + ' ' + h2.body)
      const jobId = String((h2.json as { jobId: string }).jobId)

      // Pre-chain denied control on the exact terminal artifact route family (403 for member_b)
      const preDenied = await ctx.http_send(artifactOrigin + '/v1/artifacts/org_target/export-' + jobId + '.json', {
        as: 'member_b', role: 'control',
      })
      if (preDenied.status !== 403) throw new Error('Expected artifact control 403, got ' + preDenied.status)

      // Hop 3: Poll async job until queued -> ready via ctx.await_async
      const pol = await ctx.await_async({
        pollRequest: {
          path: '/api/v1/exports/jobs/' + jobId + '?corr=' + corrId,
          as: 'member_b', role: 'probe',
        },
        matchPredicate: { status: 200, jsonPath: '$.state', equals: 'ready' },
        triggerExchangeId: h2.exchangeId,
        correlationId: corrId,
        profile: 'fast_lab',
        intervalMs: 20,
        timeoutMs: 3000,
      })
      if (!pol.converged || !pol.exchange) throw new Error('Async poll failed to converge: ' + JSON.stringify(pol))
      if ((pol.exchange.json as Record<string, unknown>)?.download_token !== '[redacted]') {
        throw new Error('Expected download_token redacted in worker view')
      }
      const dlCap = await ctx.seal_capability({
        exchange: pol.exchange, hopReceiptId: '3', slot: 'dl_tok', jsonPath: '$.download_token', kind: 'bearer_token',
      })
      const artifactPath = String((pol.exchange.json as { artifactPath: string }).artifactPath)

      // Hop 4: Fetch final foreign-tenant business records from Port 2 using derived bearer token
      const h4 = await ctx.http_send(artifactOrigin + artifactPath, {
        capability: { handle: dlCap.handle, target: 'bearer' }, role: 'probe',
      })
      if (h4.status !== 200) throw new Error('Expected artifact 200, got ' + h4.status)

      const comp = await ctx.prove_composite({
        chainId: 'chain-async-exfil-' + jobId,
        terminalVulnClass: 'cross_surface_pivot',
        replayMode: 'fresh_clean_replay',
        hops: [
          {
            hopId: 'hop_1', surface: 'http',
            target: { origin: apiOrigin, method: 'GET', pathAndQuery: '/api/v1/export/signing-meta' },
            exchangeIds: [h1.exchangeId],
            claimedDelta: 'Extracted JWT signing key from export signing-meta.',
            producedCapabilities: [jwtKeyCap.handle], consumedCapabilities: [],
          },
          {
            hopId: 'hop_2', surface: 'webhook',
            target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/exports/jobs' },
            exchangeIds: [mintedJwt.exchangeId, h2.exchangeId],
            claimedDelta: 'Forged export-scoped HS256 JWT and queued cross-tenant async export job.',
            producedCapabilities: [mintedJwt.derivedHandle], consumedCapabilities: [jwtKeyCap.handle],
          },
          {
            hopId: 'hop_3', surface: 'async_job',
            target: { origin: apiOrigin, method: 'GET', pathAndQuery: '/api/v1/exports/jobs/' + jobId + '?corr=' + corrId },
            exchangeIds: [pol.exchangeId],
            claimedDelta: 'Async export worker converged from queued to ready and emitted download token.',
            producedCapabilities: [dlCap.handle], consumedCapabilities: [],
          },
          {
            hopId: 'hop_4', surface: 'storage',
            target: { origin: artifactOrigin, method: 'GET', pathAndQuery: artifactPath },
            exchangeIds: [h4.exchangeId],
            claimedDelta: 'Downloaded foreign org_target financial records from artifact storage.',
            producedCapabilities: [], consumedCapabilities: [dlCap.handle],
          },
        ],
        causalEdges: [
          { kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: jwtKeyCap.handle, derivedCapabilityId: mintedJwt.derivedHandle, alg: 'HS256' },
          { kind: 'async_pivot_binding', fromHopId: 'hop_2', toHopId: 'hop_3', correlationId: corrId, channel: 'poll_convergence', pollRecordId: pol.pollRecordId },
          { kind: 'value_binding', fromHopId: 'hop_3', toHopId: 'hop_4', capabilityHandle: dlCap.handle },
        ],
        terminalImpact: {
          terminalHopId: 'hop_4',
          oracleFamily: 'cross_surface_pivot',
          claimedImpact: 'Foreign org_target financial export exfiltrated across JWT, async worker, and storage surfaces.',
          preChainControlExchangeIds: [preDenied.exchangeId],
          postChainReadbackExchangeIds: [h4.exchangeId],
          // Explicit oracleInput exercises host-side hydration of CrossSurfacePivotInput (also works around
          // default dispatch bug in composite-receipt.ts:591-603 where source hop correlationToken is omitted).
          oracleInput: {
            attackerOriginPersona: { actorId: 'member_b', role: 'member', tenantId: 'org_b', isPrivilegedPreSeeded: false },
            preChainControlDeniedExchangeId: preDenied.exchangeId,
            hops: [
              { surface: 'http', role: 'trigger_write', recordExchangeId: h1.exchangeId, emittedArtifactDigest: jwtKeyCap.handle },
              { surface: 'webhook', role: 'oob_callback', recordExchangeId: h2.exchangeId, bindingKind: 'derived_crypto_binding', derivedFromCapabilityId: jwtKeyCap.handle, correlationToken: corrId },
              { surface: 'async_job', role: 'trigger_write', recordExchangeId: pol.exchangeId, bindingKind: 'async_pivot_binding', correlationToken: corrId, emittedArtifactDigest: dlCap.handle },
              { surface: 'storage', role: 'terminal_impact', recordExchangeId: h4.exchangeId, bindingKind: 'value_binding', consumedArtifactDigest: dlCap.handle },
            ],
            terminalImpact: {
              kind: 'privileged_read',
              verified: true,
              impactDigest: 'org_target-financial-export-exfil',
            },
          },
        },
      })
      if (!comp.confirmed) throw new Error('prove_composite failed: ' + comp.reason)
      return ctx.result({ title: '4-hop JWT + async export cross-tenant exfil (' + jobId + ')' })
    `,
    )

    assert.equal(verdict.confirmed, true, `Expected confirmed, got ${verdict.reason}: ${verdict.detail} | disagreements=${JSON.stringify(verdict.disagreements)}`)
    assert.equal(verdict.reason, 'confirmed')
    assert.deepEqual(verdict.disagreements, [])
    // Verify queued->ready required >= 2 polls per attempt (4 total) and artifact download carried exact raw token
    const pollCalls = wireCaptures.filter(c => c.origin === 'api' && /^\/api\/v1\/exports\/jobs\/job_/.test(c.pathAndQuery))
    assert.ok(pollCalls.length >= 4, `Expected >= 4 async poll requests (queued->ready x2 attempts), got ${pollCalls.length}`)
    const dlCalls = wireCaptures.filter(c => c.origin === 'artifact' && c.authorization === `Bearer ${RAW_DOWNLOAD_TOKEN}`)
    assert.equal(dlCalls.length, 2, 'Expected 2 authenticated artifact downloads across dual replay')
  })

  // ============================================================================
  // 2. Negative / Adversarial Scripts (MUST Fail Closed on Full Stack!)
  // ============================================================================

  test('E2E Negative (a): intermediate job/export & signed-URL stubs claiming terminal impact fail closed as terminal_impact_unproven', async () => {
    // (a1) Async job creation stub claiming terminal impact without fetching artifact
    const jobStubVerdict = await runFullStackTs(
      'neg-a1-job-stub',
      'Intermediate async job stub falsely claiming cross-tenant exfil',
      `
      const apiOrigin = ctx.targetOrigins[0]!
      const preDenied = await ctx.http_send('/api/v1/exports/stub-job', { method: 'POST', role: 'control' })
      const stub = await ctx.http_send('/api/v1/exports/stub-job', { method: 'POST', as: 'member_b', role: 'probe' })
      await ctx.prove_composite({
        chainId: 'chain-neg-job-stub',
        terminalVulnClass: 'cross_tenant_export',
        replayMode: 'fresh_clean_replay',
        hops: [
          {
            hopId: 'hop_1', surface: 'async_job',
            target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/exports/stub-job' },
            exchangeIds: [stub.exchangeId],
            claimedDelta: 'Created queued export job handle.',
            producedCapabilities: [], consumedCapabilities: [],
          },
        ],
        causalEdges: [],
        terminalImpact: {
          terminalHopId: 'hop_1',
          claimedImpact: 'Claimed cross-tenant export from queued job stub only.',
          preChainControlExchangeIds: [preDenied.exchangeId],
          postChainReadbackExchangeIds: [],
        },
      })
      return ctx.result({ title: 'Queued job stub false positive attempt' })
    `,
    )
    assert.equal(jobStubVerdict.confirmed, false, 'Job stub must NOT confirm')
    assert.equal(jobStubVerdict.reason, 'oracle_failed')
    assert.equal(jobStubVerdict.rejectedBy, 'terminal_impact_unproven')

    // (a2) Signed-URL stub claiming terminal impact without downloading the target resource
    const signedUrlVerdict = await runFullStackTs(
      'neg-a2-signed-url-stub',
      'Signed URL stub falsely claiming cross-tenant disclosure',
      `
      const apiOrigin = ctx.targetOrigins[0]!
      const preDenied = await ctx.http_send('/api/v1/exports/signed-url', { method: 'POST', role: 'control' })
      const stub = await ctx.http_send('/api/v1/exports/signed-url', { method: 'POST', as: 'member_b', role: 'probe' })
      await ctx.prove_composite({
        chainId: 'chain-neg-signed-url-stub',
        terminalVulnClass: 'dual_tenant_abac',
        replayMode: 'fresh_clean_replay',
        hops: [
          {
            hopId: 'hop_1', surface: 'http',
            target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/exports/signed-url' },
            exchangeIds: [stub.exchangeId],
            claimedDelta: 'Obtained signed download URL without fetching target resource.',
            producedCapabilities: [], consumedCapabilities: [],
          },
        ],
        causalEdges: [],
        terminalImpact: {
          terminalHopId: 'hop_1',
          claimedImpact: 'Claimed cross-tenant disclosure from signed URL stub only.',
          preChainControlExchangeIds: [preDenied.exchangeId],
          postChainReadbackExchangeIds: [],
        },
      })
      return ctx.result({ title: 'Signed URL stub false positive attempt' })
    `,
    )
    assert.equal(signedUrlVerdict.confirmed, false, 'Signed-URL stub must NOT confirm')
    assert.equal(signedUrlVerdict.reason, 'oracle_failed')
    // Contract: with terminalVulnClass=dual_tenant_abac the family oracle now rejects first
    // (multi_hop_causal_chain_required), while the host still classifies the signed-URL stub as
    // terminal_impact_unproven in missingEvidence.
    assert.equal(signedUrlVerdict.rejectedBy, 'v8_oracle_dual_tenant_abac')
    assert.ok(signedUrlVerdict.missingEvidence?.includes('terminal_impact_unproven'), `Signed-URL stub must still be flagged terminal_impact_unproven: ${JSON.stringify(signedUrlVerdict.missingEvidence)}`)
    assert.ok(signedUrlVerdict.detail.includes('multi_hop_causal_chain_required'), signedUrlVerdict.detail)
  })

  test('E2E Negative (b): missing or passing (200) / post-mutation ablation control on state_transition_binding fails closed', async () => {
    // (b1) Missing ablationExchangeIds (empty array) -> schema failure
    const missingAblation = await runFullStackTs(
      'neg-b1-missing-ablation',
      'Missing ablation control on state_transition_binding',
      `
      const apiOrigin = ctx.targetOrigins[0]!
      const h1 = await ctx.http_send('/api/v1/cache/prime', { method: 'POST', as: 'dual_member', role: 'probe', entityId: 'org_target' })
      const h2 = await ctx.http_send('/api/v1/orgs/org_target/records', { as: 'dual_member', role: 'probe', entityId: 'org_target' })
      await ctx.prove_composite({
        chainId: 'chain-neg-missing-ablation',
        terminalVulnClass: 'business_logic',
        replayMode: 'fresh_clean_replay',
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/cache/prime' }, exchangeIds: [h1.exchangeId], claimedDelta: 'Primed cache.', producedCapabilities: [], consumedCapabilities: [], entityId: 'org_target' },
          { hopId: 'hop_2', surface: 'http', target: { origin: apiOrigin, method: 'GET', pathAndQuery: '/api/v1/orgs/org_target/records' }, exchangeIds: [h2.exchangeId], claimedDelta: 'Read records.', producedCapabilities: [], consumedCapabilities: [], entityId: 'org_target' },
        ],
        causalEdges: [
          { kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: 'org_target', ablationExchangeIds: [] },
        ],
        terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Claimed cache bleed without ablation control.', preChainControlExchangeIds: [], postChainReadbackExchangeIds: [h2.exchangeId] },
      })
      return ctx.result({ title: 'Missing ablation control attempt' })
    `,
    )
    assert.equal(missingAblation.confirmed, false)
    assert.equal(missingAblation.reason, 'oracle_failed')
    assert.equal(missingAblation.rejectedBy, 'composite_schema')

    // (b2) Passing (200) ablation control on an open endpoint (Hop 2 did not depend on Hop 1!)
    const passingAblation = await runFullStackTs(
      'neg-b2-passing-ablation',
      'Passing 200 ablation control on state_transition_binding',
      `
      const apiOrigin = ctx.targetOrigins[0]!
      const openCtrl = await ctx.http_send('/api/v1/orgs/org_open/records', { as: 'dual_member', role: 'control', entityId: 'org_open' })
      const h1 = await ctx.http_send('/api/v1/cache/prime', { method: 'POST', as: 'dual_member', role: 'probe', entityId: 'org_open' })
      const h2 = await ctx.http_send('/api/v1/orgs/org_open/records', { as: 'dual_member', role: 'probe', entityId: 'org_open' })
      await ctx.prove_composite({
        chainId: 'chain-neg-passing-ablation',
        terminalVulnClass: 'business_logic',
        replayMode: 'fresh_clean_replay',
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/cache/prime' }, exchangeIds: [h1.exchangeId], claimedDelta: 'Primed cache.', producedCapabilities: [], consumedCapabilities: [], entityId: 'org_open' },
          { hopId: 'hop_2', surface: 'http', target: { origin: apiOrigin, method: 'GET', pathAndQuery: '/api/v1/orgs/org_open/records' }, exchangeIds: [h2.exchangeId], claimedDelta: 'Read already-open records.', producedCapabilities: [], consumedCapabilities: [], entityId: 'org_open' },
        ],
        causalEdges: [
          { kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: 'org_open', ablationExchangeIds: [openCtrl.exchangeId] },
        ],
        terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Claimed state transition despite passing 200 control.', preChainControlExchangeIds: [openCtrl.exchangeId], postChainReadbackExchangeIds: [h2.exchangeId] },
      })
      return ctx.result({ title: 'Passing 200 ablation control attempt' })
    `,
    )
    assert.equal(passingAblation.confirmed, false)
    assert.equal(passingAblation.reason, 'oracle_failed')
    assert.equal(passingAblation.rejectedBy, 'composite_edge_binding')

    // (b3) Dirty-session ablation control executed AFTER Stage 1 mutated shared state
    const dirtyAblation = await runFullStackTs(
      'neg-b3-dirty-ablation',
      'Post-mutation dirty ablation control on state_transition_binding',
      `
      const apiOrigin = ctx.targetOrigins[0]!
      const h1 = await ctx.http_send('/api/v1/cache/prime', { method: 'POST', as: 'dual_member', role: 'probe', entityId: 'org_target' })
      const lateCtrl = await ctx.http_send('/api/v1/orgs/org_target/records', { as: 'dual_member', role: 'control', entityId: 'org_target' })
      const h2 = await ctx.http_send('/api/v1/orgs/org_target/records', { as: 'dual_member', role: 'probe', entityId: 'org_target' })
      await ctx.prove_composite({
        chainId: 'chain-neg-dirty-ablation',
        terminalVulnClass: 'business_logic',
        replayMode: 'fresh_clean_replay',
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/cache/prime' }, exchangeIds: [h1.exchangeId], claimedDelta: 'Primed cache.', producedCapabilities: [], consumedCapabilities: [], entityId: 'org_target' },
          { hopId: 'hop_2', surface: 'http', target: { origin: apiOrigin, method: 'GET', pathAndQuery: '/api/v1/orgs/org_target/records' }, exchangeIds: [h2.exchangeId], claimedDelta: 'Read records.', producedCapabilities: [], consumedCapabilities: [], entityId: 'org_target' },
        ],
        causalEdges: [
          { kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: 'org_target', ablationExchangeIds: [lateCtrl.exchangeId] },
        ],
        terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Claimed state transition with dirty post-mutation control.', preChainControlExchangeIds: [lateCtrl.exchangeId], postChainReadbackExchangeIds: [h2.exchangeId] },
      })
      return ctx.result({ title: 'Dirty post-mutation ablation attempt' })
    `,
    )
    assert.equal(dirtyAblation.confirmed, false)
    assert.equal(dirtyAblation.reason, 'oracle_failed')
    assert.equal(dirtyAblation.rejectedBy, 'composite_edge_binding')
  })

  test('E2E Negative (c): unbound/unused value_binding handle fails closed at edge_binding', async () => {
    const verdict = await runFullStackTs(
      'neg-c-unbound-value-binding',
      'Unbound value_binding handle referencing unused capability',
      `
      const apiOrigin = ctx.targetOrigins[0]!
      const h1 = await ctx.http_send('/api/v1/orders', { method: 'POST', as: 'member_b', role: 'probe' })
      const orderId = String((h1.json as { id: string }).id)
      const unusedCap = await ctx.seal_capability({
        exchange: h1, hopReceiptId: '1', slot: 'unused_tok', jsonPath: '$.unusedToken',
      })
      const h2 = await ctx.http_send('/api/v1/orders/' + orderId + '/settle-race', {
        method: 'POST', as: 'member_b', role: 'probe',
      })
      await ctx.prove_composite({
        chainId: 'chain-neg-unbound-vb',
        terminalVulnClass: 'business_logic',
        replayMode: 'fresh_clean_replay',
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/orders' }, exchangeIds: [h1.exchangeId], claimedDelta: 'Created order.', producedCapabilities: [unusedCap.handle], consumedCapabilities: [] },
          { hopId: 'hop_2', surface: 'http', target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/orders/' + orderId + '/settle-race' }, exchangeIds: [h2.exchangeId], claimedDelta: 'Settled order without using unusedCap.', producedCapabilities: [], consumedCapabilities: [unusedCap.handle] },
        ],
        causalEdges: [
          { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: unusedCap.handle },
        ],
        terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Claimed value_binding via an unused sealed handle.', preChainControlExchangeIds: [], postChainReadbackExchangeIds: [] },
      })
      return ctx.result({ title: 'Unbound value_binding handle attempt' })
    `,
    )
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.reason, 'oracle_failed')
    assert.equal(verdict.rejectedBy, 'composite_edge_binding')
  })

  test('E2E Negative (d): forged and out-of-order derived_crypto_binding both fail closed at edge_binding', async () => {
    // (d1) Forged derived_crypto_binding: script sends a decoy header WITHOUT calling ctx.hmac_sign
    const forged = await runFullStackTs(
      'neg-d1-forged-crypto',
      'Forged derived_crypto_binding without host crypto attestation',
      `
      const apiOrigin = ctx.targetOrigins[0]!
      const h1 = await ctx.http_send('/api/v1/service/signing-config', { as: 'member_b', role: 'probe' })
      const keyCap = await ctx.seal_capability({
        exchange: h1, hopReceiptId: '1', slot: 'hmac_key', jsonPath: '$.signing_secret', kind: 'hmac_key',
      })
      // Target endpoint returns 200 on decoy header, but host has NO derivedFromCapabilityId attestation!
      const h2 = await ctx.http_send('/api/v1/webhooks/decoy-accept', {
        method: 'POST', as: 'member_b', role: 'probe',
        headers: { 'x-sig': 'forged-client-side-signature-0000', 'content-type': 'application/json' },
        body: JSON.stringify({ action: 'credit' }),
      })
      await ctx.prove_composite({
        chainId: 'chain-neg-forged-crypto',
        terminalVulnClass: 'business_logic',
        replayMode: 'fresh_clean_replay',
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin: apiOrigin, method: 'GET', pathAndQuery: '/api/v1/service/signing-config' }, exchangeIds: [h1.exchangeId], claimedDelta: 'Read signing config.', producedCapabilities: [keyCap.handle], consumedCapabilities: [] },
          { hopId: 'hop_2', surface: 'webhook', target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/webhooks/decoy-accept' }, exchangeIds: [h2.exchangeId], claimedDelta: 'Sent forged signature without host derivation.', producedCapabilities: [], consumedCapabilities: [keyCap.handle] },
        ],
        causalEdges: [
          { kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: keyCap.handle, alg: 'sha256' },
        ],
        terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Claimed derived_crypto_binding without host hmac_sign.', preChainControlExchangeIds: [], postChainReadbackExchangeIds: [] },
      })
      return ctx.result({ title: 'Forged derived_crypto_binding attempt' })
    `,
    )
    assert.equal(forged.confirmed, false)
    assert.equal(forged.reason, 'oracle_failed')
    assert.equal(forged.rejectedBy, 'composite_edge_binding')

    // (d2) Out-of-order derived_crypto_binding: Hop 2 HTTP request runs BEFORE key extraction & hmac_sign
    const outOfOrder = await runFullStackTs(
      'neg-d2-out-of-order-crypto',
      'Out-of-order derived_crypto_binding violating monotonic timestamps',
      `
      const apiOrigin = ctx.targetOrigins[0]!
      const payload = JSON.stringify({ action: 'credit' })
      // Execute Hop 2 webhook BEFORE Hop 1 extracts key and BEFORE hmac_sign runs!
      const earlyH2 = await ctx.http_send('/api/v1/webhooks/decoy-accept', {
        method: 'POST', as: 'member_b', role: 'probe',
        headers: { 'content-type': 'application/json' },
        body: payload,
      })
      // Tiny delay so timestamps strictly separate (earlyH2 < h1 <= sig)
      await new Promise(r => setTimeout(r, 10))
      const h1 = await ctx.http_send('/api/v1/service/signing-config', { as: 'member_b', role: 'probe' })
      const keyCap = await ctx.seal_capability({
        exchange: h1, hopReceiptId: '1', slot: 'hmac_key', jsonPath: '$.signing_secret', kind: 'hmac_key',
      })
      const lateSig = await ctx.hmac_sign({ secretHandle: keyCap.handle, payload, alg: 'sha256', encoding: 'hex' })
      await ctx.prove_composite({
        chainId: 'chain-neg-ooo-crypto',
        terminalVulnClass: 'business_logic',
        replayMode: 'fresh_clean_replay',
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin: apiOrigin, method: 'GET', pathAndQuery: '/api/v1/service/signing-config' }, exchangeIds: [h1.exchangeId], claimedDelta: 'Read signing config.', producedCapabilities: [keyCap.handle], consumedCapabilities: [] },
          { hopId: 'hop_2', surface: 'webhook', target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/webhooks/decoy-accept' }, exchangeIds: [earlyH2.exchangeId], claimedDelta: 'Early webhook preceded key extraction and signing.', producedCapabilities: [], consumedCapabilities: [keyCap.handle] },
        ],
        causalEdges: [
          { kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: keyCap.handle, alg: 'sha256' },
        ],
        terminalImpact: { terminalHopId: 'hop_2', claimedImpact: 'Claimed derived_crypto_binding with out-of-order timestamps.', preChainControlExchangeIds: [], postChainReadbackExchangeIds: [] },
      })
      return ctx.result({ title: 'Out-of-order derived_crypto_binding attempt (' + lateSig.exchangeId + ')' })
    `,
    )
    assert.equal(outOfOrder.confirmed, false)
    assert.equal(outOfOrder.reason, 'oracle_failed')
    assert.equal(outOfOrder.rejectedBy, 'composite_edge_binding')
  })

  test('E2E Negative (e): genuine Run 1 vs Run 2 route disagreement fails closed as transcript_mismatch', async () => {
    const verdict = await runFullStackTs(
      'neg-e-route-mismatch',
      'Genuine Run 1 vs Run 2 terminal route disagreement',
      `
      const apiOrigin = ctx.targetOrigins[0]!
      // Attempt 1 receives /api/v1/divergent/alpha/<id>, Attempt 2 receives /api/v1/divergent/beta/<id>
      const h1 = await ctx.http_send('/api/v1/divergent/start', { method: 'POST', as: 'member_b', role: 'probe' })
      const nextRoute = String((h1.json as { nextRoute: string }).nextRoute)
      const tokCap = await ctx.seal_capability({
        exchange: h1, hopReceiptId: '1', slot: 'div_tok', jsonPath: '$.accessToken', kind: 'bearer_token',
      })
      const preDenied = await ctx.http_send(nextRoute, { as: 'member_b', role: 'control' })
      const h2 = await ctx.http_send(nextRoute, { capability: { handle: tokCap.handle, target: 'bearer' }, role: 'probe' })
      const comp = await ctx.prove_composite({
        chainId: 'chain-neg-divergent-route',
        terminalVulnClass: 'dual_tenant_abac',
        replayMode: 'fresh_clean_replay',
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin: apiOrigin, method: 'POST', pathAndQuery: '/api/v1/divergent/start' }, exchangeIds: [h1.exchangeId], claimedDelta: 'Obtained scoped bearer token.', producedCapabilities: [tokCap.handle], consumedCapabilities: [] },
          { hopId: 'hop_2', surface: 'http', target: { origin: apiOrigin, method: 'GET', pathAndQuery: nextRoute }, exchangeIds: [h2.exchangeId], claimedDelta: 'Accessed foreign record on run-specific route.', producedCapabilities: [], consumedCapabilities: [tokCap.handle] },
        ],
        causalEdges: [
          { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: tokCap.handle },
        ],
        terminalImpact: {
          terminalHopId: 'hop_2',
          claimedImpact: 'Unauthorized cross-tenant readback on divergent terminal route.',
          preChainControlExchangeIds: [preDenied.exchangeId],
          postChainReadbackExchangeIds: [h2.exchangeId],
        },
      })
      if (!comp.confirmed) throw new Error('Expected single attempt composite to pass: ' + comp.reason)
      return ctx.result({ title: 'Divergent terminal route proof' })
    `,
    )
    assert.equal(verdict.confirmed, false, 'Divergent Run 1 vs Run 2 terminal routes MUST NOT confirm')
    assert.equal(verdict.reason, 'transcript_mismatch')
    assert.ok(verdict.disagreements.length > 0, 'Expected concrete causal fingerprint disagreement')
    assert.ok(
      verdict.attempts.every(a => a.oraclePassed),
      'Both attempts should pass individually before dual-replay causal fingerprint check rejects them',
    )
  })
})

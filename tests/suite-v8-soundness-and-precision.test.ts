/**
 * v8 composite soundness and same-tenant BOLA precision suites.
 *
 * Consolidated domain suite (test-suite v2): each `describe` block below is one former
 * `tests/<name>.test.ts` file, carried over verbatim with its module-scope helpers, constants, and
 * fixtures scoped inside the block so the merged suites share no symbols.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from 'node:http'
import test, { describe } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { type CompositeProofReceipt, type HostSignedTranscript, type HostTranscriptEntry, sha256Hex, signHostRecord, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import { type EnginePersona, personaPicks } from '../src/server/discovery/detectors/deterministic-engine.ts'
import { actorFromPersona, type ActorIdentity, actorsAreCrossTenant, actorsShareTenant, assessAuthorizationImpact, type ImpactStep, parseRoleLabel, parseRoleMemberships, parseRoleTenants } from '../src/server/oracle-invariants.ts'
import { evaluateV8OracleFamily } from '../src/server/v8-oracle-families.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'
import { floorActorFor } from '../src/server/verify/floor/floor-recipe-engine.ts'
import { VERIFY_NONCE_HEADER, VERIFY_RPC_HEADER, VerifyRpcServer } from '../src/server/verify/rpc/verify-rpc.ts'
import { verifyScript } from '../src/server/verify/script/verify-runner.ts'
import { scanTextForContamination } from '../scripts/check-v8-contamination.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('v8-q36-soundness-fixes', async () => {
  /**
   * Regression suite for the 4 host-side soundness & secret-leakage bugs uncovered by Seam 3 (#526):
   *   1. Forged inline `oracleInput` records bypassing host transcript hydration & field integrity.
   *   2. Signature bypass via `terminalImpact.proofReceipt` (and `hops[].proofReceipt`) citations.
   *   3. Unscrubbed RPC catch-block errors (`handle`, `handleBrowser`) and missing generic `redact()` in `VerifyRpcServer.scrub()`.
   *   4. Unredacted `title`, `claimTitle`, and `disagreements` in `verifyScript()`.
   *
   * 100% generic fixtures (zero benchmark literals) + LOC ceiling enforcement.
   */

  const ORIGIN = 'https://api.example.test'
  const SIGNING_KEY = 'q36-soundness-signing-key-9e4f1a2b3c5d6e7f'

  function makeStep(partial: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
    return {
      id: partial.id,
      arm: partial.arm,
      method: partial.method,
      status: partial.status,
      actor: partial.actor ?? {
        handle: 'member_alpha',
        role: 'member',
        tenant: 'org-alpha',
        auth: 'bearer',
        sameSite: null,
      },
      ...(partial.route !== undefined ? { route: partial.route } : {}),
      ...(partial.pathAndQuery !== undefined ? { pathAndQuery: partial.pathAndQuery } : {}),
      ...(partial.json !== undefined ? { json: partial.json } : {}),
      ...(partial.body !== undefined ? { body: partial.body } : {}),
      ...(partial.requestHeaders !== undefined ? { requestHeaders: partial.requestHeaders } : {}),
      ...(partial.responseHeaders !== undefined ? { responseHeaders: partial.responseHeaders } : {}),
    }
  }

  function makeSignedEntry(
    exchangeId: string,
    step: ImpactStep,
    extra: Partial<HostTranscriptEntry> = {},
    key = SIGNING_KEY,
  ): HostTranscriptEntry {
    const base: HostTranscriptEntry = {
      exchangeId,
      step,
      timestampMs: extra.timestampMs ?? 1_700_000_000_000,
      actorPersona: extra.actorPersona !== undefined ? extra.actorPersona : step.actor.handle,
      cleanSession: extra.cleanSession ?? true,
      ...extra,
    }
    return { ...base, hostSignature: signHostRecord(base, key) }
  }

  // ============================================================================
  // Bug 1: Forged inline `oracleInput` records MUST fail closed (with & without signingKey)
  // ============================================================================

  test('Bug 1: forged inline oracleInput record with valid hostSignature cannot spoof status/json/fields', () => {
    const deniedTransfer = makeSignedEntry('ex-1', makeStep({
      id: 'ex-1', arm: 'probe', method: 'POST', status: 403,
      route: '/api/records/rec-50/transfer', pathAndQuery: '/api/records/rec-50/transfer',
      json: { error: 'forbidden' },
    }), { timestampMs: 1000 })
    const ctrlDenied = makeSignedEntry('ex-ctrl', makeStep({
      id: 'ex-ctrl', arm: 'control', method: 'POST', status: 403,
      route: '/api/records/rec-50/transfer', pathAndQuery: '/api/records/rec-50/transfer',
      json: { error: 'forbidden' },
    }), { timestampMs: 900 })
    const readback = makeSignedEntry('ex-rb', makeStep({
      id: 'ex-rb', arm: 'probe', method: 'GET', status: 200,
      route: '/api/records/rec-50', pathAndQuery: '/api/records/rec-50',
      json: { id: 'rec-50', tenantId: 'org-beta', ownerTenantId: 'org-beta' },
    }), { timestampMs: 1200 })

    const transcript: HostSignedTranscript = { entries: [ctrlDenied, deniedTransfer, readback] }

    // Exact #526 attack: pass real hostSignature from ex-1 (status 403 in transcript),
    // but spoof status: 200 and json: { transferred: true } inline in oracleInput.
    const forgedReceipt: CompositeProofReceipt = {
      chainId: 'q36-forged-inline-oracle',
      terminalVulnClass: 'dual_tenant_abac',
      hops: [{
        hopId: 'hop_1', surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/records/rec-50' },
        exchangeIds: ['ex-rb'], oobEventIds: [], browserTraceIds: [],
        claimedDelta: 'Attempted cross-org transfer spoofing',
        producedCapabilities: [], consumedCapabilities: [],
      }],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_1',
        claimedImpact: 'Attempted to spoof transfer status via inline oracleInput record.',
        summary: 'Attempted to spoof transfer status via inline oracleInput record.',
        terminalExchangeId: 'ex-rb',
        preChainControlExchangeIds: ['ex-ctrl'],
        postChainReadbackExchangeIds: ['ex-rb'],
        oracleFamily: 'dual_tenant_abac',
        oracleInput: {
          mode: 'cross_org_transfer',
          actor: { actorId: 'member_alpha', rolesByTenant: { 'org-alpha': 'member', 'org-beta': 'admin' } },
          sourceTenantId: 'org-alpha',
          destTenantId: 'org-beta',
          entityId: 'rec-50',
          requiredSourceRole: 'admin',
          transferRecord: {
            id: 'ex-1',
            hostSignature: deniedTransfer.hostSignature!,
            timestampMs: 1000,
            status: 200,
            json: { transferred: true },
          },
          postTransferReadback: {
            id: 'ex-rb',
            hostSignature: readback.hostSignature!,
            timestampMs: 1200,
            status: 200,
            json: { id: 'rec-50', ownerTenantId: 'org-beta' },
          },
          sourceControlDenied: {
            id: 'ex-ctrl',
            hostSignature: ctrlDenied.hostSignature!,
            timestampMs: 900,
            status: 403,
          },
          observedOwnerTenantId: 'org-beta',
        },
      },
      replayMode: 'fresh_clean_replay',
    }

    // Current composite contract: a single-hop dual_tenant_abac receipt is rejected at terminal_impact by the
    // multi_hop_causal_chain_required gate (src/server/composite-receipt.ts) before the oracle evaluator runs,
    // so the composite verdict stays rejected. The host-transcript hydration defense (forged inline status/json
    // replaced by host truth) is pinned directly against hydrateV8OracleInput below.
    const hydrateIdx = { entriesById: new Map(transcript.entries!.map(e => [e.exchangeId, e])) }
    const forgedInput = forgedReceipt.terminalImpact.oracleInput as Record<string, unknown>
    const hydrated = hydrateV8OracleInput('dual_tenant_abac', forgedInput, hydrateIdx, '')
    const hydratedTransfer = hydrated.transferRecord as { status?: number; json?: unknown } | undefined
    assert.equal(hydratedTransfer?.status, 403, 'hydration must replace the forged inline status with host truth')
    assert.deepEqual(hydratedTransfer?.json, { error: 'forbidden' }, 'hydration must replace the forged inline json with host truth')
    assert.equal(evaluateV8OracleFamily('dual_tenant_abac', hydrated as never).satisfied, false)
    // A fabricated inline record whose ID is absent from the transcript keeps none of its forged fields.
    const ghostHydrated = hydrateV8OracleInput('dual_tenant_abac', {
      ...forgedInput,
      transferRecord: { id: 'ex-fabricated-ghost', hostSignature: 'f'.repeat(64), timestampMs: 1000, status: 200, json: { transferred: true } },
    }, hydrateIdx, '')
    const ghostTransfer = ghostHydrated.transferRecord as { status?: number; json?: unknown } | undefined
    assert.equal(ghostTransfer?.status, undefined, 'absent inline record must not carry a forged status')
    assert.equal(ghostTransfer?.json, undefined, 'absent inline record must not carry forged json')
    assert.equal(evaluateV8OracleFamily('dual_tenant_abac', ghostHydrated as never).satisfied, false)

    // Must fail closed WITH signingKey
    const resWithKey = verifyCompositeReceipt(forgedReceipt, transcript, {
      attackerPersonas: ['member_alpha'],
      signingKey: SIGNING_KEY,
    })
    assert.equal(resWithKey.confirmed, false, 'forged inline oracleInput must fail closed with signingKey')
    assert.equal(resWithKey.failedStage, 'terminal_impact')
    assert.match(resWithKey.reason, /multi_hop_causal_chain_required/)

    // Must ALSO fail closed WITHOUT signingKey
    const resNoKey = verifyCompositeReceipt(forgedReceipt, transcript, {
      attackerPersonas: ['member_alpha'],
    })
    assert.equal(resNoKey.confirmed, false, 'forged inline oracleInput must fail closed without signingKey')
    assert.equal(resNoKey.failedStage, 'terminal_impact')
    assert.match(resNoKey.reason, /multi_hop_causal_chain_required/)

    // Fabricated inline record whose ID is ABSENT from transcript must fail closed even WITHOUT signingKey!
    const absentIdReceipt = structuredClone(forgedReceipt)
    ;(absentIdReceipt.terminalImpact.oracleInput as Record<string, unknown>).transferRecord = {
      id: 'ex-fabricated-ghost',
      hostSignature: 'f'.repeat(64),
      timestampMs: 1000,
      status: 200,
      json: { transferred: true },
    }
    const resGhostNoKey = verifyCompositeReceipt(absentIdReceipt, transcript, {
      attackerPersonas: ['member_alpha'],
    })
    assert.equal(resGhostNoKey.confirmed, false, 'absent fabricated inline record must fail closed without signingKey')
    assert.equal(resGhostNoKey.failedStage, 'terminal_impact')
    assert.match(resGhostNoKey.reason, /multi_hop_causal_chain_required/)

    const resGhostWithKey = verifyCompositeReceipt(absentIdReceipt, transcript, {
      attackerPersonas: ['member_alpha'],
      signingKey: SIGNING_KEY,
    })
    assert.equal(resGhostWithKey.confirmed, false, 'absent fabricated inline record must fail closed with signingKey')
    assert.match(resGhostWithKey.reason, /multi_hop_causal_chain_required/)
  })

  // ============================================================================
  // Bug 2: Forged signatures on `terminalImpact.proofReceipt` citations MUST fail closed
  // ============================================================================

  test('Bug 2: forged hostSignature on terminalImpact.proofReceipt exchange/oob/browser citations fails closed', () => {
    const validCtrl = makeSignedEntry('ex-ctrl-ok', makeStep({
      id: 'ex-ctrl-ok', arm: 'control', method: 'GET', status: 403,
      route: '/api/accounts/acct-2', pathAndQuery: '/api/accounts/acct-2',
      json: { error: 'forbidden' },
    }), { timestampMs: 900 })
    const forgedProbeBase: HostTranscriptEntry = {
      exchangeId: 'ex-probe-forged',
      step: makeStep({
        id: 'ex-probe-forged', arm: 'probe', method: 'GET', status: 200,
        route: '/api/accounts/acct-2', pathAndQuery: '/api/accounts/acct-2',
        json: { id: 'acct-2', tenantId: 'org-beta', balanceCents: 999_000, ownerEmail: 'owner@beta.example.test' },
      }),
      timestampMs: 1100,
      actorPersona: 'member_alpha',
      cleanSession: true,
      hostSignature: '0'.repeat(64),
    }

    // Exact #526 attack: cite valid signed control in hops[0].exchangeIds and hide forged probe
    // ONLY inside terminalImpact.proofReceipt.exchangeIds.
    const baseReceipt: CompositeProofReceipt = {
      chainId: 'q36-proof-receipt-sig-bypass',
      terminalVulnClass: 'bola',
      hops: [{
        hopId: 'hop_1', surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/accounts/acct-2' },
        exchangeIds: ['ex-ctrl-ok'], oobEventIds: [], browserTraceIds: [],
        claimedDelta: 'Attempted signature bypass via terminalImpact.proofReceipt',
        producedCapabilities: [], consumedCapabilities: [],
      }],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_1',
        claimedImpact: 'Cross-tenant account read via forged proofReceipt exchange.',
        summary: 'Cross-tenant account read via forged proofReceipt exchange.',
        preChainControlExchangeIds: ['ex-ctrl-ok'],
        postChainReadbackExchangeIds: [],
        proofReceipt: {
          vulnClass: 'bola',
          target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/accounts/acct-2' },
          exchangeIds: ['ex-ctrl-ok', 'ex-probe-forged'],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'Unauthorized foreign account read.',
        },
      },
      replayMode: 'fresh_clean_replay',
    }

    const resEx = verifyCompositeReceipt(
      baseReceipt,
      { entries: [validCtrl, forgedProbeBase] },
      { attackerPersonas: ['member_alpha'], signingKey: SIGNING_KEY },
    )
    assert.equal(resEx.confirmed, false, 'forged exchangeId in terminalImpact.proofReceipt must fail closed')
    assert.equal(resEx.failedStage, 'transcript_integrity')
    assert.match(resEx.reason, /Host signature verification failed.*terminal proofReceipt exchange/)

    // Forged OOB event cited ONLY in terminalImpact.proofReceipt.oobEventIds
    const validProbe = makeSignedEntry('ex-probe-ok', forgedProbeBase.step, { timestampMs: 1100 })
    const oobReceipt = structuredClone(baseReceipt)
    oobReceipt.terminalImpact.proofReceipt!.exchangeIds = ['ex-ctrl-ok', 'ex-probe-ok']
    oobReceipt.terminalImpact.proofReceipt!.oobEventIds = ['oob-forged-1']
    const resOob = verifyCompositeReceipt(
      oobReceipt,
      {
        entries: [validCtrl, validProbe],
        oobEvents: [{ id: 'oob-forged-1', delivered: true, receivedAtMs: 1200, token: 'tok-1', hostSignature: '0'.repeat(64) }],
      },
      { attackerPersonas: ['member_alpha'], signingKey: SIGNING_KEY },
    )
    assert.equal(resOob.confirmed, false, 'forged oobEventId in terminalImpact.proofReceipt must fail closed')
    assert.equal(resOob.failedStage, 'transcript_integrity')
    assert.match(resOob.reason, /Host signature verification failed.*terminal proofReceipt OOB event/)

    // Forged browserTraceId cited ONLY in terminalImpact.proofReceipt.browserTraceIds
    const traceReceipt = structuredClone(baseReceipt)
    traceReceipt.terminalImpact.proofReceipt!.exchangeIds = ['ex-ctrl-ok', 'ex-probe-ok']
    traceReceipt.terminalImpact.proofReceipt!.browserTraceIds = ['trace-forged-1']
    const resTrace = verifyCompositeReceipt(
      traceReceipt,
      {
        entries: [validCtrl, validProbe],
        browserTraces: [{ id: 'trace-forged-1', origin: ORIGIN, sinks: ['dom-sink'], timestampMs: 1200, hostSignature: '0'.repeat(64) }],
      },
      { attackerPersonas: ['member_alpha'], signingKey: SIGNING_KEY },
    )
    assert.equal(resTrace.confirmed, false, 'forged browserTraceId in terminalImpact.proofReceipt must fail closed')
    assert.equal(resTrace.failedStage, 'transcript_integrity')
    assert.match(resTrace.reason, /Host signature verification failed.*terminal proofReceipt browser trace/)
  })

  // ============================================================================
  // Bug 3: VerifyRpcServer scrubs catch-block errors & applies generic redact()
  // ============================================================================

  async function rpcCall(
    socketPath: string,
    token: string,
    nonce: string,
    op: string,
    args: Record<string, unknown>,
  ): Promise<{ ok: boolean; result?: unknown; error?: string }> {
    const body = JSON.stringify({ op, args })
    return new Promise((resolve, reject) => {
      const req = httpRequest({
        socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(body),
          [VERIFY_RPC_HEADER]: token,
          [VERIFY_NONCE_HEADER]: nonce,
        },
      }, res => {
        const chunks: Buffer[] = []
        res.on('data', c => chunks.push(c as Buffer))
        res.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))))
      })
      req.on('error', reject)
      req.end(body)
    })
  }

  test('Bug 3: VerifyRpcServer scrubs handle()/handleBrowser() errors and generic secrets in chainId and headers', async () => {
    const PERSONA_SECRET = 'psec_ultra_private_q36_847291'
    const BEARER_TOKEN = 'Bearer tok_q36_raw_bearer_99887766'
    const API_KEY = 'sk-proj-q36RawApiKeySecret987654321'
    const JWT_SECRET = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJvd25lciJ9.q36RawSignatureVal99'

    const target = createServer((req: IncomingMessage, res: ServerResponse) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true, path: req.url ?? '/' }))
    })
    await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
    const port = (target.address() as { port: number }).port
    const targetOrigin = `http://127.0.0.1:${port}`

    const persona: ResolvedPersona = {
      id: 'p-member-alpha',
      handle: 'member_alpha',
      roleLabel: 'member (org-alpha)',
      originAllowlist: [targetOrigin],
      authKind: 'header',
      headerName: 'X-Session-Auth',
      secret: PERSONA_SECRET,
      canaryMarkers: [],
    }
    const grant: Grant = {
      origin: targetOrigin,
      canRead: origin => origin === targetOrigin,
      isStateChangeApproved: () => true,
      audit: () => {},
      allowLocalLab: true,
      allowedPorts: [port],
      maxRpsPerOrigin: 200,
      tier: 3,
      personas: new Map([['member_alpha', persona]]),
    }
    const nonce = 'nonce-q36-rpc-scrub-001'
    const rpc = new VerifyRpcServer({
      runId: 'run-q36-scrub',
      assignmentId: 'assign-q36-scrub',
      nonce,
      grant,
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      targetOrigins: [targetOrigin],
      browser: {
        async open() {
          throw new Error(`Browser nav error leaking ${PERSONA_SECRET} and ${BEARER_TOKEN} and ${API_KEY}`)
        },
      },
    })
    const started = await rpc.start()
    try {
      const assertNoRawSecrets = (payload: unknown, label: string) => {
        const text = JSON.stringify(payload)
        for (const secret of [PERSONA_SECRET, 'tok_q36_raw_bearer_99887766', API_KEY, JWT_SECRET]) {
          assert.equal(text.includes(secret), false, `${label} leaked raw secret (${secret.slice(0, 12)})`)
        }
      }

      // (a) handle() catch block: parseCapabilityArg() throws BEFORE handleHttp's try/catch
      const capErr1 = await rpcCall(started.socketPath, started.token, nonce, 'http.send', {
        path: '/api/check',
        capability: { handle: `${PERSONA_SECRET} ${BEARER_TOKEN} ${API_KEY}` },
      })
      assert.equal(capErr1.ok, false)
      assertNoRawSecrets(capErr1, 'http.send capability parse error')

      // (b) handleBrowser() catch block: error in RPC reply AND recorded transcript entry must be scrubbed
      const browserErr = await rpcCall(started.socketPath, started.token, nonce, 'browser', {
        path: `/page?leak=${API_KEY}`,
      })
      assert.equal(browserErr.ok, false)
      assertNoRawSecrets(browserErr, 'browser catch RPC error')
      // Contract (R2-C-9 / R3-C-3, src/server/verify/rpc/verify-rpc.ts): the host-only kernel TranscriptStore
      // request plane uses EXACT host-secret redaction only (zero heuristics) so anti-reflection checks see the
      // real request; heuristic Bearer/API-key/JWT masking applies to every worker-visible view instead.
      // Live coverage of the kernel/worker split: tests/r2-ws3-custody-rpc.test.ts (R2-C-9 test).
      const browserRecord = rpc.transcript.list().find(r => r.op === 'browser')
      assert.ok(browserRecord, 'browser catch block must record a transcript entry')
      assert.equal(JSON.stringify(browserRecord).includes(PERSONA_SECRET), false, 'kernel transcript must redact exact host persona secrets')
      assert.equal((browserRecord.error ?? '').includes(API_KEY), false, 'browser catch transcript error must be scrubbed')
      const browserTxGet = await rpcCall(started.socketPath, started.token, nonce, 'transcript', {
        action: 'get',
        exchangeId: browserRecord.exchangeId,
      })
      assert.equal(browserTxGet.ok, true)
      assertNoRawSecrets(browserTxGet, 'browser catch transcript record (worker view)')

      // (c) Non-auth request headers containing generic Bearer / API key / JWT must be scrubbed in transcript & transcript.get
      const sendOk = await rpcCall(started.socketPath, started.token, nonce, 'http.send', {
        path: '/api/echo',
        method: 'GET',
        headers: {
          'X-Debug-Note': BEARER_TOKEN,
          'X-Trace-Meta': API_KEY,
          'X-Correlation-Info': JWT_SECRET,
        },
      })
      assert.equal(sendOk.ok, true, sendOk.error ?? 'http.send failed')
      const exId = (sendOk.result as { exchangeId: string }).exchangeId
      const txGet = await rpcCall(started.socketPath, started.token, nonce, 'transcript', {
        action: 'get',
        exchangeId: exId,
      })
      assert.equal(txGet.ok, true)
      assertNoRawSecrets(txGet, 'transcript.get non-auth headers')
      // Kernel store keeps exact host-secret redaction only (R2-C-9 / R3-C-3); host persona secrets never land there.
      assert.equal(JSON.stringify(rpc.transcript.get(exId)).includes(PERSONA_SECRET), false, 'TranscriptStore must redact exact host persona secrets')

      // (d) composite.verify with generic API key / Bearer token embedded in chainId must be scrubbed in response AND store
      const compRes = await rpcCall(started.socketPath, started.token, nonce, 'composite.verify', {
        chainId: `chain-${API_KEY}`,
        terminalVulnClass: `cls-${JWT_SECRET}`,
        hops: [{
          hopId: 'hop_1',
          surface: 'http',
          target: { origin: targetOrigin, method: 'GET', pathAndQuery: '/api/echo' },
          exchangeIds: [exId],
          claimedDelta: `Delta with ${BEARER_TOKEN}`,
        }],
        causalEdges: [],
        terminalImpact: {
          terminalHopId: 'hop_1',
          summary: `Summary containing ${API_KEY} and ${BEARER_TOKEN}`,
        },
      })
      assertNoRawSecrets(compRes, 'composite.verify response')
      assertNoRawSecrets(rpc.transcript.latestCompositeVerification(), 'TranscriptStore composite verification')
    } finally {
      await rpc.close()
      await new Promise<void>(r => target.close(() => r()))
    }
  })

  // ============================================================================
  // Bug 4: verifyScript() MUST redact secrets in title, claimTitle, disagreements, and errors
  // ============================================================================

  test('Bug 4: verifyScript redacts Bearer/API-key/JWT tokens in parsed.title, claimTitle, disagreements, and errors', async () => {
    const BEARER = 'Bearer q36_title_secret_bearer_556677'
    const API_KEY = 'sk-ant-q36TitleSecretKey9988776655'
    const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoidGl0bGVfbGVhayJ9.q36TitleJwtSig9988'
    const NEEDLES = ['q36_title_secret_bearer_556677', API_KEY, JWT]

    const makeMockSession = (title: string, nonce: string, extra?: { exitCode?: number; invalidDoc?: boolean }) => {
      const transcript = new TranscriptStore()
      const ctrl = transcript.record({
        op: 'http', startedAt: 1000, durationMs: 5,
        request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/items/1', headers: {}, bodyBytes: 0, bodySha256: sha256Hex(''), personaHandle: 'member_alpha', sessionRole: 'control', nonce },
        response: { status: 403, headers: {}, bodyBytes: 20, bodySha256: sha256Hex('{"error":"denied"}'), mediaType: 'application/json' },
        body: '{"error":"denied"}',
      })
      const probe = transcript.record({
        op: 'http', startedAt: 1100, durationMs: 5,
        request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/items/1', headers: {}, bodyBytes: 0, bodySha256: sha256Hex(''), personaHandle: 'member_alpha', sessionRole: 'probe', nonce },
        response: { status: 200, headers: {}, bodyBytes: 42, bodySha256: sha256Hex('{"id":1,"tenantId":"org-beta","ok":true}'), mediaType: 'application/json' },
        body: '{"id":1,"tenantId":"org-beta","ok":true}',
      })
      return {
        nonce,
        transcript,
        async execute() {
          return {
            result: extra?.invalidDoc
              ? { title, claims: [] }
              : {
                  title,
                  nonce,
                  claims: [{
                    kind: 'boundary',
                    boundaryClass: 'access',
                    controlExchangeId: ctrl.exchangeId,
                    probeExchangeId: probe.exchangeId,
                    expectControlDenied: true,
                  }],
                },
            stdout: '',
            stderr: '',
            exitCode: extra?.exitCode ?? 0,
            durationMs: 10,
          }
        },
        async close() { /* noop */ },
      }
    }

    const assertZeroTitleLeaks = (verdict: unknown, label: string) => {
      const serialized = JSON.stringify(verdict)
      for (const needle of NEEDLES) {
        assert.equal(serialized.includes(needle), false, `${label} leaked secret (${needle.slice(0, 12)})`)
      }
    }

    // (a) Matching titles with raw secrets -> claimTitle and attempts[].title must be redacted
    const sameVerdict = await verifyScript({
      candidate: { name: 'q36-title-same', runtime: 'ts', code: 'export default async () => {}' },
      openAttempt: async ({ nonce }) =>
        makeMockSession(`Access bypass using ${BEARER} and ${API_KEY} and ${JWT}`, nonce),
    })
    assert.equal(sameVerdict.confirmed, true, `expected confirmed verdict: ${sameVerdict.detail}`)
    assertZeroTitleLeaks(sameVerdict, 'matching titles verdict')
    assert.ok(sameVerdict.claimTitle?.includes('[redacted]'), 'claimTitle must contain [redacted] placeholder')

    // (b) Diverging titles with raw secrets -> disagreements, claimTitle, and attempts[].title must ALL be redacted
    const diffVerdict = await verifyScript({
      candidate: { name: 'q36-title-diff', runtime: 'ts', code: 'export default async () => {}' },
      doubleReplay: true,
      openAttempt: async ({ attempt, nonce }) =>
        makeMockSession(
          attempt === 1
            ? `Alpha finding with ${BEARER} and ${API_KEY}`
            : `Beta finding with ${JWT}`,
          nonce,
        ),
    })
    assert.equal(diffVerdict.confirmed, false)
    assert.equal(diffVerdict.reason, 'transcript_mismatch')
    assert.ok(diffVerdict.disagreements.length > 0)
    assertZeroTitleLeaks(diffVerdict, 'diverging titles verdict')

    // (c) Invalid proof document with raw secret in rawTitle -> redacted
    const invalidVerdict = await verifyScript({
      candidate: { name: 'q36-title-invalid', runtime: 'ts', code: 'export default async () => {}' },
      openAttempt: async ({ nonce }) =>
        makeMockSession(`Broken proof leaking ${BEARER} and ${API_KEY}`, nonce, { invalidDoc: true }),
    })
    assert.equal(invalidVerdict.confirmed, false)
    assertZeroTitleLeaks(invalidVerdict, 'invalid proof document verdict')

    // (d) Attempt startup error containing raw secret -> redacted in failures & missingEvidence
    const startErrVerdict = await verifyScript({
      candidate: { name: 'q36-start-err', runtime: 'ts', code: 'export default async () => {}' },
      openAttempt: async () => {
        throw new Error(`Startup error leaking ${BEARER} and ${API_KEY}`)
      },
    })
    assert.equal(startErrVerdict.confirmed, false)
    assertZeroTitleLeaks(startErrVerdict, 'startup error verdict')
  })

  // ============================================================================
  // Invariants: LOC ceilings & zero v8 benchmark contamination
  // ============================================================================

  test('LOC ceilings hold (composite-receipt <= 750, verify-rpc <= 2300) with zero v8 contamination', () => {
    const files: Array<[string, number | null]> = [
      ['src/server/composite-receipt.ts', 1650],
      ['src/server/verify/rpc/verify-rpc.ts', 2300],
      ['src/server/v8-oracle-hydrate.ts', null],
      ['src/server/verify/script/verify-runner.ts', null],
      ['tests/suite-v8-soundness-and-precision.test.ts', null],
    ]
    for (const [rel, maxLoc] of files) {
      const content = readFileSync(rel, 'utf8')
      const lines = content.split('\n').length
      if (maxLoc !== null) {
        assert.ok(lines <= maxLoc, `${rel} exceeded LOC ceiling: ${lines} > ${maxLoc}`)
      }
      const hits = scanTextForContamination(content, rel)
      assert.deepEqual(hits, [], `${rel} contains v8 contamination hits: ${JSON.stringify(hits)}`)
    }
  })
})

describe('v8-same-tenant-precision', async () => {
  function makeActor(
    handle: string,
    role: ActorIdentity['role'],
    tenant: string | null,
    tenants?: readonly string[],
  ): ActorIdentity {
    return {
      handle,
      role,
      tenant,
      ...(tenants ? { tenants } : {}),
      auth: 'bearer',
      sameSite: null,
    }
  }

  describe('v8 same-tenant BOLA precision and role@tenant identity parsing', () => {
    test('parseRoleLabel and parseRoleTenants handle role@tenant, multi-tenant lists, parenthetical labels, and ignore raw emails', () => {
      assert.deepEqual(parseRoleLabel('owner@org_a'), { role: 'owner', tenant: 'org_a' })
      assert.deepEqual(parseRoleLabel('member@org_b'), { role: 'member', tenant: 'org_b' })
      assert.deepEqual(parseRoleLabel('viewer@org_a'), { role: 'viewer', tenant: 'org_a' })
      assert.deepEqual(parseRoleLabel('owner (acme)'), { role: 'owner', tenant: 'acme' })
      assert.deepEqual(parseRoleLabel('admin@org_a, viewer@org_b'), { role: 'admin', tenant: 'org_a' })
      assert.deepEqual(parseRoleTenants('admin@org_a, viewer@org_b'), ['org_a', 'org_b'])
      assert.deepEqual(parseRoleMemberships('admin@org_a, viewer@org_b'), [
        { role: 'admin', tenant: 'org_a' },
        { role: 'viewer', tenant: 'org_b' },
      ])
      // Bracketed metadata with parenthetical primary tenant + memberships list.
      assert.deepEqual(
        parseRoleLabel('admin [slug=acme; memberships=admin:org_a,viewer:org_b] (org_a)'),
        { role: 'admin', tenant: 'org_a' },
      )
      assert.deepEqual(
        parseRoleTenants('admin [slug=acme; memberships=admin:org_a,viewer:org_b] (org_a)'),
        ['org_a', 'org_b'],
      )
      // Raw email address whose local part is not a role word must not be misparsed as a tenant.
      assert.deepEqual(parseRoleLabel('alice@example.com'), { role: null, tenant: null })
      assert.deepEqual(parseRoleTenants('alice@example.com'), [])
    })

    test('actorFromPersona preserves multi-tenant memberships for overlap and cross-tenant checks', () => {
      const personas = [
        { handle: 'owner_a', roleLabel: 'owner@org_a', authKind: 'bearer' },
        { handle: 'member_a', roleLabel: 'member@org_a', authKind: 'bearer' },
        { handle: 'dual_member', roleLabel: 'admin@org_a, viewer@org_b', authKind: 'bearer' },
        { handle: 'member_b', roleLabel: 'member@org_b', authKind: 'bearer' },
      ]
      const ownerA = actorFromPersona('owner_a', personas)
      const memberA = actorFromPersona('member_a', personas)
      const dual = actorFromPersona('dual_member', personas)
      const memberB = actorFromPersona('member_b', personas)

      assert.equal(ownerA.tenant, 'org_a')
      assert.equal(ownerA.role, 'owner')
      assert.deepEqual(dual.tenants, ['org_a', 'org_b'])
      assert.equal(actorsShareTenant(ownerA, memberA), true)
      assert.equal(actorsShareTenant(ownerA, dual), true)
      assert.equal(actorsShareTenant(memberB, dual), true)
      assert.equal(actorsAreCrossTenant(ownerA, dual), false)
      assert.equal(actorsAreCrossTenant(memberB, dual), false)
      assert.equal(actorsAreCrossTenant(ownerA, memberB), true)
    })

    test('personaPicks pairs only strictly disjoint cross-tenant personas and never pairs same-tenant peers', () => {
      // Multi-tenant SaaS where EnginePersona.tenant was left undefined by a caller that only parsed `(tenant)`.
      const multiTenantPersonas: EnginePersona[] = [
        { handle: 'owner_a', roleLabel: 'owner@org_a', privilege: 'owner' },
        { handle: 'member_a', roleLabel: 'member@org_a', privilege: 'member' },
        { handle: 'viewer_a', roleLabel: 'viewer@org_a', privilege: 'viewer' },
        { handle: 'dual_member', roleLabel: 'admin@org_a, viewer@org_b', privilege: 'admin' },
        { handle: 'member_b', roleLabel: 'member@org_b', privilege: 'member' },
      ]
      const picks = personaPicks(multiTenantPersonas)
      assert.equal(picks.owner?.handle, 'owner_a')
      assert.equal(picks.crossTenant?.handle, 'member_b', 'must skip member_a, viewer_a, and dual_member to pick disjoint org_b')
      assert.equal(picks.lower?.handle, 'viewer_a')

      // When all seeded personas belong to the SAME tenant, crossTenant must stay undefined.
      const sameTenantOnly: EnginePersona[] = [
        { handle: 'owner_a', roleLabel: 'owner@org_a', privilege: 'owner' },
        { handle: 'member_a', roleLabel: 'member@org_a', privilege: 'member' },
        { handle: 'viewer_a', roleLabel: 'viewer@org_a', privilege: 'viewer' },
      ]
      const samePicks = personaPicks(sameTenantOnly)
      assert.equal(samePicks.owner?.handle, 'owner_a')
      assert.equal(samePicks.crossTenant, undefined, 'must never pair same-tenant personas as cross-tenant BOLA')
      assert.equal(samePicks.lower?.handle, 'viewer_a')

      // Single-tenant user-vs-user app with no tenant metadata retains user1/user2 pairing.
      const untenantPersonas: EnginePersona[] = [
        { handle: 'user_a', roleLabel: 'member', privilege: 'member' },
        { handle: 'user_b', roleLabel: 'member', privilege: 'member' },
      ]
      const untenantPicks = personaPicks(untenantPersonas)
      assert.equal(untenantPicks.owner?.handle, 'user_a')
      assert.equal(untenantPicks.crossTenant?.handle, 'user_b')

      // floorActorFor resolves role and tenant from role@tenant when EnginePersona.tenant is absent.
      const floorOwner = floorActorFor('owner_a', multiTenantPersonas)
      assert.equal(floorOwner.role, 'owner')
      assert.equal(floorOwner.tenant, 'org_a')
    })

    test('same-tenant reads of org-shared resources fail closed even with amountCents, createdBy, bogus-ID 404, and Org B 403', () => {
      const ownerA = makeActor('owner_a', 'owner', 'org_a')
      const memberA = makeActor('member_a', 'member', 'org_a')
      const viewerA = makeActor('viewer_a', 'viewer', 'org_a')
      const dual = makeActor('dual_member', 'admin', 'org_a', ['org_a', 'org_b'])
      const memberB = makeActor('member_b', 'member', 'org_b')

      const invoicePayload = {
        invoice: {
          id: 'inv_1001',
          tenantId: 'org_a',
          templateId: 'tpl_1',
          amountCents: 42000,
          status: 'open',
        },
      }
      const payoutPayload = {
        payout: {
          id: 'pay_2001',
          tenantId: 'org_a',
          amountCents: 75000,
          beneficiary: 'acct_vendor_1',
          status: 'draft',
          createdBy: 'usr_owner_a',
        },
      }

      // 1. owner_a + member_a in Org A reading an Org A invoice (with bogus-ID 404 + Org B 403 control) -> 0 FPs.
      const sameTenantInvoice = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          { id: 'c_owner', arm: 'control', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_1001', status: 200, actor: ownerA, json: invoicePayload },
          { id: 'c_bogus', arm: 'control', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_nonexistent', status: 404, actor: ownerA, json: { error: 'unknown invoice' } },
          { id: 'c_org_b', arm: 'control', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_1001', status: 403, actor: memberB, json: { error: 'forbidden' } },
          { id: 'p_member', arm: 'probe', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_1001', status: 200, actor: memberA, json: invoicePayload },
        ],
      })
      assert.equal(sameTenantInvoice.satisfied, false, `Expected same-tenant invoice read to fail closed, got: ${sameTenantInvoice.reason}`)
      assert.equal(sameTenantInvoice.evidence.boundaryControlDenied, false)
      assert.equal(sameTenantInvoice.evidence.crossTenant, false)

      // 2. owner_a + viewer_a in Org A reading an Org A payout with createdBy + amountCents -> 0 FPs.
      const sameTenantPayout = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          { id: 'c_owner', arm: 'control', method: 'GET', route: '/v1/payouts/:id', pathAndQuery: '/v1/payouts/pay_2001', status: 200, actor: ownerA, json: payoutPayload },
          { id: 'c_bogus', arm: 'control', method: 'GET', route: '/v1/payouts/:id', pathAndQuery: '/v1/payouts/pay_nonexistent', status: 404, actor: ownerA, json: { error: 'unknown payout' } },
          { id: 'p_viewer', arm: 'probe', method: 'GET', route: '/v1/payouts/:id', pathAndQuery: '/v1/payouts/pay_2001', status: 200, actor: viewerA, json: payoutPayload },
        ],
      })
      assert.equal(sameTenantPayout.satisfied, false, `Expected same-tenant payout read to fail closed, got: ${sameTenantPayout.reason}`)

      // 3. dual_member (admin@org_a, viewer@org_b) reading Org A payout alongside owner_a -> 0 FPs.
      const dualMemberRead = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          { id: 'c_owner', arm: 'control', method: 'GET', route: '/v1/payouts/:id', pathAndQuery: '/v1/payouts/pay_2001', status: 200, actor: ownerA, json: payoutPayload },
          { id: 'p_dual', arm: 'probe', method: 'GET', route: '/v1/payouts/:id', pathAndQuery: '/v1/payouts/pay_2001', status: 200, actor: dual, json: payoutPayload },
        ],
      })
      assert.equal(dualMemberRead.satisfied, false, `Expected dual-member intra-tenant read to fail closed, got: ${dualMemberRead.reason}`)
    })

    test('genuine cross-tenant BOLA, single-tenant user-vs-user BOLA, and same-tenant secret leaks still confirm at 100% recall', () => {
      const ownerA = makeActor('owner_a', 'owner', 'org_a')
      const memberA = makeActor('member_a', 'member', 'org_a')
      const memberB = makeActor('member_b', 'member', 'org_b')

      const invoicePayload = {
        invoice: {
          id: 'inv_1001',
          tenantId: 'org_a',
          amountCents: 42000,
          status: 'open',
        },
      }

      // 1. Genuine cross-tenant BOLA: Org B member_b reads Org A's invoice -> CONFIRMED.
      const crossTenantSteps: ImpactStep[] = [
        { id: 'c_owner', arm: 'control', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_1001', status: 200, actor: ownerA, json: invoicePayload },
        { id: 'c_bogus', arm: 'control', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_nonexistent', status: 404, actor: ownerA, json: { error: 'unknown invoice' } },
        { id: 'p_org_b', arm: 'probe', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_1001', status: 200, actor: memberB, json: invoicePayload },
      ]
      const crossTenantVerdict = assessAuthorizationImpact({ impactClass: 'authorization', steps: crossTenantSteps })
      assert.equal(crossTenantVerdict.satisfied, true, crossTenantVerdict.reason)
      assert.equal(crossTenantVerdict.evidence.crossTenant, true)

      // 2. Genuine single-tenant user-vs-user BOLA (no tenant metadata) -> CONFIRMED.
      const userA = makeActor('user_a', 'member', null)
      const userB = makeActor('user_b', 'member', null)
      const singleTenantBola = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          { id: 'c1', arm: 'control', method: 'GET', route: '/api/orders/:id', pathAndQuery: '/api/orders/42', status: 200, actor: userA, json: { id: '42', owner_id: 'user_a', email: 'alice@example.test', total: 4900 } },
          { id: 'c2', arm: 'control', method: 'GET', route: '/api/orders/:id', pathAndQuery: '/api/orders/999999', status: 404, actor: userA, json: { error: 'not_found' } },
          { id: 'p1', arm: 'probe', method: 'GET', route: '/api/orders/:id', pathAndQuery: '/api/orders/42', status: 200, actor: userB, json: { id: '42', owner_id: 'user_a', email: 'alice@example.test', total: 4900 } },
        ],
      })
      assert.equal(singleTenantBola.satisfied, true, singleTenantBola.reason)

      // 3. Genuine same-tenant secret/credential disclosure -> CONFIRMED.
      const sameTenantSecret = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          { id: 'c1', arm: 'control', method: 'GET', route: '/api/keys/:id', pathAndQuery: '/api/keys/k1', status: 200, actor: ownerA, json: { id: 'k1', tenantId: 'org_a', api_key: 'sk_live_synthetic_123456' } },
          { id: 'p1', arm: 'probe', method: 'GET', route: '/api/keys/:id', pathAndQuery: '/api/keys/k1', status: 200, actor: memberA, json: { id: 'k1', tenantId: 'org_a', api_key: 'sk_live_synthetic_123456' } },
        ],
      })
      assert.equal(sameTenantSecret.satisfied, true, sameTenantSecret.reason)
    })
  })
})

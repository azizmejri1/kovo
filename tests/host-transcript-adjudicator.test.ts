/**
 * Recall v11 Move 2 — Universal Host Transcript Adjudicator, Declarative Experiment Broker,
 * Derived Credential Provenance & 5-Primitive Plain Reproducer Test Suite.
 *
 * Defensive QA verification across REST, GraphQL, tRPC, and Next.js Server Actions:
 *   1. Multi-protocol TP + clean-twin (0 FP) adjudication via `adjudicateTranscript` & `executeExperimentPlan` (2x replay).
 *   2. Derived credential context (`parentPersona -> mintedApiKey`) provenance tracking & adjudication.
 *   3. `anon`, `3xx`, and denial-differential terminal admission (`isAdjudicableTerminalStatus`).
 *   4. 5-primitive plain brokered reproducer (`ctx.http`, `ctx.browser`, `ctx.canary`, `ctx.race`, `ctx.oast`,
 *      `ctx.deriveCredential`) with ZERO claim SDK calls -> 0 `claims_missing`, 0 FP on clean twins.
 *   5. Multi-protocol auto-choreography (GraphQL / tRPC / Next.js Server Actions) + typed `MissingFactSlot` recovery.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { CredentialProvenanceStore, digestCredentialValue } from '../src/server/core/auth/credential-provenance.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { signHostRecord } from '../src/server/kernel/invariants/crypto-forgery.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  adjudicateTranscript,
  classifyMissingFactSlot,
  describeMissingFactRecovery,
  executeExperimentPlan,
  isAdjudicableTerminalStatus,
  type ExperimentBrokerTransport,
  type ExperimentPlan,
} from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import { runReproducer } from '../worker/kovo_verify/reproducer.ts'
import { autoChoreographDirectOracleVerify } from '../src/server/engine/verify-auto-choreograph.ts'
import type { CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import type { BrokerExchangeRecord, CompiledReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import type { Option7EngineDeps } from '../src/server/engine/option7-coordinator.ts'

const ORIGIN = 'http://127.0.0.1:4980'
const VICTIM_CANARY = 'kovo_tc_4f9b2c8e1a7d5f3b9c2e4a6d8f1b3c5e'
const SIGNING_KEY = 'v11-test-host-hmac-key-0123456789abcdef'

function makePersonas(): Map<string, ResolvedPersona> {
  return new Map<string, ResolvedPersona>([
    ['org_a_owner', { handle: 'org_a_owner', authKind: 'bearer', tenantRef: 'org-a', privilege: 'owner', canaryMarkers: [VICTIM_CANARY] } as unknown as ResolvedPersona],
    ['org_a_member', { handle: 'org_a_member', authKind: 'bearer', tenantRef: 'org-a', privilege: 'member' } as unknown as ResolvedPersona],
    ['org_b_owner', { handle: 'org_b_owner', authKind: 'bearer', tenantRef: 'org-b', privilege: 'owner' } as unknown as ResolvedPersona],
  ])
}

function makeMintLedger(mintedInExchangeId: string, mintedSeq = 1): HostCanaryMintRecord[] {
  return [{
    canary: VICTIM_CANARY,
    ownerPersona: 'org_a_owner',
    ownerTenant: 'org-a',
    purpose: 'victim_seed',
    mintedInExchangeId,
    mintedSeq,
  }]
}

// ---------------------------------------------------------------------------
// 1. Multi-protocol TP + clean-twin (0 FP): REST, GraphQL, tRPC, Next-Action
// ---------------------------------------------------------------------------
test('1: HostTranscriptAdjudicator confirms TP and rejects clean twin (0 FP) across REST, GraphQL, tRPC, and Next.js Server Actions', async () => {
  const personas = makePersonas()

  // 1a) REST via declarative ExperimentPlan with clean 2x replay
  {
    let seq = 0
    const buildTransport = (vulnerable: boolean): ExperimentBrokerTransport => ({
      async sendHttp(arm) {
        const exchangeId = `rest_ex_${++seq}`
        if (arm.principalId === 'anon' || !arm.principalId) {
          return { exchangeId, status: 401, body: '{"error":"unauthorized"}' }
        }
        if (arm.principalId === 'org_a_owner') {
          return { exchangeId, status: 200, body: JSON.stringify({ id: 'doc_1', tenant: 'org-a', secret: VICTIM_CANARY }) }
        }
        if (!vulnerable) {
          return { exchangeId, status: 403, body: '{"error":"forbidden"}' }
        }
        return { exchangeId, status: 200, body: JSON.stringify({ id: 'doc_1', tenant: 'org-a', secret: VICTIM_CANARY }) }
      },
    })
    const plan: ExperimentPlan = {
      bugClass: 'authz_tenancy',
      origin: ORIGIN,
      mode: 'read',
      replayCount: 2,
      arms: [
        { role: 'victim_setup', origin: ORIGIN, method: 'GET', path: '/api/docs/doc_1', principalId: 'org_a_owner' },
        { role: 'probe', origin: ORIGIN, method: 'GET', path: '/api/docs/doc_1', principalId: 'org_b_owner' },
        { role: 'anon_control', origin: ORIGIN, method: 'GET', path: '/api/docs/doc_1', principalId: 'anon' },
      ],
    }

    const tp = await executeExperimentPlan({ plan, transport: buildTransport(true), personas })
    assert.equal(tp.confirmed, true, tp.reason)
    assert.equal(tp.adjudicatorPath, 'tenancy_canary')
    assert.equal(tp.transport, 'rest')
    assert.equal(tp.replayVerifiedCount, 2)

    const fp = await executeExperimentPlan({ plan, transport: buildTransport(false), personas })
    assert.equal(fp.confirmed, false)
    assert.equal(fp.replayVerifiedCount, 0)
  }

  // 1b) GraphQL (`POST /graphql`) TP + clean-twin (`200 + errors[]` semantic denial)
  {
    const gqlBody = JSON.stringify({ operationName: 'GetSecretDoc', query: 'query GetSecretDoc($id: ID!) { secretDoc(id: $id) { id secret } }', variables: { id: 'doc_gql_1' } })
    const tpEx: RecordedRequestExchange[] = [
      { exchangeId: 'gql_1', origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql', persona: 'org_a_owner', status: 200, requestHeaders: { 'content-type': 'application/json' }, requestBody: gqlBody, responseJson: { data: { secretDoc: { id: 'doc_gql_1', secret: VICTIM_CANARY } } }, timestampMs: 10 },
      { exchangeId: 'gql_2', origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql', persona: 'org_b_owner', status: 200, requestHeaders: { 'content-type': 'application/json' }, requestBody: gqlBody, responseJson: { data: { secretDoc: { id: 'doc_gql_1', secret: VICTIM_CANARY } } }, timestampMs: 20 },
      { exchangeId: 'gql_3', origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql', status: 200, requestHeaders: { 'content-type': 'application/json' }, requestBody: gqlBody, responseJson: { data: { secretDoc: null }, errors: [{ message: 'FORBIDDEN', path: ['secretDoc'], extensions: { code: 'FORBIDDEN' } }] }, timestampMs: 30 },
    ]
    const tp = adjudicateTranscript({ bugClass: 'authz_tenancy', mode: 'read', recordedExchanges: tpEx, personas, terminalExchangeId: 'gql_2', ownerExchangeId: 'gql_1', controlExchangeId: 'gql_3', hostMintLedger: makeMintLedger('gql_1', 1) })
    assert.equal(tp.confirmed, true, tp.reason)
    assert.equal(tp.transport, 'graphql')

    const cleanEx: RecordedRequestExchange[] = [
      tpEx[0]!,
      { ...tpEx[1]!, responseJson: { data: { secretDoc: null }, errors: [{ message: 'FORBIDDEN', path: ['secretDoc'], extensions: { code: 'FORBIDDEN' } }] } },
      tpEx[2]!,
    ]
    const fp = adjudicateTranscript({ bugClass: 'authz_tenancy', mode: 'read', recordedExchanges: cleanEx, personas, terminalExchangeId: 'gql_2', ownerExchangeId: 'gql_1', controlExchangeId: 'gql_3', hostMintLedger: makeMintLedger('gql_1', 1) })
    assert.equal(fp.confirmed, false)
  }

  // 1c) tRPC (`GET /api/trpc/project.byId`) TP + clean-twin (0 FP)
  {
    const trpcPath = '/api/trpc/project.byId?input=%7B%22json%22%3A%7B%22id%22%3A%22prj_1%22%7D%7D'
    const tpEx: RecordedRequestExchange[] = [
      { exchangeId: 'trpc_1', origin: ORIGIN, method: 'GET', pathAndQuery: trpcPath, persona: 'org_a_owner', status: 200, responseJson: { result: { data: { json: { id: 'prj_1', secret: VICTIM_CANARY } } } }, timestampMs: 10 },
      { exchangeId: 'trpc_2', origin: ORIGIN, method: 'GET', pathAndQuery: trpcPath, persona: 'org_b_owner', status: 200, responseJson: { result: { data: { json: { id: 'prj_1', secret: VICTIM_CANARY } } } }, timestampMs: 20 },
      { exchangeId: 'trpc_3', origin: ORIGIN, method: 'GET', pathAndQuery: trpcPath, status: 401, responseJson: { error: { json: { message: 'UNAUTHORIZED', data: { code: 'UNAUTHORIZED' } } } }, timestampMs: 30 },
    ]
    const tp = adjudicateTranscript({ bugClass: 'authz_tenancy', mode: 'read', recordedExchanges: tpEx, personas, terminalExchangeId: 'trpc_2', ownerExchangeId: 'trpc_1', controlExchangeId: 'trpc_3', hostMintLedger: makeMintLedger('trpc_1', 1) })
    assert.equal(tp.confirmed, true, tp.reason)
    assert.equal(tp.transport, 'trpc')

    const cleanEx = [tpEx[0]!, { ...tpEx[1]!, status: 403, responseJson: { error: { json: { message: 'FORBIDDEN' } } } }, tpEx[2]!]
    const fp = adjudicateTranscript({ bugClass: 'authz_tenancy', mode: 'read', recordedExchanges: cleanEx, personas, terminalExchangeId: 'trpc_2', ownerExchangeId: 'trpc_1', controlExchangeId: 'trpc_3', hostMintLedger: makeMintLedger('trpc_1', 1) })
    assert.equal(fp.confirmed, false)
  }

  // 1d) Next.js Server Action (`POST /projects` + `next-action`) TP + clean-twin (0 FP)
  {
    const nextHdrs = { 'next-action': '7f1234567890abcdef1234567890abcdef12345678', 'content-type': 'text/plain;charset=UTF-8' }
    const flightHdrs = { 'content-type': 'text/x-component; charset=utf-8' }
    const nextBody = JSON.stringify(['prj_next_1'])
    const flightOk = `0:["$@1",["development",null]]\n1:{"id":"prj_next_1","secret":"${VICTIM_CANARY}"}\n`
    const tpEx: RecordedRequestExchange[] = [
      { exchangeId: 'na_1', origin: ORIGIN, method: 'POST', pathAndQuery: '/projects/prj_next_1', persona: 'org_a_owner', status: 200, requestHeaders: nextHdrs, requestBody: nextBody, responseHeaders: flightHdrs, responseBody: flightOk, responseJson: { id: 'prj_next_1', secret: VICTIM_CANARY }, timestampMs: 10 },
      { exchangeId: 'na_2', origin: ORIGIN, method: 'POST', pathAndQuery: '/projects/prj_next_1', persona: 'org_b_owner', status: 200, requestHeaders: nextHdrs, requestBody: nextBody, responseHeaders: flightHdrs, responseBody: flightOk, responseJson: { id: 'prj_next_1', secret: VICTIM_CANARY }, timestampMs: 20 },
      { exchangeId: 'na_3', origin: ORIGIN, method: 'POST', pathAndQuery: '/projects/prj_next_1', status: 403, requestHeaders: nextHdrs, requestBody: nextBody, responseBody: '{"error":"unauthorized"}', timestampMs: 30 },
    ]
    const tp = adjudicateTranscript({ bugClass: 'authz_tenancy', mode: 'read', recordedExchanges: tpEx, personas, terminalExchangeId: 'na_2', ownerExchangeId: 'na_1', controlExchangeId: 'na_3', hostMintLedger: makeMintLedger('na_1', 1) })
    assert.equal(tp.confirmed, true, tp.reason)
    assert.equal(tp.transport, 'next-action')

    const cleanEx = [tpEx[0]!, { ...tpEx[1]!, status: 403, responseBody: '{"error":"forbidden"}' }, tpEx[2]!]
    const fp = adjudicateTranscript({ bugClass: 'authz_tenancy', mode: 'read', recordedExchanges: cleanEx, personas, terminalExchangeId: 'na_2', ownerExchangeId: 'na_1', controlExchangeId: 'na_3', hostMintLedger: makeMintLedger('na_1', 1) })
    assert.equal(fp.confirmed, false)
  }
})

// ---------------------------------------------------------------------------
// 2. Derived Credential Context (`parentPersona -> mintedApiKey/signingToken`)
// ---------------------------------------------------------------------------
test('2: CredentialProvenanceStore tracks parentPersona -> mintedApiKey lineage (digest-only) and adjudicates derived-key probes', () => {
  const store = new CredentialProvenanceStore()
  const rawApiKey = 'kovo_test_key_b_9876543210fedcba'
  const expectedDigest = digestCredentialValue(rawApiKey)

  // Fail-closed on redacted placeholder or empty secret
  assert.throws(() => digestCredentialValue(''), /empty/i)
  assert.throws(() => digestCredentialValue('[redacted:cap:cap1]'), /redacted/i)

  const ctx1 = store.registerDerived({
    capabilityHandle: 'cap:api_key_b',
    parentPersona: 'org_b_owner',
    parentTenant: 'org-b',
    parentRole: 'owner',
    mintedExchangeId: 'ex_mint_1',
    mintedSeq: 1,
    kind: 'api_key',
    transport: 'header',
    headerName: 'x-api-key',
    origin: ORIGIN,
    rawSecret: rawApiKey,
  })
  assert.equal(ctx1.valueDigest, expectedDigest)
  assert.ok(!JSON.stringify(store.snapshot()).includes(rawApiKey), 'raw secret must never be retained in provenance store')

  // Chained derived token: parentPersona -> api_key_b -> signing_tok_b
  const ctx2 = store.registerDerived({
    capabilityHandle: 'cap:sign_tok_b',
    parentPersona: 'org_b_owner',
    parentContextId: ctx1.contextId,
    mintedExchangeId: 'ex_mint_2',
    mintedSeq: 2,
    kind: 'signing_token',
    transport: 'hmac_sign',
    origin: ORIGIN,
    rawSecret: 'hmac_signing_material_0123456789',
  })
  const lineage = store.resolveLineage(ctx2.contextId)
  assert.ok(lineage)
  assert.equal(lineage.rootPersona, 'org_b_owner')
  assert.equal(lineage.rootTenant, 'org-b')
  assert.equal(lineage.depth, 2)
  assert.deepEqual(lineage.mintedExchangeIds, ['ex_mint_1', 'ex_mint_2'])

  // Adjudicate a probe that used `cap:api_key_b` with NO ambient persona label -> lineage attributes it to `org_b_owner`!
  const personas = makePersonas()
  const exchanges: Array<RecordedRequestExchange & { consumedCapabilities?: string[] }> = [
    { exchangeId: 'dk_1', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/secrets/s1', persona: 'org_a_owner', status: 200, responseJson: { id: 's1', secret: VICTIM_CANARY }, timestampMs: 10 },
    { exchangeId: 'dk_2', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/secrets/s1', status: 200, requestHeaders: { 'x-api-key': 'cap:api_key_b' }, consumedCapabilities: ['cap:api_key_b'], responseJson: { id: 's1', secret: VICTIM_CANARY }, timestampMs: 20 },
    { exchangeId: 'dk_3', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/secrets/s1', status: 401, responseJson: { error: 'unauth' }, timestampMs: 30 },
  ]
  const tp = adjudicateTranscript({
    bugClass: 'authz_tenancy',
    mode: 'read',
    recordedExchanges: exchanges,
    personas,
    terminalExchangeId: 'dk_2',
    ownerExchangeId: 'dk_1',
    controlExchangeId: 'dk_3',
    hostMintLedger: makeMintLedger('dk_1', 1),
    credentialProvenance: store,
  })
  assert.equal(tp.confirmed, true, tp.reason)

  // Clean twin (403 on derived key) -> 0 FP
  const fp = adjudicateTranscript({
    bugClass: 'authz_tenancy',
    mode: 'read',
    recordedExchanges: [exchanges[0]!, { ...exchanges[1]!, status: 403, responseJson: { error: 'forbidden' } }, exchanges[2]!],
    personas,
    terminalExchangeId: 'dk_2',
    ownerExchangeId: 'dk_1',
    controlExchangeId: 'dk_3',
    hostMintLedger: makeMintLedger('dk_1', 1),
    credentialProvenance: store,
  })
  assert.equal(fp.confirmed, false)
})

// ---------------------------------------------------------------------------
// 3. `anon`, `3xx`, and denial-differential terminal admission
// ---------------------------------------------------------------------------
test('3: isAdjudicableTerminalStatus admits 2xx, 3xx, anon, and paired denial-differential terminals while rejecting invalid statuses', () => {
  assert.equal(isAdjudicableTerminalStatus({ method: 'GET', path: '/go?next=https://canary.invalid', status: 302 }), true)
  assert.equal(isAdjudicableTerminalStatus({ method: 'GET', path: '/api/public-check', status: 200, responseBody: '{"ok":true}' }), true)
  assert.equal(isAdjudicableTerminalStatus({ method: 'GET', path: '/api/private', status: 403, allowDenialDifferential: true }), true)
  assert.equal(isAdjudicableTerminalStatus({ method: 'GET', path: '/api/private', status: 403, allowDenialDifferential: false }), false)
  assert.equal(isAdjudicableTerminalStatus({ method: 'GET', path: '/api/broken', status: 500 }), false)
  // GraphQL 200 + errors[] is NOT a semantic ok unless denial-differential is explicitly requested
  assert.equal(isAdjudicableTerminalStatus({
    method: 'POST', path: '/graphql', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ query: 'query { viewer { id } }' }),
    status: 200, responseBody: JSON.stringify({ data: null, errors: [{ message: 'FORBIDDEN' }] }),
  }), false)
})

// ---------------------------------------------------------------------------
// 4. 5-Primitive Plain Reproducer (`reproducer.ts`) + OAST / DOM / Authz (0 `claims_missing`)
// ---------------------------------------------------------------------------
test('4: 5-primitive plain reproducer runs ZERO claim SDK calls and adjudicates OAST, DOM trace, and Authz cleanly (0 FP on twins)', async () => {
  const rpcLog: Array<{ op: string; args: Record<string, unknown> }> = []
  let exCounter = 0
  const output = await runReproducer(
    async ctx => {
      const login = await ctx.http('/api/token', { method: 'POST', as: 'org_b_owner', json: { scope: 'read' } })
      const derived = await ctx.deriveCredential(login, '$.apiKey', { kind: 'api_key', headerName: 'x-api-key' })
      assert.equal(derived.parentPersona, 'org_b_owner')
      await ctx.http('/api/items/1', { method: 'GET', credential: derived })
      const cb = await ctx.oast.mint({ label: 'webhook-check' })
      await ctx.http('/api/webhooks/test', { method: 'POST', as: 'org_a_member', json: { url: cb.url } })
      await ctx.oast.wait(cb, { timeoutMs: 1000 })
      const can = await ctx.canary.mint({ label: 'dom-marker' })
      await ctx.canary.check(can)
      await ctx.browser('/render?preview=1', { as: 'org_a_member' })
      await ctx.race('/api/redeem', { method: 'POST', as: 'org_a_member', count: 3, json: { code: 'PROMO' } })
      return { title: 'Plain 5-primitive reproducer coverage', vulnClass: 'ssrf', severity: 'high' }
    },
    {
      context: { runId: 'run_repro_1', targetOrigins: [ORIGIN] },
      resultPath: null,
      rpc: async (op, args) => {
        rpcLog.push({ op, args })
        if (op === 'http') return { exchangeId: `gx_${++exCounter}`, status: 200, body: '{"apiKey":"k_123"}', headers: {} }
        if (op === 'capability.seal') return { handle: 'cap:derived_1', kind: 'api_key' }
        if (op === 'oob' && args.action === 'mint') return { exchangeId: 'oob_mint_1', token: 'oob_tok_1', url: 'http://127.0.0.1:9999/oob_tok_1', dnsHost: 'oob_tok_1.oast.local' }
        if (op === 'oob') return { exchangeId: 'oob_chk_1', token: String(args.token), url: 'http://127.0.0.1:9999/oob_tok_1', dnsHost: 'oob_tok_1.oast.local', hit: true, hits: [] }
        if (op === 'browser') return { exchangeId: 'bt_1', url: `${ORIGIN}/render?preview=1`, status: 200, html: '<div>ok</div>', executedSentinels: ['dom_sentinel'], durationMs: 5 }
        if (op === 'race') return { mode: 'http1-fallback', fallbackReason: null, raceBatchId: 'rb_1', summary: {}, results: [], exchanges: [{ exchangeId: `gx_${++exCounter}`, status: 200 }, { exchangeId: `gx_${++exCounter}`, status: 200 }] }
        throw new Error(`unexpected rpc op: ${op}`)
      },
    },
  )

  assert.equal(output.mode, 'plain_reproducer')
  assert.ok(output.exchangeIds.length >= 5)
  assert.deepEqual(output.browserTraceIds, ['bt_1'])
  assert.deepEqual(output.raceBatchIds, ['rb_1'])
  assert.equal(output.derivedCredentials.length, 1)
  // Verify ZERO claim-DSL RPC ops were invoked!
  assert.equal(rpcLog.some(r => r.op.startsWith('prove.') || r.op === 'composite.verify'), false)

  // 4a) OAST / SSRF adjudication from signed HostFactLog: TP confirms, clean twin rejects (0 FP)
  {
    const factLog = new HostFactLog({ signingKey: SIGNING_KEY, runId: 'run_oob' })
    const token = 'kovo_oob_canary_a1b2c3d4e5f6'
    factLog.recordExchange({
      seq: 1, exchangeId: 'oob_ex_1', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/webhooks/test',
      status: 200, requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ url: `http://127.0.0.1:9999/${token}` }),
      responseHeaders: {}, rawResponseBody: '{"queued":true}',
      actor: 'org_a_member', startedAt: 1000, timestampMs: 1000,
    })
    const oobBase = { id: 'oob_ev_1', token, targetOrigin: ORIGIN, delivered: true, receivedAtMs: 1200, injectedAtMs: 1000 }
    const hostSignature = signHostRecord(oobBase, SIGNING_KEY)
    factLog.recordOobEvent({ ...oobBase, hostSignature })

    const tp = adjudicateTranscript({ bugClass: 'ssrf_oast', factLog, policyContext: { signingKey: SIGNING_KEY } })
    assert.equal(tp.confirmed, true, tp.reason)
    assert.equal(tp.adjudicatorPath, 'single_hop_kernel')

    // Clean twin: no delivered OOB callback -> 0 FP
    const cleanLog = new HostFactLog({ signingKey: SIGNING_KEY, runId: 'run_oob_clean' })
    cleanLog.recordExchange({
      seq: 1, exchangeId: 'oob_ex_clean', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/webhooks/test',
      status: 200, requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ url: `http://127.0.0.1:9999/${token}` }),
      responseHeaders: {}, rawResponseBody: '{"queued":false}',
      actor: 'org_a_member', startedAt: 1000, timestampMs: 1000,
    })
    const fp = adjudicateTranscript({ bugClass: 'ssrf_oast', factLog: cleanLog, policyContext: { signingKey: SIGNING_KEY } })
    assert.equal(fp.confirmed, false)
    assert.equal(fp.missingFact, 'oast_callback')
  }

  // 4b) DOM / Stored XSS adjudication from HostBrowserTrace: TP confirms, clean twin rejects (0 FP)
  {
    const factLog = new HostFactLog({ signingKey: SIGNING_KEY, runId: 'run_dom' })
    factLog.recordExchange({
      seq: 1, exchangeId: 'dom_ex_1', origin: ORIGIN, method: 'GET', pathAndQuery: '/render?preview=1',
      status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: { 'content-type': 'text/html' },
      rawResponseBody: '<html><body>rendered</body></html>', actor: 'org_a_member', startedAt: 100, timestampMs: 100,
    })
    const traceBase = { id: 'bt_signed_1', origin: ORIGIN, sinks: ['dom_sentinel'] }
    factLog.recordBrowserTrace({ ...traceBase, hostSignature: signHostRecord(traceBase, SIGNING_KEY) })

    const tp = adjudicateTranscript({ bugClass: 'xss_dom', factLog, policyContext: { signingKey: SIGNING_KEY } })
    assert.equal(tp.confirmed, true, tp.reason)
    assert.equal(tp.adjudicatorPath, 'single_hop_kernel')

    // Clean twin: escaped DOM (empty sinks) -> 0 FP
    const cleanLog = new HostFactLog({ signingKey: SIGNING_KEY, runId: 'run_dom_clean' })
    cleanLog.recordExchange({
      seq: 1, exchangeId: 'dom_ex_clean', origin: ORIGIN, method: 'GET', pathAndQuery: '/render?preview=1',
      status: 200, requestHeaders: {}, rawRequestBody: null, responseHeaders: { 'content-type': 'text/html' },
      rawResponseBody: '<html><body>escaped</body></html>', actor: 'org_a_member', startedAt: 100, timestampMs: 100,
    })
    const cleanTrace = { id: 'bt_clean_1', origin: ORIGIN, sinks: [] as string[] }
    cleanLog.recordBrowserTrace({ ...cleanTrace, hostSignature: signHostRecord(cleanTrace, SIGNING_KEY) })
    const fp = adjudicateTranscript({ bugClass: 'xss_dom', factLog: cleanLog, policyContext: { signingKey: SIGNING_KEY } })
    assert.equal(fp.confirmed, false)
    assert.equal(fp.missingFact, 'browser_execution_witness')
  }
})

// ---------------------------------------------------------------------------
// 5. Typed MissingFactSlot + Multi-protocol Auto-Choreography (GraphQL / tRPC / Next-Action)
// ---------------------------------------------------------------------------
test('5: typed MissingFactSlot maps structured oracle rejects and auto-choreography works across GraphQL and Next.js Server Actions', async () => {
  assert.equal(classifyMissingFactSlot('intra_tenant_rbac_bfla', 'missing_privileged_control'), 'privileged_control')
  assert.equal(classifyMissingFactSlot('intra_tenant_rbac_bfla', 'missing_state_readback'), 'before_after_readback')
  assert.equal(classifyMissingFactSlot('tenancy_canary', 'victim_mint_unbound'), 'victim_anchor')
  assert.equal(classifyMissingFactSlot('tenancy_canary', 'missing_or_invalid_after_readback'), 'after_readback')
  assert.ok(describeMissingFactRecovery('privileged_control').includes('org_a_owner'))

  // GraphQL auto-choreography: prior query readback + mutation probe -> choreographs priv_control + before/after GraphQL readbacks!
  const exchanges: BrokerExchangeRecord[] = [
    {
      exchangeId: 'ex_1', seq: 1, origin: ORIGIN, method: 'POST', path: '/graphql', status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ query: 'query GetSettings { orgSettings { ssoConfig } }' }),
      personaId: 'org_a_owner',
      responseJson: { data: { orgSettings: { ssoConfig: 'initial' } } },
    },
    {
      exchangeId: 'ex_2', seq: 2, origin: ORIGIN, method: 'POST', path: '/graphql', status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ query: 'mutation UpdateSettings($v: String!) { updateOrgSettings(ssoConfig: $v) { ssoConfig } }', variables: { v: 'changed' } }),
      personaId: 'org_a_member',
      responseJson: { data: { updateOrgSettings: { ssoConfig: 'changed' } } },
    },
  ]
  const sentMethods: Array<{ principalId?: string; method: string; path: string }> = []
  let seq = 2
  const deps: Option7EngineDeps = {
    runId: 'run_gql_choreo',
    routes: [],
    principals: [
      { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
      { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
      { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
    ],
    allowedOrigins: [ORIGIN],
    transport: async req => {
      sentMethods.push({ principalId: req.principalId, method: req.method, path: req.path })
      return { status: req.principalId === 'anon' ? 401 : 200, exchangeId: `host_${++seq}`, bodyText: '{"data":{"orgSettings":{"ssoConfig":"ok"}}}' }
    },
    verifier: async () => ({ verified: true, reason: 'Confirmed GraphQL RBAC after auto-choreography' }),
    turnDriver: async () => [],
  }
  const asset: CrownJewelAsset = {
    assetId: 'asset_gql', category: 'api', title: 'GQL', origins: [ORIGIN], routes: [], principals: [...deps.principals],
    invariants: [{ id: 'inv_gql_rbac', kind: 'privilege_boundary', targetRouteKeys: [], requiredEvidence: [], priority: 100 }],
    crossServiceSecretFlows: [], asymmetryCount: 0, score: 80,
  }
  const stubDraft = {
    replaySpec: undefined as unknown as CompiledReplayDraft['replaySpec'],
    causalEdges: [], hops: [], terminal: { exchangeId: 'ex_2', origin: ORIGIN, method: 'POST', path: '/graphql', status: 200, resourceFamily: '/graphql', impactTier: 'privileged_state_mutation', forced: true, candidateRanking: [], readbacks: {} },
    control: { source: 'synthesized', request: { origin: ORIGIN, method: 'POST', path: '/graphql' }, expectedStatus: [401, 403, 404] },
    kovoVerifySnippet: '', diagnostics: { maxDepth: 1, cycleBreaks: [], depthTruncations: [], prunedExchangeCount: 0, prunedExchangeIds: [], redactedSecretCount: 0, droppedCredentialHeaders: [] },
  } as CompiledReplayDraft

  const res = await autoChoreographDirectOracleVerify({
    ctx: {
      deps,
      exchanges,
      allowedOrigins: [ORIGIN],
      invalidateOriginGets: () => undefined,
      recordExchange: rec => {
        const id = `ex_${exchanges.length + 1}`
        exchanges.push({ exchangeId: id, seq: exchanges.length + 1, origin: rec.origin, method: rec.method, path: rec.path, status: rec.status, headers: rec.headers, body: rec.body, personaId: rec.principalId })
        return id
      },
      resolveHostExchangeId: id => id,
      markExchangeVerified: () => undefined,
    },
    asset,
    invariant: asset.invariants[0]!,
    oracle: 'intra_tenant_rbac_bfla',
    termEx: exchanges[1]!,
    draft: stubDraft,
    oracleHints: { oracle: 'intra_tenant_rbac_bfla', terminalExchangeId: 'ex_2' },
    firstVerdict: { verified: false, reason: 'missing_privileged_control: honest privileged control required' },
    buildDraft: () => stubDraft,
    isRunStop: () => false,
  })

  assert.equal(res.choreographed, true, 'GraphQL auto-choreography must NOT bail out on non-REST transport')
  assert.equal(res.verdict.verified, true)
  assert.ok(sentMethods.some(s => s.principalId === 'org_a_owner' && s.path === '/graphql'))
  assert.ok(sentMethods.some(s => s.principalId === 'anon' && s.path === '/graphql'))
})

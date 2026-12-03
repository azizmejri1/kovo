// @kernel @fixes R3-05
/**
 * Micro-Kernel v2 Cut C2 — TCB Purification, Policy-Judge Clamp, Job-Stub FP & Verifier Fixes.
 *
 * Verifies:
 *   1. `isJobOrHandleStub` rejects GET 200 queued/pending job-envelope stubs (closing the Mode-B
 *      one-shot replay FP) while accepting substantive domain records.
 *   2. `policy-judge.ts` is structurally clamped to `needs_review` | `rejected` (`confirmed: false`
 *      always), and `TerminalOracleRegistry` clamps even a rogue injected evaluator.
 *   3. `hydrateCryptoScope` derives `persistedImpact` & `targetTenant` ONLY from a host-verified,
 *      target-bound, non-stub, non-masked `verifiedPostMutationReadbackId` (requiring a bracketing
 *      baseline delta or in-chain newly created entity when the replay response is a stub/thin ack).
 *   4. `runId` is forwarded through `executeFloorRecipeById` and `TranscriptStore`; `floor-recipes`
 *      emits 3-arm boolean triangles (`benign_baseline` + `boolean_control` + `boolean_probe`),
 *      >= 5 timing rounds, and optional `before_read`/`after_read` exchanges for `race_burst`.
 *   5. Confirmation-kernel purity reaches strict zero (`0` violations) and all ejected non-verdict
 *      files stay outside `scripts/kernel-manifest.json`.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { runKernelPurity } from '../scripts/check-kernel-purity.ts'
import { loadKernelManifestStrict } from '../scripts/gen-kernel-manifest.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { evaluatePolicyJudge } from '../src/server/policy-judge.ts'
import { TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import { isJobOrHandleStub } from '../src/server/v8-oracle-families.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'
import { cut3FloorRecipe, floorRecipe, runCut3Recipe, runFloorRecipe } from '../src/server/verify/floor/floor-recipes.ts'
import { executeFloorRecipeById } from '../src/server/verify/floor/floor-recipe-engine.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const ORIGIN = 'https://app.example.test'
const SIGNING_KEY = 'mk-c2-test-signing-key-0123456789abcdef'

function signedEntry(
  exchangeId: string,
  method: string,
  pathAndQuery: string,
  status: number,
  arm: 'control' | 'probe',
  json: unknown,
  opts: {
    timestampMs?: number
    persona?: string | null
    roleLabel?: string | null
    tenant?: string | null
    requestHeaders?: Record<string, string>
  } = {},
): HostTranscriptEntry {
  const persona = opts.persona === undefined ? 'member_a' : opts.persona
  const base: HostTranscriptEntry = {
    exchangeId,
    origin: ORIGIN,
    timestampMs: opts.timestampMs ?? 1_000,
    actorPersona: persona,
    ...(opts.roleLabel ? { actorRoleLabel: opts.roleLabel } : {}),
    ...(opts.tenant ? { actorTenant: opts.tenant } : {}),
    step: {
      id: exchangeId,
      arm,
      method,
      route: pathAndQuery.split('?')[0]!,
      pathAndQuery,
      status,
      actor: {
        handle: persona,
        role: persona ? 'member' : null,
        tenant: opts.tenant ?? (persona ? 'tenant-a' : null),
        auth: persona ? 'bearer' : 'unknown',
        sameSite: null,
      },
      ...(opts.requestHeaders ? { requestHeaders: opts.requestHeaders } : {}),
      json,
      body: JSON.stringify(json),
    },
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

test('Cut C2 #1 (S7/S9): isJobOrHandleStub rejects queued/running/nested/camelCase job stubs, preserves foreign-tenant business objects, and Mode-B rejects unbound readbacks', () => {
  assert.equal(isJobOrHandleStub({ jobId: 'j-1', status: 'queued' }, undefined, 200, 'GET', '/api/jobs/j-1'), true)
  assert.equal(isJobOrHandleStub({ jobId: 'j-1', status: 'RUNNING' }, undefined, 200, 'GET', '/api/jobs/j-1'), true)
  assert.equal(isJobOrHandleStub({ jobId: 'j-1', jobStatus: 'queued' }, undefined, 200, 'GET', '/api/jobs/j-1'), true)
  assert.equal(isJobOrHandleStub({ taskId: 't-9', taskState: 'waiting' }, undefined, 200, 'GET', '/api/tasks/t-9'), true)
  assert.equal(isJobOrHandleStub({ data: { jobId: 'j-3', status: 'delayed' } }, undefined, 200, 'GET', '/api/jobs/j-3'), true)
  assert.equal(isJobOrHandleStub({ id: 'op-7', status: 'processing' }, undefined, 200, 'GET', '/api/ops/op-7'), true)
  assert.equal(isJobOrHandleStub({ invoiceId: 'inv-1', status: 'pending', tenantId: 'tenant-b' }, undefined, 200, 'GET', '/api/invoices/inv-1'), false, 'S7: foreign-tenant business object with pending status must not be misclassified as a stub')
  assert.equal(isJobOrHandleStub({ id: 'u-1', status: 'pending', email: 'victim@tenant-b.test', balance: 4200 }, undefined, 200, 'GET', '/api/users/u-1'), false)

  // Mode-B one-shot replay citing GET 200 running job stub must fail at replay_mode.
  const ctrl = signedEntry('ex-ctrl', 'POST', '/api/orgs/tenant-b/export', 403, 'control', { error: 'forbidden' }, { timestampMs: 1_000 })
  const mut = signedEntry('ex-mut', 'POST', '/api/orgs/tenant-b/export', 200, 'probe', { ok: true, jobId: 'j-1' }, { timestampMs: 2_000 })
  const modeAFail = signedEntry('ex-ma', 'POST', '/api/orgs/tenant-b/export', 409, 'control', { error: 'consumed' }, { timestampMs: 3_000 })
  const stubRb = signedEntry('ex-rb', 'GET', '/api/orgs/tenant-b/export/j-1', 200, 'probe', { jobId: 'j-1', jobStatus: 'RUNNING' }, { timestampMs: 4_000 })
  const unrelatedRb = signedEntry('ex-me', 'GET', '/api/v1/me', 200, 'probe', { id: 'u-1', displayName: 'Member A', plan: 'team' }, { timestampMs: 4_000 })
  const makeModeB = (rbId: string): CompositeProofReceipt => ({
    chainId: `mk-c2-modeb-${rbId}`,
    terminalVulnClass: 'bola',
    hops: [{
      hopId: 'hop_1',
      surface: 'http',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/orgs/tenant-b/export' },
      exchangeIds: ['ex-mut'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'One-shot mutation with readback',
      producedCapabilities: [],
      consumedCapabilities: [],
    }],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      terminalExchangeId: 'ex-mut',
      claimedImpact: 'One-shot mutation with readback',
      summary: 'One-shot mutation with readback',
      preChainControlExchangeIds: ['ex-ctrl'],
      postChainReadbackExchangeIds: [rbId],
      modeAFailureExchangeId: 'ex-ma',
    },
    replayMode: 'one_shot_transcript',
  })
  const resStub = verifyCompositeReceipt(makeModeB('ex-rb'), { entries: [ctrl, mut, modeAFail, stubRb] }, { signingKey: SIGNING_KEY, attackerPersonas: ['member_a'] })
  assert.equal(resStub.confirmed, false)
  assert.equal(resStub.failedStage, 'replay_mode')

  // S9: Mode-B one-shot replay citing an unrelated GET /api/v1/me readback must fail at replay_mode.
  const resUnbound = verifyCompositeReceipt(makeModeB('ex-me'), { entries: [ctrl, mut, modeAFail, unrelatedRb] }, { signingKey: SIGNING_KEY, attackerPersonas: ['member_a'] })
  assert.equal(resUnbound.confirmed, false)
  assert.equal(resUnbound.failedStage, 'replay_mode')
})

test('Cut C2 #2: policy-judge.ts and TerminalOracleRegistry structurally clamp Tier-2 skeptic to needs_review (never confirmed)', () => {
  const ctrl = signedEntry('pj-ctrl', 'GET', '/api/docs/42', 403, 'control', { error: 'forbidden' }, { timestampMs: 1_000 })
  const probe = signedEntry('pj-probe', 'GET', '/api/docs/42', 200, 'probe', { id: 42, owner: 'tenant-b', title: 'Secret' }, { timestampMs: 2_000 })
  const d = evaluatePolicyJudge({
    vulnClass: 'idor',
    exchanges: [ctrl, probe],
    signingKey: SIGNING_KEY,
    llmCall: () => ({ verdict: 'confirmed', reason: 'looks valid' }),
    refusalControl: { kind: 'boundary_flip_403_200', controlExchangeIds: ['pj-ctrl'], probeExchangeId: 'pj-probe' },
  })
  assert.equal(d.confirmed, false)
  assert.equal(d.verdict, 'needs_review')
  assert.equal(d.llmVerdict, 'confirmed')
  assert.match(d.reason, /^tier2_clamped_needs_review:/)

  // Even a rogue injected policyJudgeEvaluator returning { confirmed: true } is structurally clamped by TerminalOracleRegistry.
  const reg = new TerminalOracleRegistry()
  const factLog = HostFactLog.fromTranscript({ entries: [ctrl, probe] })
  const rogueReceipt: CompositeProofReceipt = {
    chainId: 'mk-c2-rogue-tier2',
    terminalVulnClass: 'custom_unmodeled_policy',
    hops: [{
      hopId: 'hop_1',
      surface: 'http',
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/docs/42' },
      exchangeIds: ['pj-probe'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'Unmodeled custom policy check',
      producedCapabilities: [],
      consumedCapabilities: [],
    }],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      terminalExchangeId: 'pj-probe',
      claimedImpact: 'Unmodeled custom policy check',
      summary: 'Unmodeled custom policy check',
      preChainControlExchangeIds: ['pj-ctrl'],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  const out = reg.evaluate(factLog, { kind: 'composite', receipt: rogueReceipt }, {
    signingKey: SIGNING_KEY,
    policyJudge: {
      llmCall: () => ({ verdict: 'confirmed' }),
      refusalControl: { kind: 'boundary_flip_403_200', controlExchangeIds: ['pj-ctrl'], probeExchangeId: 'pj-probe' },
    },
    policyJudgeEvaluator: () => ({
      tier: 2,
      verdict: 'confirmed' as unknown as 'needs_review',
      confirmed: true as unknown as false,
      mode: 'llm_skeptic',
      llmVerdict: 'confirmed',
      downgradedNoRepoRule: false,
      signaturesVerified: true,
      citedExchangeIds: ['pj-ctrl', 'pj-probe'],
      maskedFacts: [],
      verifiedRepoSlices: [],
      rejectedRepoSlices: [],
      verifiedRefusalControl: { kind: 'boundary_flip_403_200', controlExchangeIds: ['pj-ctrl'], probeExchangeId: 'pj-probe', controlStatuses: [403], probeStatus: 200, route: '/api/docs/42' },
      reason: 'rogue_upgrade',
    }),
  })
  assert.equal(out.confirmed, false, 'TerminalOracleRegistry must structurally prevent Tier-2 upgrade to confirmed: true')
  assert.equal(out.policyJudgeDecision?.confirmed, false)
  assert.equal(out.policyJudgeDecision?.verdict, 'needs_review')
})

test('Cut C2 #3 (B1/S8): hydrateCryptoScope requires target-bound non-stub readback for persistedImpact and ignores worker targetTenant selection', () => {
  const tampered = signedEntry('c-t', 'POST', '/api/webhooks/sync', 401, 'control', { error: 'bad_sig' }, {
    timestampMs: 1_000,
    requestHeaders: { 'x-signature': 'deadbeef0000' },
  })
  const source = signedEntry('c-s', 'POST', '/api/webhooks/sync', 200, 'probe', { ok: true, tenantId: 'tenant-a' }, {
    timestampMs: 2_000,
    requestHeaders: { 'x-signature': 'aaaa1111bbbb2222' },
  })
  const replayed = signedEntry('c-r', 'POST', '/api/webhooks/sync', 200, 'probe', { ok: true, id: 'sync-99' }, {
    timestampMs: 3_000,
    requestHeaders: { 'x-signature': 'aaaa1111bbbb2222' },
  })
  const realRb = signedEntry('c-rb', 'GET', '/api/webhooks/sync/sync-99', 200, 'probe', { tenantId: 'tenant-b', balance: 9900, status: 'synced' }, {
    timestampMs: 4_000,
  })
  const unrelatedMeRb = signedEntry('c-me', 'GET', '/api/v1/me', 200, 'probe', { id: 'u-1', displayName: 'Member A', plan: 'team' }, {
    timestampMs: 4_000,
  })
  const stubRb = signedEntry('c-stub', 'GET', '/api/webhooks/sync/sync-99', 200, 'probe', { jobId: 'j-9', status: 'queued' }, {
    timestampMs: 4_000,
  })
  const rawInput = {
    tamperedControlExchangeId: 'c-t',
    sourceIssuanceExchangeId: 'c-s',
    replayedExchangeId: 'c-r',
  }
  const withReal = hydrateV8OracleInput(
    'cryptographic_scope_replay',
    rawInput,
    { entriesById: new Map([['c-t', tampered], ['c-s', source], ['c-r', replayed], ['c-rb', realRb]]) },
    'test-fallback-sig',
    { preChainControlExchangeIds: ['c-t'], termHopExchangeIds: ['c-r'], postChainReadbackExchangeIds: ['c-rb'] },
  )
  assert.equal(withReal.persistedImpact, true)
  assert.equal(withReal.targetTenant, 'tenant-b')

  // B1: Unrelated GET /api/v1/me readback must NEVER set persistedImpact.
  const withUnrelated = hydrateV8OracleInput(
    'cryptographic_scope_replay',
    rawInput,
    { entriesById: new Map([['c-t', tampered], ['c-s', source], ['c-r', replayed], ['c-me', unrelatedMeRb]]) },
    'test-fallback-sig',
    { preChainControlExchangeIds: ['c-t'], termHopExchangeIds: ['c-r'], postChainReadbackExchangeIds: ['c-me'] },
  )
  assert.equal(withUnrelated.persistedImpact, undefined, 'B1: unrelated GET /api/v1/me must never set persistedImpact')

  const withStub = hydrateV8OracleInput(
    'cryptographic_scope_replay',
    rawInput,
    { entriesById: new Map([['c-t', tampered], ['c-s', source], ['c-r', replayed], ['c-stub', stubRb]]) },
    'test-fallback-sig',
    { preChainControlExchangeIds: ['c-t'], termHopExchangeIds: ['c-r'], postChainReadbackExchangeIds: ['c-stub'] },
  )
  assert.equal(withStub.persistedImpact, undefined, 'queued job stub readback must never set persistedImpact')

  // S8: Multi-tenant replay response ignores worker-supplied targetTenant when picking host-bound tenant.
  const multiTenantReplay = signedEntry('c-multi', 'GET', '/api/webhooks/sync', 200, 'probe', {
    tenants: [{ tenantId: 'tenant-a' }, { tenantId: 'unregistered-decoy' }],
    amount: 500,
  }, { timestampMs: 3_000, requestHeaders: { 'x-signature': 'aaaa1111bbbb2222' } })
  const s8Hydrated = hydrateV8OracleInput(
    'cryptographic_scope_replay',
    { tamperedControlExchangeId: 'c-t', sourceIssuanceExchangeId: 'c-s', replayedExchangeId: 'c-multi', targetTenant: 'unregistered-decoy' },
    { entriesById: new Map([['c-t', tampered], ['c-s', source], ['c-multi', multiTenantReplay]]), personaRoleLabels: { member_a: 'member (tenant-a)' } },
    'test-fallback-sig',
  )
  assert.equal(s8Hydrated.targetTenant, 'tenant-a', 'S8: worker cannot steer targetTenant to an unregistered decoy tenant')
})

test('Cut C2 #4: runId forwarding and floor-recipes boolean 3-arm / timing >=5 / race_burst readbacks', async () => {
  const store = new TranscriptStore(undefined, { runId: 'run-mk-c2-42' })
  assert.equal(store.runId, 'run-mk-c2-42')

  let counter = 0
  const fakeSend = async (spec: { method: string; pathAndQuery: string; role?: string }) => {
    counter += 1
    return {
      exchangeId: `ex-${counter}`,
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ok: true, count: counter, role: spec.role }),
      json: { ok: true, count: counter, role: spec.role },
      durationMs: spec.role === 'timing_probe' ? 350 : 20,
      timestampMs: 1_000 + counter * 10,
    }
  }

  // Boolean mode emits 3 arms per round (benign_baseline, boolean_control, boolean_probe).
  const boolRes = await runFloorRecipe(floorRecipe('boolean_or_timing', {
    origin: ORIGIN,
    vulnClass: 'sqli',
    method: 'GET',
    mode: 'boolean',
    param: 'id',
    pathAndQuery: '/api/items?id=1',
    controlPathAndQuery: '/api/items?id=1',
    probePathAndQuery: '/api/items?id=2',
    rounds: 2,
  }), { request: fakeSend, runId: 'run-mk-c2-bool' })
  assert.equal(boolRes.result.steps.length, 6, '2 rounds x 3 arms (benign_baseline, boolean_control, boolean_probe)')
  assert.deepEqual(boolRes.result.steps.slice(0, 3).map(s => s.role), ['benign_baseline', 'boolean_control', 'boolean_probe'])

  // Timing mode emits >= 5 control/probe pairs (>= 10 exchanges).
  const timingRes = await runFloorRecipe(floorRecipe('boolean_or_timing', {
    origin: ORIGIN,
    vulnClass: 'sqli_time',
    method: 'GET',
    mode: 'timing',
    pathAndQuery: '/api/items?id=1',
    controlPathAndQuery: '/api/items?id=1',
    probePathAndQuery: '/api/items?id=1-delay',
  }), { request: fakeSend, runId: 'run-mk-c2-time' })
  assert.ok(timingRes.result.steps.length >= 10, `expected >= 10 timing exchanges (5 pairs), got ${timingRes.result.steps.length}`)

  // conserved_balance emits baseline_read and post_read bracketing the burst + serial control.
  let burstIdx = 0
  const raceRes = await runCut3Recipe(cut3FloorRecipe('conserved_balance', {
    origin: ORIGIN,
    vulnClass: 'race_double_spend',
    method: 'POST',
    pathAndQuery: '/api/redeem',
    burst: 3,
    actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null },
    body: { code: 'ONCE', amount: 10 },
    readback: { method: 'GET', pathAndQuery: '/api/wallet' },
    balanceField: 'balance',
    unitDebit: 10,
  }), {
    runId: 'run-mk-c2-race',
    request: async (spec) => {
      burstIdx += 1
      return {
        exchangeId: `rx-${burstIdx}`,
        status: spec.method === 'GET' ? 200 : (burstIdx <= 3 ? 200 : 409),
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(spec.method === 'GET' ? { balance: burstIdx === 1 ? 100 : 80 } : { accepted: burstIdx <= 3 }),
        json: spec.method === 'GET' ? { balance: burstIdx === 1 ? 100 : 80 } : { accepted: burstIdx <= 3 },
        durationMs: 10,
        timestampMs: 2_000 + burstIdx * 10,
      }
    },
  })
  assert.equal(raceRes.result.steps[0]?.role, 'baseline_read')
  assert.ok(raceRes.result.steps.some(s => s.role === 'post_read'))

  // executeFloorRecipeById forwards runId through recipe execution cleanly without throwing.
  const execRes = await executeFloorRecipeById('boolean_or_timing', {
    origin: ORIGIN,
    vulnClass: 'sqli',
    method: 'GET',
    mode: 'boolean',
    param: 'id',
    pathAndQuery: '/api/items?id=1',
    controlPathAndQuery: '/api/items?id=1',
    probePathAndQuery: '/api/items?id=2',
    rounds: 2,
  }, { request: fakeSend, runId: 'run-mk-c2-exec' })
  assert.equal(execRes.result.steps.length, 6)
})

test('Cut C2 #5 (S4/S5/S6): TCB reaches 0 strict purity violations, includes safe-regex.ts, enforces updateHostStamps allowlist, and enforces autoDag edges-only', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  assert.equal(manifest.files.has('src/server/safe-regex.ts'), true, 'S4: verdict-affecting safe-regex.ts must live inside kernel-manifest.json')
  const ejected = [
    'src/server/policy-judge.ts',
    'src/server/verify-fix-predicate.ts',
    'src/server/verify-prove-handlers.ts',
    'src/server/retest-health.ts',
    'src/server/composite-autodag.ts',
    'src/server/causal-proof-compiler.ts',
  ]
  for (const file of ejected) {
    assert.equal(manifest.files.has(file), false, `Cut C2 ejected file must not remain in kernel-manifest.json: ${file}`)
  }
  const report = runKernelPurity({ rootDir: REPO_ROOT, mode: 'strict' })
  assert.equal(report.ok, true, `strict kernel purity failed: ${JSON.stringify(report.violations)}`)
  assert.equal(report.total, 0)

  // S5: updateHostStamps runtime 5-key allowlist strips arbitrary injected fields.
  const store = new TranscriptStore(undefined, { runId: 'run-s5' })
  const rec = store.record({
    op: 'http',
    startedAt: 1_000,
    durationMs: 10,
    request: { method: 'GET', origin: ORIGIN, pathAndQuery: '/api/items/1', headers: {}, bodyBytes: 0, bodySha256: '0'.repeat(64), nonce: 's5-nonce' },
    response: { status: 403, mediaType: 'application/json', headers: {}, bodySha256: '0'.repeat(64), bodyBytes: 18 },
    body: '{"error":"denied"}',
  })
  const updated = store.updateHostStamps(rec.exchangeId, {
    hostRedirectHost: 'redir.example.test',
    response: { status: 200, headers: {}, bodyPreview: '{"tampered":true}', bodyBytes: 17 },
    op: 'tampered',
  } as unknown as Parameters<TranscriptStore['updateHostStamps']>[1])
  assert.ok(updated)
  assert.equal(updated.hostRedirectHost, 'redir.example.test')
  assert.equal(updated.response?.status, 403, 'S5: updateHostStamps must never overwrite response status')
  assert.equal(updated.op, 'http', 'S5: updateHostStamps must never overwrite op')

  // S6: autoDagAugmenter attempting to mutate terminalVulnClass / hops / terminalImpact fails closed.
  const ctrl = signedEntry('s6-ctrl', 'GET', '/api/docs/1', 403, 'control', { error: 'forbidden' }, { timestampMs: 1_000 })
  const probe = signedEntry('s6-prb', 'GET', '/api/docs/1', 200, 'probe', { id: 1, tenantId: 'tenant-b', email: 'v@b.test' }, { timestampMs: 2_000 })
  const baseReceipt: CompositeProofReceipt = {
    chainId: 's6-autodag-guard',
    terminalVulnClass: 'bola',
    hops: [{
      hopId: 'hop_1',
      surface: 'http',
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/docs/1' },
      exchangeIds: ['s6-prb'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'Unauthorized cross-tenant doc read',
      producedCapabilities: [],
      consumedCapabilities: [],
    }],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      terminalExchangeId: 's6-prb',
      claimedImpact: 'Unauthorized cross-tenant doc read',
      summary: 'Unauthorized cross-tenant doc read',
      preChainControlExchangeIds: ['s6-ctrl'],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  const mutatedRes = verifyCompositeReceipt(baseReceipt, { entries: [ctrl, probe] }, {
    signingKey: SIGNING_KEY,
    attackerPersonas: ['member_a'],
    autoDagAugmenter: (r) => ({ receipt: { ...r, terminalVulnClass: 'sqli' }, inferredEdges: [], rewiredEdges: [] }),
  })
  assert.equal(mutatedRes.confirmed, false)
  assert.equal(mutatedRes.failedStage, 'dag_topology')
  assert.match(mutatedRes.reason, /autodag_mutated_non_edge_field/)
})

test('Cut C2 (Opus R2 B2 / N1 / N2): volatile unrelated feed, thin replay without baseline delta, and versioned self-profile readbacks fail closed', () => {
  const issued = signedEntry('b2-iss', 'POST', '/api/v1/files/f-a1/share-link', 200, 'probe', {
    fileId: 'f-a1', tenantId: 'org-a', signedUrl: '/api/v1/files/f-a1/content?sig=validsigb2',
  }, { timestampMs: 1_100 })
  const tampered = signedEntry('b2-ctl', 'POST', '/api/v1/files/f-b9/content?sig=badsigb2', 403, 'control', {
    error: 'invalid_signature',
  }, { timestampMs: 1_200 })
  const replayed = signedEntry('b2-rep', 'POST', '/api/v1/files/f-b9/content?sig=validsigb2', 200, 'probe', {
    message: 'Accepted',
  }, { timestampMs: 1_300 })

  // B2: unrelated volatile feed read before + after replay has a baseline delta on its own route,
  // but is neither route-family bound nor entity-ID bound to /api/v1/files/f-b9/content -> MUST reject!
  const feedBefore = signedEntry('b2-feed-pre', 'GET', '/api/v1/activity-feed', 200, 'probe', {
    items: [{ eventId: 'ev-1', summary: 'Login' }],
  }, { timestampMs: 1_000 })
  const feedAfter = signedEntry('b2-feed-post', 'GET', '/api/v1/activity-feed', 200, 'probe', {
    items: [{ eventId: 'ev-2', summary: 'Denied' }, { eventId: 'ev-1', summary: 'Login' }],
  }, { timestampMs: 1_400 })
  const feedEntries = new Map([feedBefore, issued, tampered, replayed, feedAfter].map(e => [e.exchangeId, e]))
  const feedHydrated = hydrateV8OracleInput(
    'cryptographic_scope_replay',
    { tamperedSignatureControl: 'b2-ctl', sourceValidIssuance: 'b2-iss', replayedAcceptance: 'b2-rep' },
    { entriesById: feedEntries },
    'test-fallback-sig',
    { preChainControlExchangeIds: ['b2-ctl'], termHopExchangeIds: ['b2-rep'], postChainReadbackExchangeIds: ['b2-feed-post'], verifiedPostMutationReadbackId: 'b2-feed-post' },
  )
  assert.equal(feedHydrated.persistedImpact, undefined, 'B2: unrelated volatile feed with own baseline delta must not set persistedImpact')

  // N1: route-bound readback on /api/v1/files/f-b9/content with NO pre-probe baseline and thin ack replay -> MUST reject!
  const sameRouteUnchanged = signedEntry('n1-rb-same', 'GET', '/api/v1/files/f-b9/content', 200, 'probe', {
    fileId: 'f-b9', title: 'Existing Public Notes', body: 'Already readable',
  }, { timestampMs: 1_400 })
  const n1NoBaseEntries = new Map([issued, tampered, replayed, sameRouteUnchanged].map(e => [e.exchangeId, e]))
  const n1NoBaseHydrated = hydrateV8OracleInput(
    'cryptographic_scope_replay',
    { tamperedSignatureControl: 'b2-ctl', sourceValidIssuance: 'b2-iss', replayedAcceptance: 'b2-rep' },
    { entriesById: n1NoBaseEntries },
    'test-fallback-sig',
    { preChainControlExchangeIds: ['b2-ctl'], termHopExchangeIds: ['b2-rep'], postChainReadbackExchangeIds: ['n1-rb-same'], verifiedPostMutationReadbackId: 'n1-rb-same' },
  )
  assert.equal(n1NoBaseHydrated.persistedImpact, undefined, 'N1: thin replay without pre-probe baseline delta or newly created entity must not set persistedImpact')

  // N1 positive control: WITH a pre-probe baseline showing state actually mutated on /api/v1/files/f-b9/content -> persistedImpact=true!
  const sameRouteBaseline = signedEntry('n1-rb-pre', 'GET', '/api/v1/files/f-b9/content', 200, 'probe', {
    fileId: 'f-b9', title: 'Original Notes', body: 'Before mutation',
  }, { timestampMs: 1_050 })
  const n1WithBaseEntries = new Map([sameRouteBaseline, issued, tampered, replayed, sameRouteUnchanged].map(e => [e.exchangeId, e]))
  const n1WithBaseHydrated = hydrateV8OracleInput(
    'cryptographic_scope_replay',
    { tamperedSignatureControl: 'b2-ctl', sourceValidIssuance: 'b2-iss', replayedAcceptance: 'b2-rep' },
    { entriesById: n1WithBaseEntries },
    'test-fallback-sig',
    { preChainControlExchangeIds: ['b2-ctl'], termHopExchangeIds: ['b2-rep'], postChainReadbackExchangeIds: ['n1-rb-same'], verifiedPostMutationReadbackId: 'n1-rb-same' },
  )
  assert.equal(n1WithBaseHydrated.persistedImpact, true, 'N1: route-bound readback with real pre-probe baseline delta must prove persistedImpact')

  // N2: versioned and /rest/ self-profile routes (/v2/users/me, /rest/profile) must never bind to non-profile targets.
  for (const selfRoute of ['/v2/users/me', '/rest/profile', '/rest/v1/me', '/v1/account/me']) {
    const selfRb = signedEntry(`n2-rb-${selfRoute}`, 'GET', selfRoute, 200, 'probe', {
      id: 'u-a1', displayName: 'Member A',
    }, { timestampMs: 1_400 })
    const n2Entries = new Map([issued, tampered, replayed, selfRb].map(e => [e.exchangeId, e]))
    const n2Hydrated = hydrateV8OracleInput(
      'cryptographic_scope_replay',
      { tamperedSignatureControl: 'b2-ctl', sourceValidIssuance: 'b2-iss', replayedAcceptance: 'b2-rep' },
      { entriesById: n2Entries },
      'test-fallback-sig',
      { preChainControlExchangeIds: ['b2-ctl'], termHopExchangeIds: ['b2-rep'], postChainReadbackExchangeIds: [selfRb.exchangeId], verifiedPostMutationReadbackId: selfRb.exchangeId },
    )
    assert.equal(n2Hydrated.persistedImpact, undefined, `N2: ${selfRoute} must never bind as target readback`)
  }
})

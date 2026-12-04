/**
 * C4-P2 live wiring of two verify-layer diagnostics (strictly outside the confirmation kernel):
 *
 *   1. KIS: a live host-adjudicated `verify_claim` passes a `kisSink { store, runId, attemptIndex, opId }` to
 *      `evaluateV11Claim`, so `kernel_input_snapshots` in `kovo.sqlite` fills for offline `kovo-why` diffing. A store
 *      without the KIS table insert yields no sink, and persist failures surface as a structured event.
 *   2. Confirm veto (Lane J2): every live kernel confirm runs `evaluateConfirmVetoWithFlash` before persistence. In
 *      the default `shadow` mode (and in `off`) the finding status never changes. Canary / OOB / DOM proofs are exempt
 *      before any model call. Only `on` persists a verified veto as `needs_review`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { buildAdjudicatorFixtureInput, loadFixtures } from '../scripts/lib/golden-kernel-corpus.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { V9LiveMetrics, V9LiveSeamHost } from '../src/server/engine/live-adapters.ts'
import {
  flashJudgeCallFromTurnDriver, judgeLiveKernelConfirm, liveClaimOpId, liveKisSink, type LiveConfirmVetoSeam,
} from '../src/server/engine/live-confirm-veto.ts'
import type { Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import { createV9LiveOracleHandlers } from '../src/server/engine/oracle-tool-handlers.ts'
import type { ReplayProofReceiptRow } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { FlashJudgePrompt } from '../src/server/verify/confirm-veto-judge.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise } from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const FRESH = 'kovo_tc_f0e1d2c3b4a5968778695a4b3c2d1e0f'
const fixtures = new Map(loadFixtures().map(f => [f.id, f]))
const rbacTp = (): ReturnType<typeof buildAdjudicatorFixtureInput> => buildAdjudicatorFixtureInput(fixtures.get('owner-demotion-by-member-tp')!)

/** Spy judge: records every prompt; returns a cited veto (F1) so a non-exempt confirm can be shadow-vetoed. */
function spyJudge(): { calls: FlashJudgePrompt[]; seam: (env?: Record<string, string>) => LiveConfirmVetoSeam } {
  const calls: FlashJudgePrompt[] = []
  const llmCall = (p: FlashJudgePrompt): string => { calls.push(p); return JSON.stringify({ verdict: 'veto', vetoCode: 'OWN_SCOPE_NORMAL_BEHAVIOR', citedFactId: 'F1' }) }
  return { calls, seam: env => ({ llmCall, ...(env ? { env } : {}) }) }
}

interface LiveCtx {
  storage: Store; runId: string
  handlers: ReturnType<typeof createV9LiveOracleHandlers>
  events: () => { kind: string; detail: Record<string, unknown> }[]
}

async function withLive<T>(opts: {
  personas: Map<string, ResolvedPersona>; ledger?: HostCanaryMintRecord[]; premises?: IntraTenantRolePremise[]; confirmVeto?: LiveConfirmVetoSeam | null
}, fn: (ctx: LiveCtx) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wire-veto-kis-'))
  const storage = new Store(dir)
  try {
    const origin = 'http://127.0.0.1:47031'
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'wire veto + kis', 'verify live claims')
    const grant = { canRead: () => true, audit: () => undefined, allowLocalLab: true, tier: 3, isStateChangeApproved: () => true, personas: opts.personas } as unknown as Grant
    const host = { storage, broker: undefined, canaryBroker: undefined, signal: new AbortController().signal } as unknown as V9LiveSeamHost
    const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
    const handlers = createV9LiveOracleHandlers({
      host, run, assignment, grant, secrets: [], metrics, approvedOrigins: [origin], verifyBackend: null,
      hostMintLedger: opts.ledger ?? [], hostRolePremises: opts.premises ?? [], ...(opts.confirmVeto !== undefined ? { confirmVeto: opts.confirmVeto } : {}),
    })
    const events = (): { kind: string; detail: Record<string, unknown> }[] =>
      storage.eventsAfter(runId, 0, 5000).map(e => ({ kind: e.kind, detail: (typeof e.detail === 'string' ? JSON.parse(e.detail) : e.detail ?? {}) as Record<string, unknown> }))
    return await fn({ storage, runId, handlers, events })
  } finally {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  }
}

const withVetoEnv = async <T>(value: string | undefined, fn: () => Promise<T>): Promise<T> => {
  const prev = process.env.KOVO_VETO_JUDGE
  if (value === undefined) delete process.env.KOVO_VETO_JUDGE
  else process.env.KOVO_VETO_JUDGE = value
  try { return await fn() } finally { if (prev === undefined) delete process.env.KOVO_VETO_JUDGE; else process.env.KOVO_VETO_JUDGE = prev }
}

test('KIS: live verify_claim(intra_tenant_rbac) passes kisSink through to the v11 claim adjudicator and persists a snapshot', async () => {
  const fx = rbacTp()
  await withLive({ personas: fx.personas, premises: fx.hostRolePremises, confirmVeto: null }, async ({ storage, runId, handlers }) => {
    const res = await handlers.submitVerifyScript!.adjudicateClaim!(fx.v11Claim, fx.recordedExchanges)
    assert.equal(res.confirmed, true, res.reason)
    assert.equal(res.adjudicatorPath, 'intra_tenant_rbac_bfla')
    const rows = storage.listKernelInputSnapshots(runId)
    assert.equal(rows.length, 1, 'one live kernel input snapshot per adjudication')
    assert.equal(rows[0]!.oracle, 'access_control', 'K3 intra-tenant RBAC capsule')
    assert.equal(rows[0]!.outcome, 'confirmed')
    assert.equal(rows[0]!.runId, runId)
    assert.ok(rows[0]!.opId, 'RBAC capsules keep the kernel operationKey as opId')
    // A second attempt on the same run gets the next attemptIndex (monotone per run).
    await handlers.submitVerifyScript!.adjudicateClaim!(fx.v11Claim, fx.recordedExchanges)
    const again = storage.listKernelInputSnapshots(runId)
    assert.equal(again.length, 2)
    assert.ok(again[1]!.attemptIndex > again[0]!.attemptIndex, 'attemptIndex increases per live attempt')
  })
})

test('KIS: liveKisSink needs a store with insertKernelInputSnapshot; persist failures emit a structured event', () => {
  assert.equal(liveKisSink(undefined, 'run_x'), undefined)
  assert.equal(liveKisSink({ event: () => undefined }, 'run_x'), undefined, 'no KIS table insert => no sink')
  const events: { kind: string; detail?: Record<string, unknown> }[] = []
  const store = { insertKernelInputSnapshot: () => { throw new Error('closed') }, event: (_r: string, kind: string, _m: string, detail?: Record<string, unknown>) => { events.push({ kind, ...(detail ? { detail } : {}) }) } }
  const a = liveKisSink(store, 'run_kis_unit', 'GET /api/x/{id}')!, b = liveKisSink(store, 'run_kis_unit')!
  assert.equal(a.opId, 'GET /api/x/{id}')
  assert.equal(b.attemptIndex, a.attemptIndex + 1)
  assert.equal(liveKisSink(store, 'run_kis_other')!.attemptIndex, 0, 'counters are per run')
  a.onResult!({ saved: false, oracle: 'flow_canary', reason: 'persist_failed', errorName: 'Error' })
  a.onResult!({ saved: true, oracle: 'flow_canary', snapshotId: 's1' })
  assert.deepEqual(events, [{ kind: 'v11.kis.persist_failed', detail: { oracle: 'flow_canary', reason: 'persist_failed', errorName: 'Error' } }])
  const probe: RecordedRequestExchange = { exchangeId: 'p', origin: 'http://h', method: 'get', pathAndQuery: '/api/docs/doc_1?x=1', status: 200, timestampMs: 1 }
  assert.equal(liveClaimOpId({ oracle: 'flow_canary', canary: FRESH, seedExchangeId: 's', probeExchangeId: 'p', anonControlExchangeId: 'a' }, [probe])?.startsWith('GET /api/docs/'), true)
  assert.equal(liveClaimOpId({ oracle: 'intra_tenant_rbac', probeExchangeId: 'p' }, [probe]), null, 'RBAC keeps the kernel operationKey')
})

test('veto shadow (default): a non-canary live confirm runs the judge, logs judge_shadow_veto, and keeps the finding confirmed', async () => {
  await withVetoEnv(undefined, async () => {
    const fx = rbacTp(), judge = spyJudge()
    await withLive({ personas: fx.personas, premises: fx.hostRolePremises, confirmVeto: judge.seam() }, async ({ storage, runId, handlers, events }) => {
      const res = await handlers.submitVerifyScript!.adjudicateClaim!(fx.v11Claim, fx.recordedExchanges)
      assert.equal(res.confirmed, true, res.reason)
      assert.equal(judge.calls.length, 1, 'the Flash judge ran once on the non-canary confirm')
      assert.equal(judge.calls[0]!.lane, 'j2_confirm_veto')
      assert.doesNotMatch(judge.calls[0]!.user, /Bearer /, 'no credentials reach the judge prompt')
      const finding = storage.queryFindings(runId, {}).find(f => f.id === res.findingId)!
      assert.equal(finding.status, 'confirmed', 'shadow mode never changes the finding status')
      const ev = events()
      const shadow = ev.find(e => e.kind === 'v9.option7.judge_shadow_veto')
      assert.ok(shadow, 'structured shadow veto event')
      assert.equal(shadow.detail.vetoCode, 'OWN_SCOPE_NORMAL_BEHAVIOR')
      assert.equal(shadow.detail.findingId, res.findingId)
      const summary = ev.find(e => e.kind === 'v9.option7.confirm_veto_judge')!
      assert.equal(summary.detail.mode, 'shadow')
      assert.equal(summary.detail.exempt, false)
      assert.equal(summary.detail.shadowVeto, true)
      assert.equal(summary.detail.applied, false)
      assert.equal(ev.some(e => e.kind === 'v9.option7.judge_vetoed_kernel_confirm'), false, 'shadow never emits an applied veto record')
    })
  })
})

test('veto on/off: `on` persists a verified veto as needs_review with a judge_vetoed_kernel_confirm record; `off` never calls the model', async () => {
  const fx = rbacTp()
  await withVetoEnv('on', async () => {
    const judge = spyJudge()
    await withLive({ personas: fx.personas, premises: fx.hostRolePremises, confirmVeto: judge.seam() }, async ({ storage, runId, handlers, events }) => {
      const res = await handlers.submitVerifyScript!.adjudicateClaim!(fx.v11Claim, fx.recordedExchanges)
      assert.equal(judge.calls.length, 1)
      // `on` demotes out of `confirmed`. The promoted findings.status column has no `needs_review` value and stores it as `pending`.
      assert.ok(['needs_review', 'pending'].includes(storage.queryFindings(runId, {}).find(f => f.id === res.findingId)!.status))
      const rec = events().find(e => e.kind === 'v9.option7.judge_vetoed_kernel_confirm')!
      assert.equal(rec.detail.fromStatus, 'confirmed')
      assert.equal(rec.detail.toStatus, 'needs_review')
    })
  })
  await withVetoEnv('off', async () => {
    const judge = spyJudge()
    await withLive({ personas: fx.personas, premises: fx.hostRolePremises, confirmVeto: judge.seam() }, async ({ storage, runId, handlers, events }) => {
      const res = await handlers.submitVerifyScript!.adjudicateClaim!(fx.v11Claim, fx.recordedExchanges)
      assert.equal(judge.calls.length, 0, 'off: no model call')
      assert.equal(storage.queryFindings(runId, {}).find(f => f.id === res.findingId)!.status, 'confirmed')
      assert.equal(events().some(e => e.kind.startsWith('v9.option7.confirm_veto') || e.kind.startsWith('v9.option7.judge_')), false)
    })
  })
})

test('veto exemption: a live flow_canary confirm is exempt before any model call (finding stays confirmed)', async () => {
  await withVetoEnv(undefined, async () => {
    const origin = 'http://127.0.0.1:47031'
    const personas = new Map<string, ResolvedPersona>([
      ['org_a_owner', { handle: 'org_a_owner', authKind: 'bearer', tenantRef: 'org-a', privilege: 'owner', originAllowlist: [origin], secret: 'tok-a' } as unknown as ResolvedPersona],
      ['org_b_owner', { handle: 'org_b_owner', authKind: 'bearer', tenantRef: 'org-b', privilege: 'owner', originAllowlist: [origin], secret: 'tok-b' } as unknown as ResolvedPersona],
    ])
    const ledger: HostCanaryMintRecord[] = [{ canary: FRESH, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed' }]
    const judge = spyJudge()
    await withLive({ personas, ledger, confirmVeto: judge.seam() }, async ({ storage, runId, handlers, events }) => {
      const ex = (exchangeId: string, persona: string | undefined, method: string, pathAndQuery: string, status: number, responseBody: string, requestBody?: string): RecordedRequestExchange =>
        ({ exchangeId, origin, method, pathAndQuery, ...(persona ? { persona } : {}), requestHeaders: { accept: 'application/json' }, ...(requestBody ? { requestBody, requestJson: JSON.parse(requestBody) } : {}), status, responseBody, responseJson: JSON.parse(responseBody), timestampMs: Date.now() })
      const recorded = [
        ex('gx-1', 'org_a_owner', 'POST', '/api/docs', 201, JSON.stringify({ id: 'doc_1', title: FRESH }), JSON.stringify({ title: FRESH })),
        ex('gx-2', 'org_b_owner', 'GET', '/api/docs/doc_1', 200, JSON.stringify({ id: 'doc_1', title: FRESH })),
        ex('gx-3', undefined, 'GET', '/api/docs/doc_1', 401, '{"error":"unauthorized"}'),
      ]
      const res = await handlers.submitVerifyScript!.adjudicateClaim!({ oracle: 'flow_canary', canary: FRESH, seedExchangeId: 'gx-1', probeExchangeId: 'gx-2', anonControlExchangeId: 'gx-3' }, recorded)
      assert.equal(res.confirmed, true, res.reason)
      assert.equal(judge.calls.length, 0, 'flow_canary proofs never reach the model')
      assert.equal(storage.queryFindings(runId, {}).find(f => f.id === res.findingId)!.status, 'confirmed')
      const summary = events().find(e => e.kind === 'v9.option7.confirm_veto_judge')!
      assert.equal(summary.detail.exempt, true)
      assert.equal(summary.detail.exemptReason, 'flow_canary')
      const kis = storage.listKernelInputSnapshots(runId)
      assert.equal(kis.length, 1)
      assert.equal(kis[0]!.oracle, 'flow_canary')
      assert.ok(kis[0]!.opId?.startsWith('GET /api/docs/'), 'flow_canary snapshots carry the probe op id')
    })
  })
})

test('judgeLiveKernelConfirm: OOB / browser / victim-seed tenancy receipts are exempt; no llm => skipped no_llm; judge errors uphold', async () => {
  const events: string[] = []
  const storage = { event: (_r: string, kind: string) => { events.push(kind) } }
  const row = (over: Partial<ReplayProofReceiptRow['receipt']> = {}, rule = 'intra_tenant_rbac_bfla'): ReplayProofReceiptRow => ({
    receipt: { vulnClass: 'bfla', target: { origin: 'http://h' }, exchangeIds: ['e1'], oobEventIds: [], browserTraceIds: [], claimedDelta: '', ...over },
    verification: { confirmed: true, vulnClass: 'bfla', rule, reason: '', observed: '', expected: '' },
  })
  const base = { storage, runId: 'r', assignmentId: 'a', findingId: 'f', vulnClass: 'bfla' }
  let calls = 0
  const seam: LiveConfirmVetoSeam = { llmCall: () => { calls += 1; return '{"verdict":"uphold","vetoCode":null}' }, env: {} }
  assert.equal((await judgeLiveKernelConfirm(seam, { ...base, receiptRow: row({ oobEventIds: ['o1'] }) }))!.exemptReason, 'oob')
  assert.equal((await judgeLiveKernelConfirm(seam, { ...base, receiptRow: row({ browserTraceIds: ['b1'] }) }))!.exemptReason, 'browser_dom_sink')
  const seeded = await judgeLiveKernelConfirm(seam, {
    ...base, oracleId: 'tenancy_canary', receiptRow: row({}, 'tenancy_canary'),
    hostMintLedger: [{ canary: FRESH, ownerPersona: 'a', ownerTenant: 't', purpose: 'victim_seed', mintedInExchangeId: 'e1' }],
  })
  assert.equal(seeded!.exemptReason, 'tenancy_canary_victim_seed')
  assert.equal(calls, 0, 'exempt proofs never call the model')
  assert.equal((await judgeLiveKernelConfirm({ env: {} }, { ...base, receiptRow: row() }))!.skipped, 'no_llm')
  const failing = await judgeLiveKernelConfirm({ env: {}, llmCall: () => { throw new Error('boom') } }, { ...base, receiptRow: row() })
  assert.equal(failing!.verdict, 'uphold')
  assert.equal(failing!.statusAfter, 'confirmed')
  assert.ok(failing!.judgeError)
  assert.equal(await judgeLiveKernelConfirm({ env: { KOVO_VETO_JUDGE: 'off' } }, { ...base, receiptRow: row() }), null)
  assert.ok(events.every(k => k === 'v9.option7.confirm_veto_judge'))
})

test('flashJudgeCallFromTurnDriver: one complete-only tactical turn; the complete summary is the judge reply', async () => {
  const seen: Option7TurnRequest[] = []
  const call = flashJudgeCallFromTurnDriver(async req => { seen.push(req); return [{ tool: 'complete', summary: '{"verdict":"uphold","vetoCode":null}' }] })
  const out = await call({ lane: 'j2_confirm_veto', system: 'SYS', user: '{"task":"confirm_veto"}', responseSchema: {} })
  assert.equal(out, '{"verdict":"uphold","vetoCode":null}')
  assert.deepEqual(seen[0]!.toolNames, ['complete'])
  assert.equal(seen[0]!.role, 'tactical')
  assert.equal(seen[0]!.messages[1]!.content, '{"task":"confirm_veto"}')
  const silent = flashJudgeCallFromTurnDriver(async () => [{ tool: 'http_send', principalId: 'anon', origin: 'http://h', method: 'GET', path: '/' }])
  await assert.rejects(Promise.resolve(silent({ lane: 'j2_confirm_veto', system: '', user: '', responseSchema: {} })), /judge_no_complete/)
})

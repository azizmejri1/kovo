/**
 * Live KIS wiring (strictly outside the confirmation kernel): a live host-adjudicated `verify_claim` passes a
 * `kisSink { store, runId, attemptIndex, opId }` to `evaluateV11Claim`, so `kernel_input_snapshots` in `kovo.sqlite`
 * fills for offline `kovo-why` diffing. A store without the KIS table insert yields no sink, and persist failures
 * surface as a structured event. Kernel confirms persist as `confirmed` with no post-kernel demotion path.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { buildAdjudicatorFixtureInput, loadFixtures } from '../scripts/lib/golden-kernel-corpus.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { V9LiveMetrics, LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { createV9LiveOracleHandlers } from '../src/server/engine/oracle-tool-handlers.ts'
import { Store } from '../src/server/store.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { HostCanaryMintRecord, IntraTenantRolePremise } from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { liveClaimOpId, liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const FRESH = 'kovo_tc_f0e1d2c3b4a5968778695a4b3c2d1e0f'
const fixtures = new Map(loadFixtures().map(f => [f.id, f]))
const rbacTp = (): ReturnType<typeof buildAdjudicatorFixtureInput> => buildAdjudicatorFixtureInput(fixtures.get('owner-demotion-by-member-tp')!)

interface LiveCtx {
  storage: Store; runId: string
  handlers: ReturnType<typeof createV9LiveOracleHandlers>
  events: () => { kind: string; detail: Record<string, unknown> }[]
}

async function withLive<T>(opts: {
  personas: Map<string, ResolvedPersona>; ledger?: HostCanaryMintRecord[]; premises?: IntraTenantRolePremise[]
}, fn: (ctx: LiveCtx) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wire-veto-kis-'))
  const storage = new Store(dir)
  try {
    const origin = 'http://127.0.0.1:47031'
    const { runId } = await setupApprovedRun(storage, { seeds: [origin], environment: 'local-lab', tier: 3 })
    const run = storage.run(runId)
    const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'wire veto + kis', 'verify live claims')
    const grant = { canRead: () => true, audit: () => undefined, allowLocalLab: true, tier: 3, isStateChangeApproved: () => true, personas: opts.personas } as unknown as Grant
    const host = { storage, broker: undefined, canaryBroker: undefined, signal: new AbortController().signal } as unknown as LiveRunGraph
    const metrics: V9LiveMetrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' }
    const handlers = createV9LiveOracleHandlers({
      host, run, assignment, grant, secrets: [], metrics, approvedOrigins: [origin], verifyBackend: null,
      hostMintLedger: opts.ledger ?? [], hostRolePremises: opts.premises ?? [],
    })
    const events = (): { kind: string; detail: Record<string, unknown> }[] =>
      storage.eventsAfter(runId, 0, 5000).map(e => ({ kind: e.kind, detail: (typeof e.detail === 'string' ? JSON.parse(e.detail) : e.detail ?? {}) as Record<string, unknown> }))
    return await fn({ storage, runId, handlers, events })
  } finally {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  }
}

test('KIS: live verify_claim(intra_tenant_rbac) passes kisSink through to the v11 claim adjudicator and persists a snapshot', async () => {
  const fx = rbacTp()
  await withLive({ personas: fx.personas, premises: fx.hostRolePremises }, async ({ storage, runId, handlers }) => {
    const res = await handlers.submitVerifyScript!.adjudicateClaim!(fx.v11Claim, fx.recordedExchanges)
    assert.equal(res.confirmed, true, res.reason)
    assert.equal(res.adjudicatorPath, 'intra_tenant_rbac_bfla')
    assert.equal(storage.queryFindings(runId, {}).find(f => f.id === res.findingId)!.status, 'confirmed', 'kernel confirms persist as confirmed')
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

test('KIS: a live flow_canary confirm persists a snapshot carrying the probe op id', async () => {
  const origin = 'http://127.0.0.1:47031'
  const personas = new Map<string, ResolvedPersona>([
    ['org_a_owner', { handle: 'org_a_owner', authKind: 'bearer', tenantRef: 'org-a', privilege: 'owner', originAllowlist: [origin], secret: 'tok-a' } as unknown as ResolvedPersona],
    ['org_b_owner', { handle: 'org_b_owner', authKind: 'bearer', tenantRef: 'org-b', privilege: 'owner', originAllowlist: [origin], secret: 'tok-b' } as unknown as ResolvedPersona],
  ])
  const ledger: HostCanaryMintRecord[] = [{ canary: FRESH, ownerPersona: 'org_a_owner', ownerTenant: 'org-a', purpose: 'victim_seed' }]
  await withLive({ personas, ledger }, async ({ storage, runId, handlers }) => {
    const ex = (exchangeId: string, persona: string | undefined, method: string, pathAndQuery: string, status: number, responseBody: string, requestBody?: string): RecordedRequestExchange =>
      ({ exchangeId, origin, method, pathAndQuery, ...(persona ? { persona } : {}), requestHeaders: { accept: 'application/json' }, ...(requestBody ? { requestBody, requestJson: JSON.parse(requestBody) } : {}), status, responseBody, responseJson: JSON.parse(responseBody), timestampMs: Date.now() })
    const recorded = [
      ex('gx-1', 'org_a_owner', 'POST', '/api/docs', 201, JSON.stringify({ id: 'doc_1', title: FRESH }), JSON.stringify({ title: FRESH })),
      ex('gx-2', 'org_b_owner', 'GET', '/api/docs/doc_1', 200, JSON.stringify({ id: 'doc_1', title: FRESH })),
      ex('gx-3', undefined, 'GET', '/api/docs/doc_1', 401, '{"error":"unauthorized"}'),
    ]
    const res = await handlers.submitVerifyScript!.adjudicateClaim!({ oracle: 'flow_canary', canary: FRESH, seedExchangeId: 'gx-1', probeExchangeId: 'gx-2', anonControlExchangeId: 'gx-3' }, recorded)
    assert.equal(res.confirmed, true, res.reason)
    assert.equal(storage.queryFindings(runId, {}).find(f => f.id === res.findingId)!.status, 'confirmed')
    const kis = storage.listKernelInputSnapshots(runId)
    assert.equal(kis.length, 1)
    assert.equal(kis[0]!.oracle, 'flow_canary')
    assert.ok(kis[0]!.opId?.startsWith('GET /api/docs/'), 'flow_canary snapshots carry the probe op id')
  })
})

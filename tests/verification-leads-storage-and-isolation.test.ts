/**
 * Unverified verification leads are stored apart from findings, and the confirmed-only chokepoints fail closed:
 *   1. `verification_leads` upsert/dedup/list/dismiss/supersede roundtrip (no severity / replay spec / tier columns);
 *   2. `FindingSink.confirm` refuses any non-`confirmed` copy and supersedes open leads on the confirmed operation;
 *   3. `retest_finding` (Verify Fix) refuses a non-confirmed finding even when it carries a replay spec (L2);
 *   4. finding upserts never implicitly downgrade a confirmed row;
 *   5. 25 leads leave `countConfirmedForRun` / `findingCount` untouched while `leadsCount` reports them.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { Finding } from '../src/domain.ts'
import { FindingCodec } from '../src/server/core/dedup/finding-codec.ts'
import { Store } from '../src/server/store.ts'
import { createFindingSink, type ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4417'

async function approvedRun(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-verification-leads-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'leads', 'test')
  const sink = createFindingSink({ storage, run, assignment, secrets: [] })
  return { storage, run, assignment, sink }
}

const replaySpec = (method: string, path: string) =>
  ({
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: 'replay',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'medium',
    severityRationale: 'r',
    impact: 'r',
    remediation: 'r',
    recheckInstructions: 'r',
    assertionsJq: '.status == 200',
    spaCatchallControl: false,
    steps: [
      {
        id: 'probe-1',
        role: 'probe',
        description: 'terminal',
        request: { origin: ORIGIN, method, pathAndQuery: path, followRedirects: false },
      },
    ],
  }) as unknown as Extract<ConfirmedOutcome['replaySpec'], { version: unknown }>

function kernelOutcome(method: string, path: string, findingId?: string): ConfirmedOutcome {
  const receipt = {
    receipt: {
      vulnClass: 'bola',
      target: { origin: ORIGIN, method, pathAndQuery: path },
      exchangeIds: ['ex_1'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: '200',
    },
    verification: {
      confirmed: true,
      vulnClass: 'bola',
      rule: 'tenancy_canary',
      reason: 'confirmed',
      observed: '200',
      expected: '404',
    },
  } as unknown as ConfirmedOutcome['receipt']
  return {
    kind: 'kernel',
    ...(findingId ? { findingId } : {}),
    origin: ORIGIN,
    method,
    path,
    vulnClass: 'bola',
    sourceOrigins: [ORIGIN],
    receipt,
    artifact: { title: `kernel · ${method} ${path}`, payload: {} },
    replaySpec: replaySpec(method, path),
    finding: {
      title: `Cross-tenant access on ${path}`,
      status: 'confirmed',
      severity: 'medium',
      reason: 'r',
      remediation: 'r',
      impact: 'r',
      recheck: 'r',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      confidence: 'high',
      verification: 'v',
      verificationTier: 'runtime_confirmed',
      exchangeIds: ['ex_1'],
    },
  }
}

const lead = (runId: string, operationKey: string, extra: Record<string, unknown> = {}) => ({
  runId,
  origin: ORIGIN,
  method: operationKey.split(' ')[0]!,
  pathTemplate: operationKey.split(' ')[1]!,
  operationKey,
  vulnClass: 'bola',
  oracle: 'tenancy_canary',
  ...extra,
})

const eventCount = (storage: Store, runId: string, kind: string): number =>
  Number(
    (
      storage.client
        .prepare('SELECT count(*) AS c FROM events WHERE run_id = ? AND kind = ?')
        .get(runId, kind) as { c: number }
    ).c,
  )

test('verification_leads: upsert dedups by identity, lists, dismisses, and has no finding-tier columns', async t => {
  const { storage, run } = await approvedRun(t)
  const columns = (
    storage.client.prepare('PRAGMA table_info(verification_leads)').all() as Array<{ name: string }>
  ).map(c => c.name)
  for (const banned of ['severity', 'replay_spec_id', 'verification_tier']) {
    assert.equal(columns.includes(banned), false, `no ${banned} column`)
  }
  const first = storage.upsertVerificationLead(
    lead(run.id, 'GET /api/notes/:id', {
      rejectCode: 'missing_victim_canary',
      missingFact: 'victim_canary',
      exchangeIds: ['ex_a'],
      evidence: { status: 200 },
    }),
  )
  assert.equal(first.attemptCount, 1)
  assert.equal(first.operatorDisposition, 'open')
  const repeat = storage.upsertVerificationLead(
    lead(run.id, 'GET /api/notes/:id', {
      origin: `${ORIGIN.toUpperCase()}/`,
      exchangeIds: ['ex_a', 'ex_b'],
      evidence: { arm: 'victim' },
    }),
  )
  assert.equal(repeat.id, first.id, 'same identity (normalized origin) merges into one row')
  assert.equal(repeat.attemptCount, 2)
  assert.deepEqual([...repeat.exchangeIds], ['ex_a', 'ex_b'])
  assert.deepEqual(repeat.evidence, { status: 200, arm: 'victim' })
  assert.equal(repeat.rejectCode, 'missing_victim_canary', 'unspecified fields keep prior values')
  storage.upsertVerificationLead(lead(run.id, 'GET /api/notes/:id', { oracle: 'role_matrix' }))
  assert.equal(storage.listVerificationLeadsForRun(run.id).length, 2)
  assert.equal(storage.countVerificationLeadsForRun(run.id), 2)

  const dismissed = storage.setVerificationLeadDisposition(run.id, first.id, 'dismissed', 'benign')
  assert.equal(dismissed.operatorDisposition, 'dismissed')
  assert.equal(dismissed.operatorNote, 'benign')
  assert.equal(storage.countVerificationLeadsForRun(run.id), 1, 'dismissed leads are not live')
  assert.equal(storage.listVerificationLeadsForRun(run.id, { disposition: 'dismissed' }).length, 1)
  const again = storage.upsertVerificationLead(lead(run.id, 'GET /api/notes/:id'))
  assert.equal(
    again.operatorDisposition,
    'dismissed',
    'a repeat attempt never reopens a triaged lead',
  )
  assert.throws(
    () => storage.setVerificationLeadDisposition(run.id, first.id, 'confirmed' as never),
    (err: Error & { code?: string }) => err.code === 'invariant.verification_lead_disposition',
  )
})

test('FindingSink.confirm: confirmed-only, and supersedes open leads on the confirmed operation', async t => {
  const { storage, run, sink } = await approvedRun(t)
  const onOp = storage.upsertVerificationLead(lead(run.id, 'DELETE /api/admin/settings'))
  const otherOp = storage.upsertVerificationLead(lead(run.id, 'GET /api/admin/settings'))

  const base = kernelOutcome('DELETE', '/api/admin/settings', 'vetoed-id')
  for (const status of ['needs_review', 'pending', 'inconclusive', 'static_verified']) {
    const bad = { ...base, finding: { ...base.finding, status } } as unknown as ConfirmedOutcome
    assert.throws(
      () => sink.confirm(bad),
      (err: Error & { code?: string }) => err.code === 'invariant.finding_sink_confirmed_only',
    )
  }
  assert.equal(storage.queryFindings(run.id).length, 0, 'a refused confirm persists nothing')
  assert.equal(storage.countVerificationLeadsForRun(run.id), 2, 'and supersedes nothing')

  const ref = sink.confirm(kernelOutcome('DELETE', '/api/admin/settings'))
  assert.equal(ref.created, true)
  assert.equal(sink.confirmedPersisted, 1)
  const all = storage.listVerificationLeadsForRun(run.id, { includeSuperseded: true })
  assert.equal(all.find(l => l.id === onOp.id)!.supersededByFindingId, ref.findingId)
  assert.equal(all.find(l => l.id === otherOp.id)!.supersededByFindingId, null)
  assert.deepEqual(
    storage.listVerificationLeadsForRun(run.id).map(l => l.id),
    [otherOp.id],
  )
})

test('retest_finding (L2): fails closed on a non-confirmed finding even with a replay spec', async t => {
  const { storage, run, assignment, sink } = await approvedRun(t)
  const spec = storage.createReplaySpec(
    run,
    assignment,
    'pending-with-spec',
    replaySpec('GET', '/api/reports'),
    [ORIGIN],
  )
  storage.upsertFindingRecord({
    runId: run.id,
    assetId: run.candidates[0]!.id,
    goalRevision: run.goalRevision,
    findingId: 'pending-with-spec',
    checkId: 'chain',
    caseId: 'pending-with-spec',
    findingKind: 'multi_step_chain',
    replaySpecId: spec.id,
    sourceOrigins: [ORIGIN],
    verificationTier: null,
    verificationClass: 'open_proof_gap',
    finding: {
      id: 'pending-with-spec',
      title: 'Unproven report access',
      status: 'pending',
      severity: 'medium',
      origin: ORIGIN,
      reason: 'r',
      remediation: 'r',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
    } as unknown as Finding,
  })
  const command = (findingId: string) =>
    storage.command({
      requestId: `retest-${findingId}`,
      runId: run.id,
      action: 'retest_finding',
      findingId,
    })
  assert.throws(
    () => command('pending-with-spec'),
    (err: Error & { code?: string }) => err.code === 'invariant.retest_confirmed_only',
  )
  const ref = sink.confirm(kernelOutcome('GET', '/api/invoices'))
  assert.doesNotThrow(() => command(ref.findingId), 'a confirmed finding still queues a retest')
})

test('finding upserts never implicitly downgrade a confirmed row', async t => {
  const { storage, run, sink } = await approvedRun(t)
  const ref = sink.confirm(kernelOutcome('PUT', '/api/projects'))
  for (const status of ['inconclusive', 'pending', 'needs_review'] as const) {
    storage.updateProposedFinding(run, ref.findingId, { finding: { status } })
  }
  const statusOf = () => storage.queryFindings(run.id).find(f => f.id === ref.findingId)!.status
  assert.equal(statusOf(), 'confirmed')
  assert.equal(eventCount(storage, run.id, 'finding.downgrade_blocked'), 3)

  const current = storage.queryFindings(run.id).find(f => f.id === ref.findingId)!
  storage.upsertFindingRecord({
    runId: run.id,
    assetId: run.candidates[0]!.id,
    goalRevision: run.goalRevision,
    findingId: ref.findingId,
    existingId: ref.findingId,
    checkId: 'chain',
    caseId: ref.findingId,
    findingKind: 'multi_step_chain',
    sourceOrigins: [ORIGIN],
    verificationTier: null,
    verificationClass: 'open_proof_gap',
    finding: { ...current, status: 'inconclusive' },
  })
  assert.equal(statusOf(), 'confirmed')
  assert.equal(eventCount(storage, run.id, 'finding.downgrade_blocked'), 4)
})

test('25 leads never inflate confirmed or finding counts; rollups expose leadsCount', async t => {
  const { storage, run, sink } = await approvedRun(t)
  sink.confirm(kernelOutcome('PATCH', '/api/teams'))
  const confirmedBefore = FindingCodec.countConfirmedForRun(storage.client, run.id)
  const rollupBefore = storage.findingsRepo.rollupFindingCountsByRunIds([run.id]).get(run.id)!
  assert.equal(confirmedBefore, 1)
  assert.equal(rollupBefore.leadsCount, 0)
  for (let i = 0; i < 25; i += 1) {
    storage.upsertVerificationLead(lead(run.id, `GET /api/items/${i}`, { rejectCode: 'no_delta' }))
  }
  assert.equal(FindingCodec.countConfirmedForRun(storage.client, run.id), confirmedBefore)
  assert.equal(storage.confirmedFindingCount(run.id), confirmedBefore)
  const rollup = storage.findingsRepo.rollupFindingCountsByRunIds([run.id]).get(run.id)!
  assert.equal(rollup.confirmedCount, rollupBefore.confirmedCount)
  assert.equal(rollup.findingCount, rollupBefore.findingCount)
  assert.equal(rollup.leadsCount, 25)
  assert.equal(storage.countVerificationLeadsForRun(run.id), 25)
  const recent = storage.workspaceSummary().recentRuns.find(r => r.id === run.id) as
    | { leadsCount?: number; confirmedCount?: number }
    | undefined
  assert.equal(recent?.leadsCount, 25)
  assert.equal(recent?.confirmedCount, rollupBefore.confirmedCount)
})

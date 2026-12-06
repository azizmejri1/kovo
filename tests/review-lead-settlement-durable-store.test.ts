/**
 * Review-lead settlement against the REAL SQLite `Store` (no fake storage): the run-session escrow -> pure admission ->
 * `verification_leads` seam is durable, idempotent, secret-free, and self-explaining.
 *   1. an admitted lead persists ONE row (status / class / oracle / endpoint metadata) and a `v9.lead.settled` funnel;
 *   2. re-evaluating the same lead in a later session updates that row in place (no duplicate, operator triage kept);
 *   3. an all-dropped run (the live "evaluated > 0, rows = 0" shape) writes 0 rows AND a funnel naming the drop reasons;
 *   4. a repeat close is a no-op; a closed store is surfaced on trace counters + the settlement result, never thrown.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import {
  createRunSessionLeadEscrow,
  settleRunSessionLeads,
} from '../src/server/orchestration/run-session-leads.ts'
import { Store } from '../src/server/store.ts'
import type { ReviewLeadEscrow } from '../src/server/verify/leads/lead-escrow.ts'
import { createLeadRejectionTap } from '../src/server/verify/leads/rejection-tap.ts'
import {
  MARKER,
  ORIGIN,
  PERSONAS,
  PREMISE,
  RECORDED,
  ROTATE,
  strippedSnapshotRow,
} from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const OPERATION_KEY = `POST ${ROTATE}`
const REJECTION = {
  family: 'privilege_escalation',
  oracle: 'intra_tenant_rbac_bfla',
  reasonCode: 'missing_role_restriction_premise',
  exchangeIds: ['prb', 'denied'],
} as const

async function approvedRun(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-lead-settlement-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  return { storage, run }
}

/** One run session: bind the escrow, tap ONE premise-stripped kernel rejection, return the escrow to settle. */
function sessionWithRejection(
  graph: { storage: Store; trace: ReturnType<typeof createSeamTrace> },
  runId: string,
  opts: { withLowerRoleDenial: boolean },
): ReviewLeadEscrow {
  const escrow = createRunSessionLeadEscrow(graph, { id: runId }, 4)
  const row = strippedSnapshotRow()
  createLeadRejectionTap({
    escrow,
    runId,
    kisStore: { listKernelInputSnapshots: () => [row] },
    recordedExchanges: () =>
      opts.withLowerRoleDenial ? RECORDED : RECORDED.filter(e => e.exchangeId !== 'viewer_denied'),
    personas: PERSONAS,
    hostRolePremises: [PREMISE],
  }).observe({ ...REJECTION, exchangeIds: [...REJECTION.exchangeIds] })
  return escrow
}

const settledEvents = (storage: Store, runId: string): Array<Record<string, unknown>> =>
  (
    storage.client
      .prepare(
        "SELECT detail FROM events WHERE run_id = ? AND kind = 'v9.lead.settled' ORDER BY id",
      )
      .all(runId) as Array<{ detail: string }>
  ).map(r => JSON.parse(r.detail) as Record<string, unknown>)

const rawLeadRows = (storage: Store, runId: string): Array<Record<string, unknown>> =>
  storage.client.prepare('SELECT * FROM verification_leads WHERE run_id = ?').all(runId) as Array<
    Record<string, unknown>
  >

test('settlement persists an admitted lead durably in SQLite with status, class, oracle, and endpoint metadata', async t => {
  const { storage, run } = await approvedRun(t)
  const graph = { storage, trace: createSeamTrace() }
  const res = settleRunSessionLeads(
    graph,
    run,
    sessionWithRejection(graph, run.id, { withLowerRoleDenial: true }),
  )
  assert.deepEqual(res, {
    evaluated: 1,
    admitted: 1,
    suppressedByConfirmed: 0,
    persisted: 1,
    failed: 0,
  })

  const [lead, ...rest] = storage.listVerificationLeadsForRun(run.id)
  assert.equal(rest.length, 0)
  assert.equal(lead!.origin, ORIGIN)
  assert.equal(lead!.method, 'POST')
  assert.equal(lead!.pathTemplate, ROTATE)
  assert.equal(lead!.operationKey, OPERATION_KEY)
  assert.equal(lead!.vulnClass, 'privilege_escalation')
  assert.equal(lead!.oracle, 'intra_tenant_rbac_bfla')
  assert.equal(lead!.rejectCode, 'missing_role_restriction_premise')
  assert.equal(lead!.admitClass, 'premise_gap')
  assert.equal(lead!.operatorDisposition, 'open')
  assert.equal(lead!.attemptCount, 1)
  assert.equal(lead!.supersededByFindingId, null)
  assert.match(lead!.witnessKind ?? '', /P1_lower_role_denied/)
  assert.ok(lead!.exchangeIds.includes('prb') && lead!.exchangeIds.includes('viewer_denied'))
  assert.equal(typeof lead!.evidence.leadId, 'string')
  assert.equal(storage.countVerificationLeadsForRun(run.id), 1)
  assert.equal(graph.trace.get('seam.lead.persisted'), 1)
  assert.equal(graph.trace.get('seam.lead.settled'), 1)

  // Structured ids only: no request bodies, canary markers, or persona credential headers reach the lead row.
  const raw = JSON.stringify(rawLeadRows(storage, run.id))
  for (const leaked of [MARKER, 'x-persona', 'requestBody', 'responseBody']) {
    assert.ok(!raw.includes(leaked), `verification_leads row leaks ${leaked}`)
  }

  const [funnel, ...more] = settledEvents(storage, run.id)
  assert.equal(more.length, 0)
  assert.equal(funnel!.evaluated, 1)
  assert.equal(funnel!.admitted, 1)
  assert.equal(funnel!.persisted, 1)
  assert.deepEqual(funnel!.dropReasons, {})
  assert.deepEqual(funnel!.rejectClasses, { premise_gap: 1 })
})

test('re-evaluating the same lead in a later session updates the row in place and keeps operator triage', async t => {
  const { storage, run } = await approvedRun(t)
  const first = { storage, trace: createSeamTrace() }
  settleRunSessionLeads(
    first,
    run,
    sessionWithRejection(first, run.id, { withLowerRoleDenial: true }),
  )
  const [initial] = storage.listVerificationLeadsForRun(run.id)
  storage.setVerificationLeadDisposition(run.id, initial!.id, 'reverify_requested', 'operator')

  const second = { storage, trace: createSeamTrace() }
  const res = settleRunSessionLeads(
    second,
    run,
    sessionWithRejection(second, run.id, { withLowerRoleDenial: true }),
  )
  assert.equal(res.persisted, 1)

  const rows = rawLeadRows(storage, run.id)
  assert.equal(rows.length, 1, 'a re-evaluation must never duplicate the lead row')
  const [updated] = storage.listVerificationLeadsForRun(run.id)
  assert.equal(updated!.id, initial!.id)
  assert.equal(updated!.attemptCount, 2)
  assert.equal(updated!.operatorDisposition, 'reverify_requested')
  assert.ok(updated!.updatedAt >= initial!.updatedAt)
  assert.deepEqual([...updated!.exchangeIds].sort(), [...new Set(initial!.exchangeIds)].sort())
  assert.equal(settledEvents(storage, run.id).length, 2)
})

test('an all-dropped run writes zero rows and a settled funnel that names every drop reason', async t => {
  const { storage, run } = await approvedRun(t)
  const graph = { storage, trace: createSeamTrace() }
  const res = settleRunSessionLeads(
    graph,
    run,
    sessionWithRejection(graph, run.id, { withLowerRoleDenial: false }),
  )
  assert.equal(res.evaluated, 1)
  assert.equal(res.persisted, 0)
  assert.equal(rawLeadRows(storage, run.id).length, 0)
  const [funnel] = settledEvents(storage, run.id)
  assert.equal(funnel!.evaluated, 1)
  assert.equal(funnel!.admitted, 0)
  assert.equal(funnel!.persisted, 0)
  assert.deepEqual(funnel!.dropReasons, { no_independent_witness: 1 })
  assert.deepEqual(funnel!.rejectClasses, { premise_gap: 1 })
})

test('a repeat close is a no-op, and a closed store is counted instead of thrown or swallowed', async t => {
  const { storage, run } = await approvedRun(t)
  const graph = { storage, trace: createSeamTrace() }
  const escrow = sessionWithRejection(graph, run.id, { withLowerRoleDenial: true })
  assert.equal(settleRunSessionLeads(graph, run, escrow).persisted, 1)
  assert.deepEqual(settleRunSessionLeads(graph, run, escrow), {
    evaluated: 0,
    admitted: 0,
    suppressedByConfirmed: 0,
    persisted: 0,
    failed: 0,
  })
  assert.equal(rawLeadRows(storage, run.id).length, 1)
  assert.equal(
    settledEvents(storage, run.id).length,
    1,
    'a repeat close must not overwrite the funnel',
  )

  // A session that outlives its store: persistence fails loudly in the result and every lost event is counted.
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-lead-settlement-closed-'))
  const closed = new Store(dataDir)
  t.after(() => rmSync(dataDir, { recursive: true, force: true }))
  const lateGraph = { storage: closed, trace: createSeamTrace() }
  const late = sessionWithRejection(lateGraph, run.id, { withLowerRoleDenial: true })
  closed.close()
  const lateRes = settleRunSessionLeads(lateGraph, run, late)
  assert.equal(lateRes.persisted, 0)
  assert.equal(lateRes.failed, 1)
  assert.ok(lateGraph.trace.get('seam.lead.event_dropped') >= 3)
})

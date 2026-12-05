/**
 * Storage integrity + CLI / MCP / report / UI projection parity:
 *   1. `needs_review` survives insert, finding JSON updates, operator triage and a stale-trigger reopen (never `pending`);
 *   2. both CLIs gate CI on the emitted SARIF, so triage `false_positive` exits 0 and `severityOverride` is honored;
 *   3. MCP default listing drops superseded + operator-suppressed rows;
 *   4. report rows persist unmerged (read-time chain dedup respects per-row triage), one triage-precedence rule,
 *      uncapped `taintedFactIds`, `goalRevision` + `sourceOrigins` / `assetId` on run-detail findings;
 *   5. a notes-only save on a Gate-6 `withheld` patch keeps it `withheld`; patch runs refuse suppressed findings.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import test, { type TestContext } from 'node:test'
import { randomUUID } from 'node:crypto'
import type { Finding } from '../src/domain.ts'
import {
  isCurrentGoalRevisionFinding,
  projectRunFindings,
  resolveSavedReportTriage,
  runTaintedFactIds,
} from '../src/findings-view.ts'
import { patchApprovalRisk } from '../src/components/run/views/finding-proof-model.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import { findPatchableFindingRow } from '../src/server/verify/inline/exec-verify-exchange.ts'
import { determineExitCodeFromSarif, sarifReportableFindings } from '../scripts/cli.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const cliUrl = (f: string) =>
  pathToFileURL(join(import.meta.dirname, '..', 'packages', 'cli', 'src', f)).href
const runsCli = (await import(cliUrl('runs.mjs'))) as {
  sarifReportableFindings: (c: string) => Array<{ id: string; severity: string; status: string }>
  determineExitCode: (f: unknown[], failOn: string, status?: string) => number
}
const fixPrompt = (await import(cliUrl('fix-prompt.mjs'))) as {
  isReportableFinding: (f: unknown) => boolean
}

async function approvedRun(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-bh-parity-'))
  let storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const reopen = () => {
    storage.close()
    storage = new Store(dataDir)
    return storage
  }
  return { storage, run, reopen }
}

type RunRow = Awaited<ReturnType<typeof approvedRun>>['run']

function insertFinding(
  storage: Store,
  run: RunRow,
  f: Partial<Finding> & { id: string },
  kind = 'baseline_check',
) {
  const finding = {
    origin: ORIGIN,
    title: `Finding ${f.id}`,
    status: 'confirmed',
    severity: 'high',
    reason: 'r',
    remediation: 'r',
    category: 'misconfiguration',
    evidenceIds: [],
    exchangeIds: ['ex_1'],
    scopeRevision: run.scopeRevision,
    ...f,
  }
  storage.client
    .prepare(
      `INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, source_origins, finding)
     VALUES (?, ?, ?, ?, 'hsts', ?, ?, ?, ?)`,
    )
    .run(
      f.id,
      run.id,
      run.candidates[0]!.id,
      run.goalRevision,
      randomUUID(),
      kind,
      JSON.stringify([ORIGIN]),
      JSON.stringify(finding),
    )
}

const columns = (storage: Store, id: string) =>
  storage.client
    .prepare('SELECT status, triage_status, finding FROM findings WHERE id = ?')
    .get(id) as {
    status: string
    triage_status: string
    finding: string
  }

test('needs_review survives insert, JSON update, operator triage and a stale-trigger reopen', async t => {
  const { storage, run, reopen } = await approvedRun(t)
  insertFinding(storage, run, { id: 'nr-1', status: 'needs_review' })
  assert.equal(columns(storage, 'nr-1').status, 'needs_review', 'insert trigger keeps needs_review')

  storage.findingsRepo.triageFinding(
    'nr-1',
    { status: 'false_positive', severityOverride: 'info', notes: 'benign' },
    { runId: run.id },
  )
  const after = columns(storage, 'nr-1')
  assert.equal(after.status, 'needs_review', 'triage never rewrites the machine verdict')
  assert.equal(after.triage_status, 'false_positive')
  const json = JSON.parse(after.finding) as Finding & {
    operatorTriage: { status: string; severityOverride: string }
  }
  assert.equal(json.status, 'needs_review')
  assert.deepEqual(
    [json.operatorTriage.status, json.operatorTriage.severityOverride],
    ['false_positive', 'informational'],
  )

  // A data dir carrying the pre-fix trigger (hardcoded list without needs_review) self-heals on reopen.
  const stale = `CASE WHEN json_extract(NEW.finding, '$.status') IN ('pending', 'confirmed') THEN json_extract(NEW.finding, '$.status') ELSE 'pending' END`
  storage.client.exec(`DROP TRIGGER IF EXISTS findings_sync_promoted_update;
    CREATE TRIGGER findings_sync_promoted_update AFTER UPDATE OF finding ON findings
    WHEN NEW.status <> (${stale}) BEGIN UPDATE findings SET status = (${stale}) WHERE id = NEW.id; END;`)
  storage.client
    .prepare("UPDATE findings SET finding = json_set(finding, '$.reason', 'r2') WHERE id = 'nr-1'")
    .run()
  assert.equal(
    columns(storage, 'nr-1').status,
    'pending',
    'precondition: the stale trigger rewrites needs_review',
  )
  const reopened = reopen()
  assert.equal(
    columns(reopened, 'nr-1').status,
    'needs_review',
    'reopen re-backfills from finding JSON',
  )
  reopened.client
    .prepare("UPDATE findings SET finding = json_set(finding, '$.reason', 'r3') WHERE id = 'nr-1'")
    .run()
  assert.equal(
    columns(reopened, 'nr-1').status,
    'needs_review',
    'reinstalled trigger derives from findingStatuses',
  )
})

test('both CLIs gate on the emitted SARIF: false_positive exits 0, severityOverride honored', async t => {
  const { storage, run } = await approvedRun(t)
  insertFinding(storage, run, { id: 'cf-1', severity: 'high' })
  const gate = () => {
    const sarif = exportReportSarif(storage, run.id)
    const pkg = runsCli.sarifReportableFindings(sarif.content)
    const pkgExit = runsCli.determineExitCode(pkg, 'high', 'complete')
    const exit = determineExitCodeFromSarif(sarif.log, 'high', 'complete')
    assert.equal(pkgExit, exit, 'packages/cli and scripts/cli agree')
    return { exit, reportable: sarifReportableFindings(sarif.log) }
  }
  assert.deepEqual(gate(), {
    exit: 2,
    reportable: [{ id: 'cf-1', severity: 'high', runtimeConfirmed: true }],
  })

  storage.findingsRepo.triageFinding('cf-1', { severityOverride: 'low' }, { runId: run.id })
  assert.equal(gate().exit, 0, 'effective (overridden) severity is below --fail-on')
  storage.findingsRepo.triageFinding(
    'cf-1',
    { status: 'false_positive', severityOverride: null },
    { runId: run.id },
  )
  assert.deepEqual(gate(), { exit: 0, reportable: [] }, 'suppressed findings never fail CI')
  assert.throws(() => findPatchableFindingRow(storage, run.id, 'cf-1'), /triaged as false_positive/)
})

test('MCP default listing excludes superseded and operator-suppressed rows', () => {
  const base = { status: 'confirmed', severity: 'high' }
  assert.equal(fixPrompt.isReportableFinding(base), true)
  assert.equal(fixPrompt.isReportableFinding({ ...base, supersededByFindingId: 'x' }), false)
  for (const status of ['false_positive', 'accepted_risk']) {
    assert.equal(
      fixPrompt.isReportableFinding({ ...base, operatorTriage: { status } }),
      false,
      status,
    )
  }
  assert.equal(
    fixPrompt.isReportableFinding({ ...base, operatorTriage: { status: 'confirmed_by_operator' } }),
    true,
  )
})

test('report rows persist unmerged; triage on one chain duplicate never hides its group', async t => {
  const { storage, run } = await approvedRun(t)
  const chain = {
    status: 'static_verified' as const,
    severity: 'high' as const,
    title: 'Shared chain',
    cwe: 'CWE-639',
  }
  insertFinding(storage, run, { id: 'ch-a', ...chain }, 'multi_step_chain')
  insertFinding(storage, run, { id: 'ch-b', ...chain }, 'multi_step_chain')
  storage.writeReport(storage.run(run.id), false)
  const body = storage.runDetail(run.id).reports[0]!.body
  assert.deepEqual(
    body.findings.map(f => f.id).sort(),
    ['ch-a', 'ch-b'],
    'both rows stored unmerged',
  )

  const live = new Map([['ch-a', { status: 'false_positive' }]])
  const rows = body.findings.map(f => ({
    ...f,
    operatorTriage: resolveSavedReportTriage(undefined, live.get(f.id)),
  }))
  const view = projectRunFindings(rows, { approvedOrigins: [ORIGIN] })
  assert.deepEqual(
    view.reportable.map(i => i.finding.id),
    ['ch-b'],
    'the untriaged duplicate stays reportable',
  )
  assert.equal(view.counts.suppressed, 1)
  assert.equal(
    projectRunFindings(body.findings, { approvedOrigins: [ORIGIN] }).counts.reportable,
    1,
    'read-time dedup',
  )
})

test('one triage precedence; uncapped taint ids; goalRevision + scope columns on run-detail findings', async t => {
  assert.deepEqual(resolveSavedReportTriage({ status: 'open' }, { status: 'false_positive' }), {
    status: 'false_positive',
  })
  assert.deepEqual(resolveSavedReportTriage({ status: 'accepted_risk' }, null), {
    status: 'accepted_risk',
  })

  const { storage, run } = await approvedRun(t)
  insertFinding(storage, run, { id: 'cur-1', chainFactIds: ['fact-600'] })
  const worker = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'facts', 'test')
  const ins = storage.client.prepare(
    `INSERT INTO facts (id, run_id, assignment_id, scope_revision, goal_revision, kind, origin, summary, data,
       source_origins, evidence_ids, exchange_ids, tainted, created_at)
     VALUES (?, ?, ?, ?, ?, 'note', ?, 's', '{}', '[]', '[]', '[]', ?, ?)`,
  )
  for (let i = 0; i < 601; i++) {
    ins.run(
      `fact-${i}`,
      run.id,
      worker.id,
      run.scopeRevision,
      run.goalRevision,
      ORIGIN,
      i === 600 ? 1 : 0,
      i,
    )
  }
  const detail = storage.runDetail(run.id, { facts: { limit: 500 } })
  assert.equal(detail.facts.length, 500)
  assert.deepEqual(detail.taintedFactIds, ['fact-600'], 'tainted id beyond the facts page')
  assert.deepEqual(runTaintedFactIds(detail), ['fact-600'])

  const f = detail.findings.find(x => x.id === 'cur-1')!
  assert.deepEqual(
    [f.goalRevision, f.assetId, f.sourceOrigins],
    [run.goalRevision, run.candidates[0]!.id, [ORIGIN]],
  )
  assert.equal(isCurrentGoalRevisionFinding(f, run.goalRevision), true)
  assert.equal(
    isCurrentGoalRevisionFinding({ goalRevision: run.goalRevision - 1 }, run.goalRevision),
    false,
  )
})

test('notes-only save keeps a Gate-6 withheld patch withheld; withheld needs explicit approval', async t => {
  const { storage, run } = await approvedRun(t)
  insertFinding(storage, run, { id: 'pf-1' })
  const now = Date.now()
  storage.client
    .prepare(
      `INSERT INTO patch_proposals (id, run_id, finding_id, repo, status, diff, caller_compatibility, code_locations,
       review_notes, created_at, updated_at)
     VALUES ('pp-1', ?, 'pf-1', 'repo', 'withheld', '', 'attacker_only', '[]', '', ?, ?)`,
    )
    .run(run.id, now, now)
  const saved = storage.findingsRepo.updatePatchProposalReview(
    'pp-1',
    { status: 'pending', reviewNotes: 'looked at it' },
    { runId: run.id },
  )
  assert.equal(saved.status, 'withheld')
  assert.equal(saved.reviewNotes, 'looked at it')
  assert.match(
    patchApprovalRisk({
      status: 'withheld',
      callerCompatibility: 'attacker_only',
      dynamicRetestVerdict: 'skipped',
    }) ?? '',
    /withheld/,
  )
})

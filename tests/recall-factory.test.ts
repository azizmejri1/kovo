/**
 * recall-factory.mjs: read-only kovo.sqlite forensics -> ranked failure-class clusters + ticket stubs,
 * and the fail-closed $0 cassette `verify-lift` gate. Uses real temp SQLite DBs (node:sqlite).
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'recall-factory.mjs')

interface Cluster {
  rank: number
  key: string
  reasonCode: string
  failedStage: string
  oracle: string
  count: number
  share: number
  runs: number
  dbs: number[]
  tools: Record<string, number>
  rejectedBy: Record<string, number>
  sampleEvents: Array<{ db: number; eventId: number; runId: string }>
}
interface Ticket { schema: string; id: string; branch: string; priority: string; title: string; brief: string; acceptance: { gate: string; commands: string[] }; failureClass: { reasonCode: string; count: number } }
interface Report {
  schema: string
  sources: Array<{ db: number; file: string; relevantEvents: number; truncated: boolean }>
  totals: { events: number; confirmed: number; rejected: number; ok: number; malformed: number }
  byTool: Record<string, { events: number; confirmed: number; rejected: number; ok: number; malformed: number }>
  clusters: Cluster[]
  tickets: Ticket[]
}
interface LiftResult { pass: boolean; verdict: string; failures: string[]; delta: number | null }
interface FactoryModule {
  parseArgs(argv: string[]): Record<string, unknown>
  sanitizeCode(value: unknown, fallback?: string | null): string | null
  leadingReasonCode(reason: unknown): string | null
  clusterDatabases(paths: string[], opts?: Record<string, unknown>): Promise<Report>
  evaluateLift(baseline: unknown, candidate: unknown, opts?: { requireLift?: boolean }): LiftResult
  RecallFactoryUsageError: new (m: string) => Error
}
const mod = (await import(pathToFileURL(SCRIPT).href)) as FactoryModule

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-recall-factory-'))
  roots.push(d)
  return d
}

// Synthetic leak markers: none of these may ever appear in any report/ticket output.
const BODY_MARKER = 'LEAK_BODY_MARKER_7f3a'
const SECRET_TOKEN = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
const LEAK_NEEDLES = [BODY_MARKER, SECRET_TOKEN, 'Bearer', 'victim.example.com', '/api/users', 'user@example.com', 'sk-live', 'prose-reason-text']

type Row = { runId: string | null; kind: string; detail: unknown }

function makeDb(dir: string, name: string, rows: Row[]): string {
  const path = join(dir, name)
  const db = new DatabaseSync(path)
  db.exec(`CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id TEXT NOT NULL, run_id TEXT, kind TEXT NOT NULL,
    message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE exchanges (id TEXT PRIMARY KEY, body TEXT NOT NULL);`)
  db.prepare('INSERT INTO exchanges (id, body) VALUES (?, ?)').run('ex-1', `<html>${BODY_MARKER} ${SECRET_TOKEN}</html>`)
  const ins = db.prepare('INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)')
  let t = 1
  for (const r of rows) {
    const detail = typeof r.detail === 'string' ? r.detail : JSON.stringify(r.detail)
    ins.run('ws-1', r.runId, r.kind, `raw message <html>${BODY_MARKER}</html> Bearer ${SECRET_TOKEN} prose-reason-text`, detail, t++)
  }
  db.close()
  return path
}

const VR = 'v9.option7.verify_result'
const SVS = 'v9.option7.submit_verify_script'
const premiseReject = (oracleId: string) => ({
  assetId: 'asset-1', verified: false, outcome: 'rejected', failedStage: 'kernel_verdict_rejected', rejectedBy: 'confirmation_kernel', oracleId,
  reason: `missing_role_restriction_premise: prose-reason-text Bearer ${SECRET_TOKEN} at https://victim.example.com/api/users/42`,
})

function db1Rows(): Row[] {
  return [
    { runId: 'run-a', kind: VR, detail: premiseReject('tenancy_canary') },
    { runId: 'run-b', kind: VR, detail: premiseReject('tenancy_canary') },
    { runId: 'run-a', kind: SVS, detail: { assignmentId: 'as-1', confirmed: false, composite: false, reason: 'claims_missing: prose-reason-text', failedStage: 'script_claims', rejectedBy: 'script_runtime', errorCode: 'claims_missing', vulnClass: 'idor' } },
    { runId: 'run-a', kind: SVS, detail: { assignmentId: 'as-1', confirmed: false, composite: false, reason: 'prose-reason-text only', failedStage: 'script_claims', rejectedBy: 'script_runtime', errorCode: 'claims_missing', vulnClass: 'idor' } },
    { runId: 'run-a', kind: VR, detail: { verified: false, outcome: 'rejected', failedStage: 'kernel_verdict_rejected', compositeFailedStage: 'terminal_impact', rejectedBy: 'composite_receipt', oracleId: 'rbac', reason: 'composite_stage_rejected: prose-reason-text' } },
    // Hostile detail values: URL / email / secret-shaped codes must collapse to `redacted`.
    { runId: 'run-a', kind: VR, detail: { verified: false, outcome: 'rejected', failedStage: 'https://victim.example.com/api/users/42', oracleId: 'user@example.com', errorCode: SECRET_TOKEN, rejectedBy: 'Bearer sk-live-xyz' } },
    { runId: 'run-a', kind: VR, detail: { verified: true, outcome: 'confirmed', oracleId: 'tenancy_canary', reason: 'confirmed prose-reason-text' } },
    { runId: 'run-a', kind: SVS, detail: { confirmed: true, composite: true, reason: 'ok', vulnClass: 'idor' } },
    { runId: 'run-a', kind: 'world_builder', detail: { assignmentId: 'as-0', personas: 2, canaryNodes: 3, derivedCredentials: 1, appTenants: 2, unsynthesizable: 0, setupRequests: 4 } },
    { runId: 'run-b', kind: 'world_builder', detail: { assignmentId: 'as-0', personas: 0, canaryNodes: 0, derivedCredentials: 0, appTenants: 0, unsynthesizable: 0, setupRequests: 0, skippedReason: 'no_manifest' } },
    { runId: 'run-a', kind: VR, detail: 'not-json <html>' },
    { runId: 'run-a', kind: 'run.started', detail: { note: `${BODY_MARKER} ${SECRET_TOKEN}` } },
    { runId: 'run-a', kind: 'v9.option7.tool_call', detail: { failedStage: 'kernel_verdict_rejected', errorCode: 'claims_missing' } },
  ]
}

function db2Rows(): Row[] {
  return [{ runId: 'run-c', kind: VR, detail: premiseReject('tenancy_canary') }]
}

function sha(path: string): string {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}

function fixtureDbs(): { dir: string; db1: string; db2: string } {
  const dir = tmp()
  return { dir, db1: makeDb(dir, 'kovo.sqlite', db1Rows()), db2: makeDb(dir, 'kovo-2.sqlite', db2Rows()) }
}

function runCli(args: string[]) {
  return spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', timeout: 30_000 })
}

function assertNoLeak(text: string): void {
  for (const needle of LEAK_NEEDLES) assert.equal(text.includes(needle), false, `output leaked ${needle}`)
}

const EXPECTED_RANKING = [
  { rank: 1, key: 'missing_role_restriction_premise|kernel_verdict_rejected|tenancy_canary', count: 3, runs: 3, dbs: [1, 2], share: 0.375 },
  { rank: 2, key: 'claims_missing|script_claims|idor', count: 2, runs: 1, dbs: [1], share: 0.25 },
  { rank: 3, key: 'composite_stage_rejected|terminal_impact|rbac', count: 1, runs: 1, dbs: [1], share: 0.125 },
  { rank: 4, key: 'no_manifest|world_skipped|world_builder', count: 1, runs: 1, dbs: [1], share: 0.125 },
  { rank: 5, key: 'redacted|redacted|redacted', count: 1, runs: 1, dbs: [1], share: 0.125 },
]

describe('recall-factory cluster (kovo.sqlite forensics)', () => {
  it('clusters rejections by (reasonCode, failedStage, oracle) with exact deterministic ranking across DBs', async () => {
    const { db1, db2 } = fixtureDbs()
    const report = await mod.clusterDatabases([db1, db2])
    assert.equal(report.schema, 'kovo.recall-factory.forensics/v1')
    assert.deepEqual(report.clusters.map(c => ({ rank: c.rank, key: c.key, count: c.count, runs: c.runs, dbs: c.dbs, share: c.share })), EXPECTED_RANKING)
    assert.deepEqual(report.totals, { events: 12, confirmed: 2, rejected: 8, ok: 1, malformed: 1 })
    assert.deepEqual(report.byTool, {
      submit_verify_script: { events: 3, confirmed: 1, rejected: 2, ok: 0, malformed: 0 },
      verify_chain: { events: 7, confirmed: 1, rejected: 5, ok: 0, malformed: 1 },
      world_builder: { events: 2, confirmed: 0, rejected: 1, ok: 1, malformed: 0 },
    })
    assert.deepEqual(report.sources, [
      { db: 1, file: 'kovo.sqlite', relevantEvents: 11, truncated: false },
      { db: 2, file: 'kovo-2.sqlite', relevantEvents: 1, truncated: false },
    ])
    const top = report.clusters[0]!
    assert.deepEqual(top.tools, { verify_chain: 3 })
    assert.deepEqual(top.rejectedBy, { confirmation_kernel: 3 })
    assert.deepEqual(top.sampleEvents, [{ db: 1, eventId: 1, runId: 'run-a' }, { db: 1, eventId: 2, runId: 'run-b' }, { db: 2, eventId: 1, runId: 'run-c' }])
    // Composite stage wins over the outer failedStage (foundry scorecard parity).
    assert.equal(report.clusters[2]!.failedStage, 'terminal_impact')
    assert.deepEqual(report.clusters[4]!.rejectedBy, { redacted: 1 })
  })

  it('never leaks raw bodies, messages, reason prose, URLs, emails, or secrets', async () => {
    const { db1, db2 } = fixtureDbs()
    const report = await mod.clusterDatabases([db1, db2])
    assertNoLeak(JSON.stringify(report))
  })

  it('opens DBs read-only (byte-identical, no sidecar files)', async () => {
    const { dir, db1, db2 } = fixtureDbs()
    const before = { db1: sha(db1), db2: sha(db2), files: readdirSync(dir).sort() }
    await mod.clusterDatabases([db1, db2])
    const r = runCli(['cluster', '--sqlite', db1, db2])
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual({ db1: sha(db1), db2: sha(db2), files: readdirSync(dir).sort() }, before)
  })

  it('emits ready-to-queue ticket stubs for the top-ranked classes', async () => {
    const { db1, db2 } = fixtureDbs()
    const report = await mod.clusterDatabases([db1, db2], { top: 3, target: 'edgekit', cassettes: '/tmp/cas', baseline: '/tmp/base.json' })
    assert.equal(report.tickets.length, 3)
    assert.deepEqual(report.tickets.map(t => [t.failureClass.reasonCode, t.priority]), [['missing_role_restriction_premise', 'P0'], ['claims_missing', 'P0'], ['composite_stage_rejected', 'P1']])
    const t = report.tickets[0]!
    assert.equal(t.schema, 'kovo.recall-factory.ticket/v1')
    assert.match(t.id, /^recall-missing-role-restriction-premise-ke[a-z0-9-]*-[0-9a-f]{8}$/)
    assert.equal(t.branch, `agents/${t.id}`)
    assert.equal(t.acceptance.gate, 'verify-lift')
    assert.ok(t.acceptance.commands.some(c => c.includes('--playback-cassettes /tmp/cas') && c.includes('--target edgekit')))
    assert.ok(t.acceptance.commands.some(c => c.startsWith('node scripts/recall-factory.mjs verify-lift --baseline /tmp/base.json')))
    // Ticket ids are stable across runs (hash of the cluster key).
    const again = await mod.clusterDatabases([db1, db2], { top: 3 })
    assert.deepEqual(again.tickets.map(x => x.id), report.tickets.map(x => x.id))
    const minCount = await mod.clusterDatabases([db1, db2], { minCount: 2 })
    assert.equal(minCount.tickets.length, 2)
  })

  it('CLI writes --out / --tickets-out and stdout matches the report', () => {
    const { dir, db1, db2 } = fixtureDbs()
    const out = join(dir, 'forensics.json')
    const ticketsOut = join(dir, 'tickets.json')
    const r = runCli(['cluster', '--sqlite', db1, '--sqlite', db2, '--out', out, '--tickets-out', ticketsOut, '--top', '2'])
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(readFileSync(out, 'utf8')) as Report
    assert.deepEqual(JSON.parse(r.stdout), report)
    assert.deepEqual(report.clusters.map(c => c.key), EXPECTED_RANKING.map(c => c.key))
    assert.deepEqual((JSON.parse(readFileSync(ticketsOut, 'utf8')) as Ticket[]).map(t => t.id), report.tickets.map(t => t.id))
    assert.equal(report.tickets.length, 2)
    assertNoLeak(r.stdout + r.stderr + readFileSync(out, 'utf8') + readFileSync(ticketsOut, 'utf8'))
  })

  it('--dry-run plans end to end without writing files', () => {
    const { dir, db1 } = fixtureDbs()
    const out = join(dir, 'forensics.json')
    const r = runCli(['cluster', '--sqlite', db1, '--out', out, '--dry-run', '--target', 'edgekit'])
    assert.equal(r.status, 0, r.stderr)
    assert.equal(existsSync(out), false)
    const plan = JSON.parse(r.stdout) as { dryRun: boolean; wouldWrite: string[]; plan: Array<{ action: string }>; report: Report }
    assert.equal(plan.dryRun, true)
    assert.deepEqual(plan.wouldWrite, [out])
    assert.deepEqual(plan.plan.map(s => s.action), ['cluster', 'queue_tickets', 'record_cassettes', 'playback_candidate', 'verify_lift'])
    assert.equal(plan.report.totals.rejected, 7)
    assertNoLeak(r.stdout)
  })

  it('fails closed on a missing DB or a DB without an events table', () => {
    const dir = tmp()
    const missing = runCli(['cluster', '--sqlite', join(dir, 'nope.sqlite')])
    assert.equal(missing.status, 1)
    assert.equal((JSON.parse(missing.stdout) as { error: string }).error, 'sqlite_not_found')
    const empty = join(dir, 'empty.sqlite')
    new DatabaseSync(empty).close()
    const noEvents = runCli(['cluster', '--sqlite', empty])
    assert.equal(noEvents.status, 1)
    assert.equal((JSON.parse(noEvents.stdout) as { error: string }).error, 'events_table_missing')
  })
})

describe('recall-factory code sanitization', () => {
  it('keeps enum codes and redacts URL / path / email / IP / host / secret shapes', () => {
    for (const ok of ['kernel_verdict_rejected', 'claims_missing', 'tenancy_canary', 'composite_receipt', 'v9.option7']) assert.equal(mod.sanitizeCode(ok), ok)
    for (const bad of ['https://x.example.com/a', '/api/users', 'a@b.io', '10.0.0.1', 'victim.example.com', SECRET_TOKEN, 'eyJhbGciOiJIUzI1NiJ9abc123def456', 'has space', 'run12345678', 42, { a: 1 }]) {
      assert.equal(mod.sanitizeCode(bad), 'redacted', `expected redaction for ${String(bad)}`)
    }
    assert.equal(mod.sanitizeCode(undefined), 'unknown')
    assert.equal(mod.leadingReasonCode('missing_role_restriction_premise: prose'), 'missing_role_restriction_premise')
    assert.equal(mod.leadingReasonCode('Confirmation kernel rejected'), null)
    assert.equal(mod.leadingReasonCode('singleword prose'), null)
  })
})

describe('recall-factory verify-lift (fail-closed $0 cassette lift gate)', () => {
  it('evaluateLift: lift / no-regression pass only at zero FP and zero twin FP', () => {
    assert.deepEqual(mod.evaluateLift({ confirmed: 3 }, { confirmed: 5, fp: 0, twinFp: 0 }), {
      pass: true, verdict: 'lift', failures: [], baseline: { confirmed: 3 }, candidate: { confirmed: 5, fp: 0, twinFp: 0 }, delta: 2,
    })
    assert.equal(mod.evaluateLift({ confirmed: 3 }, { confirmed: 3, fp: 0, twinFp: 0 }).verdict, 'no_regression')
    assert.deepEqual(mod.evaluateLift({ confirmed: 3 }, { confirmed: 9, fp: 1, twinFp: 0 }).failures, ['candidate_fp_nonzero'])
    assert.deepEqual(mod.evaluateLift({ confirmed: 3 }, { confirmed: 9, fp: 0, twinFp: 2 }).failures, ['candidate_twin_fp_nonzero'])
    assert.deepEqual(mod.evaluateLift({ confirmed: 3 }, { confirmed: 2, fp: 0, twinFp: 0 }).failures, ['tp_regression'])
    assert.deepEqual(mod.evaluateLift({ confirmed: 3 }, { confirmed: 3, fp: 0, twinFp: 0 }, { requireLift: true }).failures, ['no_tp_lift'])
    assert.deepEqual(mod.evaluateLift({}, { confirmed: 3, fp: 0 }).failures, ['baseline_confirmed_missing', 'candidate_twinFp_missing'])
    assert.deepEqual(mod.evaluateLift({ confirmed: 1 }, { confirmed: '4', fp: -1, twinFp: 0.5 }).failures, ['candidate_confirmed_invalid', 'candidate_fp_invalid', 'candidate_twinFp_invalid'])
    assert.equal(mod.evaluateLift({ totals: { confirmed: 1 } }, { scorecard: { confirmed: 2, fp: 0, twinFp: 0 } }).verdict, 'lift')
  })

  function cards(baseline: unknown, candidate: unknown | string) {
    const dir = tmp()
    const b = join(dir, 'baseline.json')
    const c = join(dir, 'candidate.json')
    writeFileSync(b, JSON.stringify(baseline))
    writeFileSync(c, typeof candidate === 'string' ? candidate : JSON.stringify(candidate))
    return { b, c, dir }
  }

  it('CLI exits 0 on TP lift at 0 FP and on equal TP (no regression)', () => {
    const lift = cards({ confirmed: 4, fp: 0, twinFp: 0 }, { confirmed: 6, fp: 0, twinFp: 0 })
    const r = runCli(['verify-lift', '--baseline', lift.b, '--candidate', lift.c])
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual((JSON.parse(r.stdout) as { gate: string; verdict: string; delta: number }), { ...JSON.parse(r.stdout), gate: 'pass', verdict: 'lift', delta: 2 })
    const same = cards({ confirmed: 4 }, { confirmed: 4, fp: 0, twinFp: 0 })
    assert.equal(runCli(['verify-lift', '--baseline', same.b, '--candidate', same.c]).status, 0)
    assert.equal(runCli(['verify-lift', '--baseline', same.b, '--candidate', same.c, '--require-lift']).status, 1)
  })

  it('CLI fails closed (exit 1) on any FP, any twin FP, TP regression, missing fields, or unreadable input', () => {
    const cases: Array<[string, unknown, unknown | string]> = [
      ['candidate_fp_nonzero', { confirmed: 4 }, { confirmed: 9, fp: 1, twinFp: 0 }],
      ['candidate_twin_fp_nonzero', { confirmed: 4 }, { confirmed: 9, fp: 0, twinFp: 1 }],
      ['tp_regression', { confirmed: 4 }, { confirmed: 3, fp: 0, twinFp: 0 }],
      ['candidate_twinFp_missing', { confirmed: 4 }, { confirmed: 9, fp: 0 }],
      ['candidate_scorecard_malformed_json', { confirmed: 4 }, '{not json'],
    ]
    for (const [code, baseline, candidate] of cases) {
      const { b, c } = cards(baseline, candidate)
      const r = runCli(['verify-lift', '--baseline', b, '--candidate', c])
      assert.equal(r.status, 1, `${code}: ${r.stderr}`)
      const out = JSON.parse(r.stdout) as { gate: string; failures: string[] }
      assert.equal(out.gate, 'fail')
      assert.ok(out.failures.includes(code), `${code} not in ${out.failures.join(',')}`)
    }
    const { dir, c } = cards({ confirmed: 1 }, { confirmed: 1, fp: 0, twinFp: 0 })
    const missing = runCli(['verify-lift', '--baseline', join(dir, 'absent.json'), '--candidate', c])
    assert.equal(missing.status, 1)
    assert.deepEqual((JSON.parse(missing.stdout) as { failures: string[] }).failures, ['baseline_scorecard_not_found'])
  })

  it('--dry-run reports wouldPass without gating', () => {
    const { b, c } = cards({ confirmed: 4 }, { confirmed: 9, fp: 1, twinFp: 0 })
    const r = runCli(['verify-lift', '--baseline', b, '--candidate', c, '--dry-run'])
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout) as { gate: string; wouldPass: boolean; dryRun: boolean }
    assert.equal(out.gate, 'dry_run')
    assert.equal(out.dryRun, true)
    assert.equal(out.wouldPass, false)
  })
})

describe('recall-factory argument parsing', () => {
  it('rejects unknown subcommands, flags, and cross-subcommand flags with exit 2', () => {
    for (const args of [[], ['bogus'], ['cluster'], ['cluster', '--sqlite'], ['cluster', '--sqlite', 'a', '--candidate', 'c'], ['verify-lift', '--baseline', 'b'], ['verify-lift', '--baseline', 'b', '--candidate', 'c', '--sqlite', 'x'], ['cluster', '--sqlite', 'a', '--top', '0'], ['cluster', '--sqlite', 'a', '--wat']]) {
      assert.throws(() => mod.parseArgs(args), mod.RecallFactoryUsageError, JSON.stringify(args))
    }
    assert.equal(runCli(['bogus']).status, 2)
    assert.equal(runCli(['--help']).status, 0)
    const parsed = mod.parseArgs(['cluster', '--sqlite', 'a.sqlite', 'b.sqlite', '--top=3', '--dry-run'])
    assert.deepEqual([parsed.sqlite, parsed.top, parsed.dryRun], [['a.sqlite', 'b.sqlite'], 3, true])
  })
})

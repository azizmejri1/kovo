/**
 * wave-forensics-summary: `$0`-LLM funnel extraction from a synthetic run directory (temp `kovo.sqlite` +
 * `agent-sessions/<session>.sqlite`). Verifies JSON + Markdown output, red-flag detection, the clean-run
 * no-flag case, and the privacy invariant (no body/header/secret column is ever queried and no planted
 * secret or body text reaches either output).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'

// @ts-expect-error -- untyped ESM script
import * as wf from '../scripts/wave-forensics-summary.mjs'

const PLANTED_SECRET = 'sk-live-PLANTEDSECRET0001'
const PLANTED_BODY = 'PLANTED_RAW_BODY_TEXT'
const root = mkdtempSync(join(tmpdir(), 'wave-forensics-'))
after(() => rmSync(root, { recursive: true, force: true }))

const STORE_DDL = `
  CREATE TABLE runs (id TEXT PRIMARY KEY, status TEXT, phase TEXT, created_at INTEGER);
  CREATE TABLE assignments (id TEXT PRIMARY KEY, run_id TEXT, session_id TEXT);
  CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT, message TEXT, detail TEXT);
  CREATE TABLE findings (id TEXT PRIMARY KEY, run_id TEXT, check_id TEXT, case_id TEXT, status TEXT, cwe TEXT,
    verification_class TEXT, superseded_by_finding_id TEXT, finding TEXT);
  CREATE TABLE verification_leads (id TEXT PRIMARY KEY, run_id TEXT, origin TEXT, method TEXT, path_template TEXT,
    operation_key TEXT, vuln_class TEXT, oracle TEXT, reject_code TEXT, evidence_json TEXT, exchange_ids_json TEXT,
    superseded_by_finding_id TEXT, operator_note TEXT);
  CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT, attempt_index INTEGER, oracle TEXT,
    op_id TEXT, outcome TEXT, reason_code TEXT, snapshot_json TEXT, created_at TEXT);
  CREATE TABLE broker_exchanges (id TEXT PRIMARY KEY, run_id TEXT, body_preview TEXT, req_headers TEXT, resp_headers TEXT);
`

interface Fixture {
  readonly withAuditorEmit: boolean
  readonly flags: boolean
}

function buildRun(app: string, fx: Fixture): string {
  const dataDir = join(root, app, 'data')
  mkdirSync(join(dataDir, 'agent-sessions'), { recursive: true })
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.exec(STORE_DDL)
  db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?)').run('run-1', 'completed', 'report', 1)
  db.prepare('INSERT INTO assignments VALUES (?, ?, ?)').run('a1', 'run-1', 'sess-1')
  const event = (kind: string, detail: Record<string, unknown>) =>
    db
      .prepare('INSERT INTO events (run_id, kind, message, detail) VALUES (?, ?, ?, ?)')
      .run('run-1', kind, `${PLANTED_BODY} ${PLANTED_SECRET}`, JSON.stringify(detail))
  event('swarm.code_auditor.started', { workerId: 'code_auditor-1' })
  event('swarm.code_auditor.sink_index', {
    filesScanned: fx.flags ? 20001 : 812,
    sinks: 44,
    truncated: fx.flags,
    truncationReason: fx.flags ? 'max_files' : null,
  })
  event('swarm.code_auditor.finished', {
    workerId: 'code_auditor-1',
    turnsUsed: 12,
    blueprintsEmitted: fx.withAuditorEmit ? 3 : 0,
    stopReason: 'completed',
  })
  event('session.sink_compiler.hypotheses_bound', {
    count: fx.flags ? 0 : 6,
    byKind: fx.flags ? {} : { sql_sink: 4, ssrf_sink: 2 },
    entrypoints: 9,
    scoped: true,
    truncated: false,
  })
  event('swarm.hypothesis_units.scheduled', {
    units: fx.flags ? 0 : 6,
    hypotheses: fx.flags ? 0 : 6,
  })
  event('v9.lead.evaluated', { verdict: 'admitted' })
  event('v9.lead.evaluated', { verdict: 'refuted' })
  event('swarm.verify_finding.host_premises_attested', {
    handlerRef: 'h',
    siblingRef: 's',
    attested: !fx.flags,
    kernelBindable: !fx.flags,
  })
  event('swarm.verify_finding.kernel_evaluations', {
    oracleId: 'intra_tenant_rbac_bfla',
    confirmed: true,
    rounds: 1,
  })
  event('v9.option7.verify_result', {
    verified: true,
    oracleId: 'intra_tenant_rbac_bfla',
    vulnClass: 'intra_tenant_rbac_bfla',
    findingId: 'f-1',
  })
  for (let i = 0; i < 3; i++)
    event('v9.option7.verify_result', {
      verified: false,
      failedStage: 'oracle_failed',
      rejectedBy: 'confirmation_kernel',
      oracleId: 'tenancy_canary',
      family: 'idor',
      reason: `${PLANTED_SECRET} free text`,
      offendingKey: PLANTED_SECRET,
    })
  if (fx.flags) event('swarm.run_aborted', { unitsDropped: 4, pendingDropped: 1 })

  db.prepare('INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
    'f-1',
    'run-1',
    'intra_tenant_rbac_bfla',
    'POST /api/admin/users?x=1',
    'confirmed',
    'CWE-285',
    'runtime_confirmed',
    null,
    JSON.stringify({ status: 'confirmed', title: PLANTED_BODY }),
  )
  if (!fx.flags) {
    db.prepare('INSERT INTO verification_leads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
      'l-1',
      'run-1',
      'https://app.test',
      'GET',
      '/api/items/{id}',
      'GET /api/items/{id}',
      'idor',
      'tenancy_canary',
      'missing_role_restriction_premise',
      JSON.stringify({ body: PLANTED_BODY }),
      '[]',
      null,
      PLANTED_SECRET,
    )
  }
  db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
    'k1',
    'run-1',
    0,
    'intra_tenant_rbac_bfla',
    null,
    'confirmed',
    null,
    JSON.stringify({ s: PLANTED_SECRET }),
    'now',
  )
  db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
    'k2',
    'run-1',
    1,
    'tenancy_canary',
    null,
    'rejected',
    'claims_missing',
    JSON.stringify({ s: PLANTED_SECRET }),
    'now',
  )
  db.prepare('INSERT INTO broker_exchanges VALUES (?, ?, ?, ?, ?)').run(
    'x1',
    'run-1',
    PLANTED_BODY,
    PLANTED_SECRET,
    PLANTED_SECRET,
  )
  db.close()

  const sdb = new DatabaseSync(join(dataDir, 'agent-sessions', 'sess-1.sqlite'))
  sdb.exec('CREATE TABLE entries (id INTEGER PRIMARY KEY, commit_seq INTEGER, record TEXT)')
  const tools = fx.withAuditorEmit
    ? ['read_source', 'code_graph', 'emit_blueprint']
    : ['read_source', 'grep_source']
  const turn = (assetId: string, names: string[]) => ({
    id: 'e',
    conversationId: 'c',
    kind: 'v9.option7.turn',
    data: { assetId, branchId: 'w', turn: 1, turnsExecuted: 1 },
    model: [
      {
        role: 'assistant',
        content: [
          { type: 'text', text: PLANTED_BODY },
          ...names.map((name, i) => ({
            type: 'toolCall',
            id: `c${i}`,
            name,
            arguments: { q: PLANTED_SECRET },
          })),
        ],
      },
      {
        role: 'toolResult',
        toolCallId: 'c0',
        toolName: names[0],
        content: [{ type: 'text', text: PLANTED_BODY }],
      },
    ],
  })
  sdb
    .prepare('INSERT INTO entries VALUES (?, ?, ?)')
    .run(1, 1, JSON.stringify(turn('swarm:code_auditor', tools)))
  sdb
    .prepare('INSERT INTO entries VALUES (?, ?, ?)')
    .run(2, 2, JSON.stringify(turn('swarm:hunter', ['http_request'])))
  sdb.close()
  return join(dataDir, 'kovo.sqlite')
}

const cleanDb = buildRun('clean-app', { withAuditorEmit: true, flags: false })
const flaggedDb = buildRun('flagged-app', { withAuditorEmit: false, flags: true })

describe('wave-forensics-summary', () => {
  it('extracts the structured recall + precision funnel for a healthy run without red flags', () => {
    const [s] = wf.summarizeDb(cleanDb)
    assert.equal(s.app, 'clean-app')
    assert.equal(s.confirmedFindings.count, 1)
    assert.deepEqual(s.confirmedFindings.items[0], {
      cwe: 'CWE-285',
      vulnClass: 'intra_tenant_rbac_bfla',
      method: 'POST',
      path: '/api/admin/users',
      oracle: 'intra_tenant_rbac_bfla',
    })
    assert.equal(s.codeAuditor.toolSurfaceSource, 'transcript_observed')
    assert.deepEqual(s.codeAuditor.tools, ['code_graph', 'emit_blueprint', 'read_source'])
    assert.equal(s.codeAuditor.hasEmitBlueprint, true)
    assert.equal(s.codeAuditor.hasCodeGraph, true)
    assert.equal(s.codeAuditor.blueprintsEmitted, 3)
    assert.deepEqual(s.codeAuditor.sinkIndex, {
      filesScanned: 812,
      sinks: 44,
      truncated: false,
      truncationReason: null,
    })
    assert.deepEqual(s.sinkCompiler.byKind, { sql_sink: 4, ssrf_sink: 2 })
    assert.equal(s.sinkCompiler.hypothesisUnitsScheduled, 6)
    assert.equal(s.verificationLeadsRowCount, 1)
    assert.equal(s.leadEvaluatedEvents, 2)
    assert.equal(s.kernelSnapshots.confirmed, 1)
    assert.equal(s.kernelSnapshots.rejected, 1)
    assert.deepEqual(s.topRejectedAttempts[0], {
      oracle: 'tenancy_canary',
      vulnClass: 'idor',
      failedStage: 'oracle_failed',
      reasonCode: 'confirmation_kernel',
      count: 3,
    })
    assert.ok(s.topRejectedAttempts.length <= wf.TOP_REJECTED_LIMIT)
    assert.deepEqual(s.redFlags, [])
  })

  it('raises every red-flag class on an inert / truncated / unattested run', () => {
    const [s] = wf.summarizeDb(flaggedDb)
    assert.deepEqual([...s.redFlags].sort(), [
      'MISSING_EMIT_BLUEPRINT',
      'RUN_ABORTED_UNITS_DROPPED',
      'SINK_COMPILER_INERT',
      'SINK_INDEX_TRUNCATED',
      'UNATTESTED_PREMISE_CONFIRMED',
      'VERIFICATION_LEADS_EMPTY',
    ])
    assert.equal(s.unitsDropped, 5)
    assert.equal(s.hostPremisesAttested.unattested, 1)
  })

  it('classifies AuthZ findings by exact oracle ID, never by English keywords in vulnClass', () => {
    const base = (items: Array<{ oracle: string | null; vulnClass: string | null }>) => ({
      codeAuditor: { started: false, sinkIndex: null },
      sinkCompiler: { observed: false, hypothesesBound: 0, hypothesisUnitsScheduled: 0 },
      leadEvaluatedEvents: 0,
      verificationLeadsRowCount: 0,
      hostPremisesAttested: { attested: 0, unattested: 1 },
      confirmedFindings: { count: items.length, items },
      runAborted: false,
      unitsDropped: 0,
    })
    const nonAuthz = [
      { oracle: null, vulnClass: 'access_log_injection' },
      { oracle: 'reflected_marker', vulnClass: 'privileged_role_tenant_access_log_idor' },
    ]
    for (const f of nonAuthz) assert.equal(wf.isAuthzFinding(f), false)
    assert.deepEqual(wf.redFlags(base(nonAuthz)), [])
    const authz = [{ oracle: 'intra_tenant_rbac_bfla', vulnClass: 'intra_tenant_rbac_bfla' }]
    assert.equal(wf.isAuthzFinding(authz[0]), true)
    assert.deepEqual(wf.redFlags(base(authz)), ['UNATTESTED_PREMISE_CONFIRMED'])
    assert.equal(wf.isAuthzFinding({ oracle: null, vulnClass: 'intra_tenant_rbac_bfla' }), true)
    assert.equal(wf.isAuthzFinding({ oracle: 'intra_tenant_rbac_bfla_v2', vulnClass: null }), false)
  })

  it('CLI --runs-dir renders Markdown + JSON (--out) and never leaks planted body/secret text', () => {
    const chunks: string[] = []
    const io = {
      stdout: { write: (c: string) => chunks.push(c) },
      stderr: { write: (c: string) => chunks.push(c) },
    }
    const outJson = join(root, 'wave.json')
    assert.equal(wf.main(['--runs-dir', root, '--out', outJson], io), 0)
    const md = chunks.join('')
    assert.match(md, /^# Wave forensics summary/)
    assert.match(md, /\| clean-app \|/)
    assert.match(md, /`SINK_INDEX_TRUNCATED`/)
    const json = JSON.parse(readFileSync(outJson, 'utf8'))
    assert.deepEqual(
      json.runs.map((r: { app: string }) => r.app),
      ['clean-app', 'flagged-app'],
    )
    for (const text of [md, readFileSync(outJson, 'utf8')]) {
      assert.ok(!text.includes(PLANTED_SECRET), 'planted secret leaked')
      assert.ok(!text.includes(PLANTED_BODY), 'planted body leaked')
    }
    chunks.length = 0
    assert.equal(wf.main(['--db', cleanDb, '--json'], io), 0)
    assert.equal(JSON.parse(chunks.join('')).runs[0].app, 'clean-app')
    assert.equal(wf.main(['--bogus'], io), 2)
  })

  it('queries no body / header / secret columns and never selects whole rows, events messages or finding JSON', () => {
    const sql: string[] = []
    wf.summarizeDb(cleanDb, { onSql: (s: string) => sql.push(s) })
    wf.summarizeDb(flaggedDb, { onSql: (s: string) => sql.push(s) })
    assert.ok(sql.length > 10)
    assert.ok(
      sql.some(s => /FROM entries/.test(s)),
      'transcript sessions were consulted',
    )
    for (const s of sql) {
      for (const col of wf.FORBIDDEN_COLUMNS)
        assert.ok(!s.includes(col), `query references ${col}: ${s}`)
      assert.ok(!/SELECT\s+\*/i.test(s), `whole-row select: ${s}`)
      assert.ok(!/\bmessage\b/.test(s), `events.message selected: ${s}`)
      // Projected select-list only: JSON blob columns may appear solely inside json_extract(...).
      const projection = (/SELECT\s+([^]*?)\s+FROM\s/i.exec(s)?.[1] ?? '').replace(
        /json_extract\([^)]*\)/g,
        '',
      )
      assert.ok(!/\b(detail|finding|record)\b/.test(projection), `raw JSON blob selected: ${s}`)
    }
  })

  it('counts drops from every drop-emitting swarm event and keeps digit-leading UUID run ids', () => {
    const runId = '8f3c2a1e-4b5d-4c6e-9f70-123456789abc'
    const dataDir = join(mkdtempSync(join(tmpdir(), 'wave-forensics-uuid-')), 'data')
    after(() => rmSync(dirname(dataDir), { recursive: true, force: true }))
    mkdirSync(dataDir, { recursive: true })
    const dbPath = join(dataDir, 'kovo.sqlite')
    const db = new DatabaseSync(dbPath)
    db.exec(STORE_DDL)
    db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?)').run(runId, 'failed', 'hunt', 1)
    const event = (kind: string, detail: Record<string, unknown>) =>
      db
        .prepare('INSERT INTO events (run_id, kind, message, detail) VALUES (?, ?, ?, ?)')
        .run(runId, kind, '', JSON.stringify(detail))
    // One termination emits run_terminated + units_dropped with the same snapshot: never double-counted.
    event('swarm.run_terminated', { workerId: 'w', unitsDropped: 3, pendingDropped: 2 })
    event('swarm.units_dropped', { unitsDropped: 3, pendingDropped: 2 })
    db.close()
    const [s] = wf.summarizeDb(dbPath)
    assert.equal(s.runId, runId)
    assert.equal(s.runAborted, true)
    assert.equal(s.unitsDropped, 5)
    assert.ok(s.redFlags.includes('RUN_ABORTED_UNITS_DROPPED'))

    const db2 = new DatabaseSync(dbPath)
    db2.exec('DELETE FROM events')
    db2
      .prepare('INSERT INTO events (run_id, kind, message, detail) VALUES (?, ?, ?, ?)')
      .run(
        runId,
        'swarm.stall_circuit_open',
        '',
        JSON.stringify({ unitsDropped: 7, pendingDropped: 0 }),
      )
    db2.close()
    assert.equal(wf.summarizeDb(dbPath)[0].unitsDropped, 7)
  })

  it('an offered-but-unused emit_blueprint raises AUDITOR_ZERO_BLUEPRINTS, never MISSING_EMIT_BLUEPRINT', () => {
    const dataDir = join(mkdtempSync(join(tmpdir(), 'wave-forensics-zero-bp-')), 'data')
    after(() => rmSync(dirname(dataDir), { recursive: true, force: true }))
    mkdirSync(dataDir, { recursive: true })
    const dbPath = join(dataDir, 'kovo.sqlite')
    const db = new DatabaseSync(dbPath)
    db.exec(STORE_DDL)
    db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?)').run('run-z', 'completed', 'report', 1)
    const event = (kind: string, detail: Record<string, unknown>) =>
      db
        .prepare('INSERT INTO events (run_id, kind, message, detail) VALUES (?, ?, ?, ?)')
        .run('run-z', kind, '', JSON.stringify(detail))
    const toolNames = ['read_source', 'grep_source', 'repo_search', 'emit_blueprint', 'complete']
    event('swarm.code_auditor.started', { workerId: 'code_auditor-1', toolNames })
    event('swarm.code_auditor.finished', {
      workerId: 'code_auditor-1',
      turnsUsed: 20,
      blueprintsEmitted: 0,
      stopReason: 'turn_budget',
      toolNames,
    })
    event('session.sink_compiler.hypotheses_bound', { count: 14, byKind: {}, entrypoints: 9 })
    db.close()
    const [s] = wf.summarizeDb(dbPath)
    assert.equal(s.codeAuditor.toolSurfaceSource, 'event')
    assert.equal(s.codeAuditor.hasEmitBlueprint, true)
    assert.ok(s.sinkCompiler.hypothesesBound > 0)
    assert.ok(!s.redFlags.includes('MISSING_EMIT_BLUEPRINT'))
    assert.ok(s.redFlags.includes('AUDITOR_ZERO_BLUEPRINTS'))
  })

  it('code-shape filter refuses URLs, paths, free text and hex digests', () => {
    assert.equal(
      wf.codeOrNull('8f3c2a1e-4b5d-4c6e-9f70-123456789abc'),
      '8f3c2a1e-4b5d-4c6e-9f70-123456789abc',
    )
    assert.equal(wf.codeOrNull('8f3c2a1e4b5d4c6e9f70123456789abc'), null)
    assert.equal(wf.codeOrNull('oracle_failed'), 'oracle_failed')
    assert.equal(wf.codeOrNull('https://x.test/a'), null)
    assert.equal(wf.codeOrNull('/etc/passwd'), null)
    assert.equal(wf.codeOrNull('free text here'), null)
    assert.equal(wf.codeOrNull('a0123456789abcdef0123'), null)
  })
})

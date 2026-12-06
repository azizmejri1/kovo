#!/usr/bin/env node
/**
 * wave-forensics-summary: `$0`-LLM, deterministic (<5s) recall + precision funnel table for one or more Kovo run
 * directories (`kovo.sqlite` + `agent-sessions/*.sqlite`). Built to run at the end of every live scan / per-app
 * micro-probe instead of manual read-only SQLite/transcript archaeology.
 *
 *   node scripts/wave-forensics-summary.mjs --runs-dir <dir>          # <dir>/<app>/data/kovo.sqlite | <dir>/<app>/kovo.sqlite
 *   node scripts/wave-forensics-summary.mjs --db <path> [--db <path>]  # explicit store(s)
 *   ... [--json] [--out <file.md|file.json>]
 *
 * Privacy invariant (defensive QA): every query selects ONLY structured metadata columns or short `json_extract`ed
 * keys, computed inside SQLite — raw HTTP bodies, header columns, `body_preview`, event `message`, finding JSON
 * blobs, kernel `snapshot_json`, and transcript message content are never loaded into this process. Every emitted
 * string is additionally code-shape filtered (`codeOrNull`) so target data cannot leak through a summary key.
 * All databases are opened `readOnly: true`; no external dependencies.
 */
import { existsSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'

/** Columns that must never appear in any query this script issues (asserted by the unit test). */
export const FORBIDDEN_COLUMNS = Object.freeze([
  'body_preview',
  'req_headers',
  'resp_headers',
  'request_body',
  'response_body',
  'snapshot_json',
  'evidence_json',
  'exchange_ids_json',
  'operator_note',
  'cookie',
  'token',
  'secret',
])

export const TOP_REJECTED_LIMIT = 8
/**
 * Exact authoritative AuthZ / tenancy / identity confirmation-kernel oracle IDs (no substring or keyword matching):
 * a confirmed finding is an authorization finding iff its `oracle` (or, when no oracle is recorded, its `vulnClass`)
 * is exactly one of these IDs.
 */
export const AUTHZ_ORACLE_IDS = new Set([
  'intra_tenant_rbac_bfla',
  'tenancy_canary',
  'tenancy_secondary_fk',
  'tenancy_visibility',
  'tenancy_context_swap',
  'tenancy_peer_unauth',
  'field_scope_rls',
  'identity_binding',
  'boundary_witness',
  'missing_authentication',
])
/** @param {{ oracle?: string | null, vulnClass?: string | null }} f */
export function isAuthzFinding(f) {
  const id = f.oracle ?? f.vulnClass
  return typeof id === 'string' && AUTHZ_ORACLE_IDS.has(id)
}
const SAFE_SESSION_ID_RE = /^[A-Za-z0-9_-]{1,128}$/
const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'])

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** Accept only short identifier-shaped codes (oracle ids, stages, enum reasons); anything else becomes null. */
export function codeOrNull(raw) {
  if (typeof raw !== 'string') return null
  const t = raw.trim()
  // Canonical UUIDs (run ids) may start with a digit; no segment reaches the 16-hex digest threshold.
  if (UUID_RE.test(t)) return t
  if (!/^[A-Za-z][A-Za-z0-9_.:-]{0,79}$/.test(t) || /[0-9a-f]{16,}/i.test(t)) return null
  return t
}

const numOr = (raw, fallback = 0) =>
  typeof raw === 'number' && Number.isFinite(raw) ? raw : fallback
const boolOf = raw => raw === 1 || raw === true || raw === '1' || raw === 'true'

/** Route template only: drop query/fragment, refuse anything that is not a plain `/segment/...` path. */
function pathTemplateOrNull(raw) {
  if (typeof raw !== 'string') return null
  const p = raw.split(/[?#]/)[0].trim()
  return /^\/[A-Za-z0-9_\-./:{}<>*$@~]{0,160}$/.test(p) ? p : null
}

/** `{ key: number }` object (counts by kind/family) from a json_extract'ed object, keys code-filtered. */
function countMap(rawJson) {
  if (typeof rawJson !== 'string') return {}
  let parsed
  try {
    parsed = JSON.parse(rawJson)
  } catch {
    return { _unparseable: 1 }
  }
  const out = {}
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return out
  for (const [k, v] of Object.entries(parsed)) {
    const key = codeOrNull(k)
    if (key && typeof v === 'number' && Number.isFinite(v)) out[key] = v
  }
  return out
}

function stringList(rawJson) {
  if (typeof rawJson !== 'string') return null
  try {
    const parsed = JSON.parse(rawJson)
    return Array.isArray(parsed) ? parsed.map(codeOrNull).filter(Boolean) : null
  } catch {
    return null
  }
}

/** Read-only SQLite handle that records every SQL statement (privacy audit hook for tests / `--trace-sql`). */
function openReadOnly(path, onSql) {
  const db = new DatabaseSync(path, { readOnly: true })
  const tables = new Set(
    db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
      .all()
      .map(r => r.name),
  )
  const colCache = new Map()
  return {
    tables,
    columns(table) {
      if (!colCache.has(table)) {
        const cols = tables.has(table)
          ? db
              .prepare(`SELECT name FROM pragma_table_info(?)`)
              .all(table)
              .map(r => r.name)
          : []
        colCache.set(table, new Set(cols))
      }
      return colCache.get(table)
    },
    all(sql, ...params) {
      onSql?.(sql)
      return db.prepare(sql).all(...params)
    },
    get(sql, ...params) {
      onSql?.(sql)
      return db.prepare(sql).get(...params)
    },
    close: () => db.close(),
  }
}

const EVENT_KINDS = Object.freeze({
  auditorStarted: 'swarm.code_auditor.started',
  auditorSkipped: 'swarm.code_auditor.skipped',
  auditorFinished: 'swarm.code_auditor.finished',
  auditorBlueprints: 'swarm.code_auditor.blueprints_emitted',
  sinkIndex: 'swarm.code_auditor.sink_index',
  sinkCompiler: 'session.sink_compiler.hypotheses_bound',
  hypothesisUnits: 'swarm.hypothesis_units.scheduled',
  runAborted: 'swarm.run_aborted',
  unitsDropped: 'swarm.units_dropped',
  runTerminated: 'swarm.run_terminated',
  stallCircuitOpen: 'swarm.stall_circuit_open',
  premisesAttested: 'swarm.verify_finding.host_premises_attested',
  kernelEvaluations: 'swarm.verify_finding.kernel_evaluations',
  leadEvaluated: 'v9.lead.evaluated',
  verifyResult: 'v9.option7.verify_result',
})

/** Last event of `kind` for the run with the given `json_extract` keys (never `message` / the full `detail`). */
function lastEvent(db, runId, kind, keys) {
  const cols = keys.map(k => `json_extract(detail, '$.${k}') AS "${k}"`).join(', ')
  return (
    db.get(
      `SELECT id, ${cols} FROM events WHERE run_id = ? AND kind = ? ORDER BY id DESC LIMIT 1`,
      runId,
      kind,
    ) ?? null
  )
}

/**
 * Every swarm event that carries `dropAccounting()` (`unitsDropped` + `pendingDropped`). One stop can emit
 * several (e.g. `swarm.run_terminated` then `swarm.units_dropped`) with the same snapshot, so the largest
 * snapshot wins instead of summing duplicates.
 */
const DROP_EVENT_KINDS = Object.freeze([
  EVENT_KINDS.runAborted,
  EVENT_KINDS.unitsDropped,
  EVENT_KINDS.runTerminated,
  EVENT_KINDS.stallCircuitOpen,
])

function dropAccounting(db, runId) {
  const marks = DROP_EVENT_KINDS.map(() => '?').join(', ')
  const r = db.get(
    `SELECT count(*) AS n,
            max(coalesce(json_extract(detail, '$.unitsDropped'), 0)
              + coalesce(json_extract(detail, '$.pendingDropped'), 0)) AS dropped
       FROM events WHERE run_id = ? AND kind IN (${marks})`,
    runId,
    ...DROP_EVENT_KINDS,
  )
  return { stopped: numOr(r?.n) > 0, dropped: Math.max(0, numOr(r?.dropped)) }
}

function countEvents(db, runId, kind) {
  return numOr(
    db.get('SELECT count(*) AS n FROM events WHERE run_id = ? AND kind = ?', runId, kind)?.n,
  )
}

function bump(map, key, by = 1) {
  map.set(key, (map.get(key) ?? 0) + by)
}

/** Code Auditor tool surface: an event-recorded `toolNames` wins; else the tools it was observed calling. */
function auditorToolSurface(db, runId, dataDir, eventToolNames) {
  if (eventToolNames) return { source: 'event', tools: eventToolNames, durableTurns: null }
  if (!db.tables.has('assignments')) return { source: 'none', tools: [], durableTurns: 0 }
  const sessions = db.all('SELECT DISTINCT session_id FROM assignments WHERE run_id = ?', runId)
  const tools = new Set()
  let durableTurns = 0
  let sessionsRead = 0
  for (const { session_id: sid } of sessions) {
    if (typeof sid !== 'string' || !SAFE_SESSION_ID_RE.test(sid)) continue
    const path = join(dataDir, 'agent-sessions', `${sid}.sqlite`)
    if (!existsSync(path)) continue
    const sdb = openReadOnly(path, db.onSql)
    try {
      if (!sdb.tables.has('entries')) continue
      sessionsRead += 1
      // Only the toolCall `name` of code-auditor turns is extracted inside SQLite; message content never leaves it.
      const rows = sdb.all(
        `SELECT json_extract(c.value, '$.name') AS tool, count(*) AS n
           FROM entries e, json_each(e.record, '$.model') m, json_each(m.value, '$.content') c
          WHERE json_extract(e.record, '$.data.assetId') = 'swarm:code_auditor'
            AND json_extract(m.value, '$.role') = 'assistant'
            AND json_extract(c.value, '$.type') = 'toolCall'
          GROUP BY tool`,
      )
      for (const r of rows) {
        const t = codeOrNull(r.tool)
        if (t) tools.add(t)
      }
      durableTurns += numOr(
        sdb.get(
          `SELECT count(*) AS n FROM entries WHERE json_extract(record, '$.data.assetId') = 'swarm:code_auditor'`,
        )?.n,
      )
    } finally {
      sdb.close()
    }
  }
  return {
    source: sessionsRead > 0 ? 'transcript_observed' : 'none',
    tools: [...tools].sort(),
    durableTurns,
  }
}

function confirmedFindings(db, runId, confirmedVerifies, schemaGaps) {
  if (!db.tables.has('findings')) {
    schemaGaps.push('findings')
    return []
  }
  const fcols = db.columns('findings')
  const confirmedWhere = fcols.has('verification_class')
    ? "verification_class = 'runtime_confirmed' AND json_extract(finding, '$.status') = 'confirmed'"
    : "status = 'confirmed'"
  const superseded = fcols.has('superseded_by_finding_id')
    ? ' AND superseded_by_finding_id IS NULL'
    : ''
  const rows = db.all(
    `SELECT id, cwe, check_id, case_id FROM findings WHERE run_id = ? AND ${confirmedWhere}${superseded} ORDER BY id`,
    runId,
  )
  const leadByFinding = new Map()
  if (
    db.tables.has('verification_leads') &&
    db.columns('verification_leads').has('superseded_by_finding_id')
  ) {
    for (const l of db.all(
      `SELECT superseded_by_finding_id AS fid, method, path_template, oracle, vuln_class
         FROM verification_leads WHERE run_id = ? AND superseded_by_finding_id IS NOT NULL`,
      runId,
    ))
      leadByFinding.set(l.fid, l)
  }
  return rows.map(r => {
    const verify = confirmedVerifies.get(r.id)
    const lead = leadByFinding.get(r.id)
    const caseMatch = typeof r.case_id === 'string' ? /^([A-Z]+)\s+(\/\S*)/.exec(r.case_id) : null
    const caseMethod = caseMatch && HTTP_METHODS.has(caseMatch[1]) ? caseMatch[1] : null
    const method =
      lead && HTTP_METHODS.has(String(lead.method).toUpperCase())
        ? String(lead.method).toUpperCase()
        : caseMethod
    return {
      cwe: codeOrNull(r.cwe),
      vulnClass:
        codeOrNull(verify?.vulnClass) ?? codeOrNull(lead?.vuln_class) ?? codeOrNull(r.check_id),
      method,
      path:
        pathTemplateOrNull(lead?.path_template) ??
        (caseMethod ? pathTemplateOrNull(caseMatch[2]) : null),
      oracle: codeOrNull(verify?.oracleId) ?? codeOrNull(lead?.oracle),
    }
  })
}

/** Funnel summary for one run inside an open store. */
function summarizeRun(db, runId, app, dataDir) {
  const schemaGaps = []
  const hasEvents = db.tables.has('events')
  if (!hasEvents) schemaGaps.push('events')
  const ev = (kind, keys) => (hasEvents ? lastEvent(db, runId, kind, keys) : null)
  const cnt = kind => (hasEvents ? countEvents(db, runId, kind) : 0)

  // verify results: confirmed -> finding join; rejected -> top rejected attempt tuples.
  const confirmedVerifies = new Map()
  const rejected = new Map()
  const addRejected = (oracle, vulnClass, failedStage, reasonCode, by = 1) => {
    const key = JSON.stringify([
      codeOrNull(oracle),
      codeOrNull(vulnClass),
      codeOrNull(failedStage) ?? 'unclassified',
      codeOrNull(reasonCode),
    ])
    bump(rejected, key, by)
  }
  if (hasEvents) {
    for (const r of db.all(
      `SELECT json_extract(detail, '$.verified') AS verified, json_extract(detail, '$.oracleId') AS oracleId,
              json_extract(detail, '$.vulnClass') AS vulnClass, json_extract(detail, '$.findingId') AS findingId,
              json_extract(detail, '$.failedStage') AS failedStage, json_extract(detail, '$.rejectedBy') AS rejectedBy,
              json_extract(detail, '$.rejectClass') AS rejectClass, json_extract(detail, '$.family') AS family
         FROM events WHERE run_id = ? AND kind = ? ORDER BY id`,
      runId,
      EVENT_KINDS.verifyResult,
    )) {
      if (boolOf(r.verified)) {
        if (typeof r.findingId === 'string') confirmedVerifies.set(r.findingId, r)
      } else
        addRejected(
          r.oracleId,
          r.vulnClass ?? r.family,
          r.failedStage,
          r.rejectClass ?? r.rejectedBy,
        )
    }
  }

  // kernel input snapshots (KIS) + kernel evaluation events, by oracle.
  const kernelByOracle = {}
  const kernelTally = (oracle, confirmed, by = 1) => {
    const k = codeOrNull(oracle) ?? 'unknown'
    kernelByOracle[k] ??= { confirmed: 0, rejected: 0 }
    kernelByOracle[k][confirmed ? 'confirmed' : 'rejected'] += by
  }
  let snapshotRows = 0
  if (db.tables.has('kernel_input_snapshots')) {
    for (const r of db.all(
      `SELECT oracle, outcome, reason_code, count(*) AS n FROM kernel_input_snapshots WHERE run_id = ?
        GROUP BY oracle, outcome, reason_code`,
      runId,
    )) {
      const confirmed = r.outcome === 'confirmed'
      snapshotRows += numOr(r.n)
      kernelTally(r.oracle, confirmed, numOr(r.n))
      if (!confirmed)
        addRejected(r.oracle, null, 'kernel_snapshot', r.reason_code ?? r.outcome, numOr(r.n))
    }
  } else schemaGaps.push('kernel_input_snapshots')
  const kernelEvaluations = { confirmed: 0, rejected: 0, byOracle: {} }
  if (hasEvents) {
    for (const r of db.all(
      `SELECT json_extract(detail, '$.oracleId') AS oracle, json_extract(detail, '$.confirmed') AS confirmed, count(*) AS n
         FROM events WHERE run_id = ? AND kind = ? GROUP BY oracle, confirmed`,
      runId,
      EVENT_KINDS.kernelEvaluations,
    )) {
      const ok = boolOf(r.confirmed)
      const k = codeOrNull(r.oracle) ?? 'unknown'
      kernelEvaluations[ok ? 'confirmed' : 'rejected'] += numOr(r.n)
      kernelEvaluations.byOracle[k] ??= { confirmed: 0, rejected: 0 }
      kernelEvaluations.byOracle[k][ok ? 'confirmed' : 'rejected'] += numOr(r.n)
    }
  }
  const kernelSnapshots = {
    rows: snapshotRows,
    confirmed: Object.values(kernelByOracle).reduce((a, v) => a + v.confirmed, 0),
    rejected: Object.values(kernelByOracle).reduce((a, v) => a + v.rejected, 0),
    byOracle: kernelByOracle,
    evaluations: kernelEvaluations,
  }

  // verification leads (rows vs v9.lead.evaluated events); unconverted leads are rejected attempts too.
  let verificationLeadsRowCount = 0
  if (db.tables.has('verification_leads')) {
    for (const r of db.all(
      `SELECT oracle, vuln_class, reject_code, count(*) AS n FROM verification_leads
        WHERE run_id = ? AND superseded_by_finding_id IS NULL GROUP BY oracle, vuln_class, reject_code`,
      runId,
    )) {
      addRejected(r.oracle, r.vuln_class, 'verification_lead', r.reject_code, numOr(r.n))
    }
    verificationLeadsRowCount = numOr(
      db.get('SELECT count(*) AS n FROM verification_leads WHERE run_id = ?', runId)?.n,
    )
  } else schemaGaps.push('verification_leads')

  // Code Auditor.
  const started = ev(EVENT_KINDS.auditorStarted, ['workerId', 'toolNames'])
  const skipped = ev(EVENT_KINDS.auditorSkipped, ['reason'])
  const finished = ev(EVENT_KINDS.auditorFinished, [
    'stopReason',
    'turnsUsed',
    'blueprintsEmitted',
    'toolNames',
  ])
  const sinkIdx = ev(EVENT_KINDS.sinkIndex, [
    'filesScanned',
    'sinks',
    'truncated',
    'truncationReason',
  ])
  const eventToolNames = stringList(finished?.toolNames) ?? stringList(started?.toolNames)
  const surface = auditorToolSurface(db, runId, dataDir, eventToolNames)
  const blueprintEvents = cnt(EVENT_KINDS.auditorBlueprints)
  const codeAuditor = {
    started: Boolean(started),
    skippedReason: skipped ? (codeOrNull(skipped.reason) ?? 'unknown') : null,
    stopReason: finished ? codeOrNull(finished.stopReason) : null,
    turnsUsed: finished ? numOr(finished.turnsUsed) : 0,
    toolSurfaceSource: surface.source,
    tools: surface.tools,
    toolCount: surface.tools.length,
    hasEmitBlueprint: surface.tools.includes('emit_blueprint'),
    hasCodeGraph: surface.tools.includes('code_graph'),
    durableTranscriptTurns: surface.durableTurns,
    blueprintsEmitted: Math.max(finished ? numOr(finished.blueprintsEmitted) : 0, blueprintEvents),
    sinkIndex: sinkIdx
      ? {
          filesScanned: numOr(sinkIdx.filesScanned),
          sinks: numOr(sinkIdx.sinks),
          truncated: boolOf(sinkIdx.truncated),
          truncationReason: codeOrNull(sinkIdx.truncationReason),
        }
      : null,
  }

  // Sink compiler -> hypothesis units.
  const sc = ev(EVENT_KINDS.sinkCompiler, ['count', 'entrypoints', 'scoped', 'byKind', 'truncated'])
  const hu = ev(EVENT_KINDS.hypothesisUnits, ['units', 'hypotheses'])
  const sinkCompiler = {
    observed: Boolean(sc),
    hypothesesBound: sc ? numOr(sc.count) : 0,
    entrypoints: sc ? numOr(sc.entrypoints) : 0,
    scoped: sc ? boolOf(sc.scoped) : false,
    truncated: sc ? boolOf(sc.truncated) : false,
    hypothesisUnitsScheduled: hu ? numOr(hu.units) : 0,
    byKind: sc ? countMap(sc.byKind) : {},
  }

  // Host premises.
  let hostPremisesAttested = { total: 0, unattested: 0, notKernelBindable: 0 }
  if (hasEvents) {
    const r = db.get(
      `SELECT count(*) AS total,
              sum(CASE WHEN json_extract(detail, '$.attested') = 0 THEN 1 ELSE 0 END) AS unattested,
              sum(CASE WHEN json_extract(detail, '$.kernelBindable') = 0 THEN 1 ELSE 0 END) AS notBindable
         FROM events WHERE run_id = ? AND kind = ?`,
      runId,
      EVENT_KINDS.premisesAttested,
    )
    hostPremisesAttested = {
      total: numOr(r?.total),
      unattested: numOr(r?.unattested),
      notKernelBindable: numOr(r?.notBindable),
    }
  }

  const drops = hasEvents ? dropAccounting(db, runId) : { stopped: false, dropped: 0 }
  const runRow = db.get('SELECT status, phase FROM runs WHERE id = ?', runId)
  const findings = confirmedFindings(db, runId, confirmedVerifies, schemaGaps)

  const topRejectedAttempts = [...rejected.entries()]
    .map(([key, count]) => {
      const [oracle, vulnClass, failedStage, reasonCode] = JSON.parse(key)
      return { oracle, vulnClass, failedStage, reasonCode, count }
    })
    .sort((a, b) => b.count - a.count || JSON.stringify(a).localeCompare(JSON.stringify(b)))
    .slice(0, TOP_REJECTED_LIMIT)

  const summary = {
    app,
    runId: codeOrNull(runId),
    status: codeOrNull(runRow?.status),
    phase: codeOrNull(runRow?.phase),
    confirmedFindings: { count: findings.length, items: findings },
    codeAuditor,
    sinkCompiler,
    verificationLeadsRowCount,
    leadEvaluatedEvents: cnt(EVENT_KINDS.leadEvaluated),
    kernelSnapshots,
    hostPremisesAttested,
    topRejectedAttempts,
    runAborted: drops.stopped,
    unitsDropped: drops.dropped,
    schemaGaps,
  }
  summary.redFlags = redFlags(summary)
  return summary
}

/** Deterministic red-flag classes (structured codes only). */
export function redFlags(s) {
  const flags = []
  const ca = s.codeAuditor
  if (ca.started) {
    const surfaceLacks = ca.toolSurfaceSource === 'event' && !ca.hasEmitBlueprint
    const neverEmitted =
      ca.toolSurfaceSource !== 'event' &&
      ca.turnsUsed > 0 &&
      ca.blueprintsEmitted === 0 &&
      !ca.hasEmitBlueprint
    if (surfaceLacks || neverEmitted) flags.push('MISSING_EMIT_BLUEPRINT')
  }
  if (ca.sinkIndex?.truncated) flags.push('SINK_INDEX_TRUNCATED')
  const sc = s.sinkCompiler
  // The tool WAS offered and the auditor worked, yet streamed nothing despite host-bound sink seeds.
  const seeded = sc.hypothesesBound > 0 || (ca.sinkIndex?.sinks ?? 0) > 0
  if (ca.started && ca.hasEmitBlueprint && ca.turnsUsed > 0 && ca.blueprintsEmitted === 0 && seeded)
    flags.push('AUDITOR_ZERO_BLUEPRINTS')
  if ((ca.started && !sc.observed) || (sc.observed && sc.hypothesesBound === 0))
    flags.push('SINK_COMPILER_INERT')
  else if (sc.hypothesesBound > 0 && sc.hypothesisUnitsScheduled === 0)
    flags.push('SINK_COMPILER_INERT')
  if (s.leadEvaluatedEvents > 0 && s.verificationLeadsRowCount === 0)
    flags.push('VERIFICATION_LEADS_EMPTY')
  const authzConfirmed = s.confirmedFindings.items.some(isAuthzFinding)
  if (s.hostPremisesAttested.unattested > 0 && authzConfirmed)
    flags.push('UNATTESTED_PREMISE_CONFIRMED')
  if (s.runAborted && s.unitsDropped > 0) flags.push('RUN_ABORTED_UNITS_DROPPED')
  return flags
}

/** Summaries for every run in one `kovo.sqlite` (oldest first). */
export function summarizeDb(dbPath, { app, onSql } = {}) {
  const abs = resolve(dbPath)
  const dataDir = dirname(abs)
  const label =
    app ?? (basename(dataDir) === 'data' ? basename(dirname(dataDir)) : basename(dataDir))
  const db = openReadOnly(abs, onSql)
  db.onSql = onSql
  try {
    if (!db.tables.has('runs')) throw new Error(`not a Kovo store (no runs table): ${abs}`)
    const order = db.columns('runs').has('created_at') ? 'created_at, id' : 'id'
    const runs = db.all(`SELECT id FROM runs ORDER BY ${order}`)
    return runs.map(r =>
      summarizeRun(
        db,
        r.id,
        runs.length > 1 ? `${label}#${String(r.id).slice(0, 8)}` : label,
        dataDir,
      ),
    )
  } finally {
    db.close()
  }
}

/** `<dir>/<app>/data/kovo.sqlite` or `<dir>/<app>/kovo.sqlite` (also `<dir>/kovo.sqlite` itself). */
export function discoverDbs(runsDir) {
  const out = []
  const root = resolve(runsDir)
  if (existsSync(join(root, 'kovo.sqlite')))
    out.push({ app: basename(root), db: join(root, 'kovo.sqlite') })
  for (const name of readdirSync(root).sort()) {
    const dir = join(root, name)
    if (!statSync(dir).isDirectory()) continue
    for (const candidate of [join(dir, 'data', 'kovo.sqlite'), join(dir, 'kovo.sqlite')]) {
      if (existsSync(candidate)) {
        out.push({ app: name, db: candidate })
        break
      }
    }
  }
  return out
}

const cell = v =>
  v === null || v === undefined || v === '' ? '-' : String(v).replace(/\|/g, '\\|')
const yn = b => (b ? 'Y' : 'N')

export function renderMarkdown(summaries) {
  const lines = ['# Wave forensics summary', '']
  lines.push(
    '| app | status | confirmed | auditor stop | turns | tools | emit_bp | code_graph | blueprints | sink idx files/sinks/trunc | hyp bound | entry | scoped | hyp units | leads rows/evals | KIS ok/rej | premise unattested/!bindable | aborted/dropped |',
  )
  lines.push('|' + ' --- |'.repeat(18))
  for (const s of summaries) {
    const ca = s.codeAuditor
    const si = ca.sinkIndex
    lines.push(
      '| ' +
        [
          s.app,
          s.status,
          s.confirmedFindings.count,
          ca.started
            ? ca.stopReason
            : ca.skippedReason
              ? `skipped:${ca.skippedReason}`
              : 'not_started',
          ca.turnsUsed,
          `${ca.toolCount} (${ca.toolSurfaceSource})`,
          yn(ca.hasEmitBlueprint),
          yn(ca.hasCodeGraph),
          ca.blueprintsEmitted,
          si ? `${si.filesScanned}/${si.sinks}/${yn(si.truncated)}` : '-',
          s.sinkCompiler.hypothesesBound,
          s.sinkCompiler.entrypoints,
          yn(s.sinkCompiler.scoped),
          s.sinkCompiler.hypothesisUnitsScheduled,
          `${s.verificationLeadsRowCount}/${s.leadEvaluatedEvents}`,
          `${s.kernelSnapshots.confirmed}/${s.kernelSnapshots.rejected}`,
          `${s.hostPremisesAttested.unattested}/${s.hostPremisesAttested.notKernelBindable}`,
          `${yn(s.runAborted)}/${s.unitsDropped}`,
        ]
          .map(cell)
          .join(' | ') +
        ' |',
    )
  }
  for (const s of summaries) {
    lines.push('', `## ${s.app}`, '')
    lines.push(
      `Red flags: ${s.redFlags.length ? s.redFlags.map(f => `\`${f}\``).join(', ') : 'none'}`,
    )
    if (s.schemaGaps.length) lines.push(`Schema gaps (tables absent): ${s.schemaGaps.join(', ')}`)
    const kinds = Object.entries(s.sinkCompiler.byKind)
    if (kinds.length)
      lines.push(`Sink hypotheses by kind: ${kinds.map(([k, n]) => `${k}=${n}`).join(', ')}`)
    if (s.confirmedFindings.items.length) {
      lines.push(
        '',
        '| cwe | vulnClass | method | path | oracle |',
        '| --- | --- | --- | --- | --- |',
      )
      for (const f of s.confirmedFindings.items)
        lines.push(`| ${[f.cwe, f.vulnClass, f.method, f.path, f.oracle].map(cell).join(' | ')} |`)
    }
    const oracles = Object.entries(s.kernelSnapshots.byOracle)
    if (oracles.length) {
      lines.push('', '| kernel oracle | confirmed | rejected |', '| --- | --- | --- |')
      for (const [o, v] of oracles) lines.push(`| ${cell(o)} | ${v.confirmed} | ${v.rejected} |`)
    }
    if (s.topRejectedAttempts.length) {
      lines.push(
        '',
        '| oracle | vulnClass | failedStage | reasonCode | count |',
        '| --- | --- | --- | --- | --- |',
      )
      for (const t of s.topRejectedAttempts)
        lines.push(
          `| ${[t.oracle, t.vulnClass, t.failedStage, t.reasonCode, t.count].map(cell).join(' | ')} |`,
        )
    }
  }
  return lines.join('\n') + '\n'
}

export function parseArgs(argv) {
  const opts = { dbs: [], runsDir: null, json: false, out: null }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const next = () => {
      const v = argv[++i]
      if (v === undefined || v.startsWith('--')) throw new Error(`${a} requires a value`)
      return v
    }
    if (a === '--db') opts.dbs.push(next())
    else if (a === '--runs-dir') opts.runsDir = next()
    else if (a === '--json') opts.json = true
    else if (a === '--out') opts.out = next()
    else if (a === '--help' || a === '-h') opts.help = true
    else throw new Error(`unknown argument: ${a}`)
  }
  return opts
}

const USAGE =
  'usage: wave-forensics-summary.mjs (--runs-dir <dir> | --db <kovo.sqlite> [--db ...]) [--json] [--out <file.md|file.json>]'

export function main(
  argv = process.argv.slice(2),
  io = { stdout: process.stdout, stderr: process.stderr },
) {
  let opts
  try {
    opts = parseArgs(argv)
  } catch (err) {
    io.stderr.write(`${err.message}\n${USAGE}\n`)
    return 2
  }
  if (opts.help) {
    io.stdout.write(`${USAGE}\n`)
    return 0
  }
  const targets = [
    ...(opts.runsDir ? discoverDbs(opts.runsDir) : []),
    ...opts.dbs.map(db => ({ db, app: undefined })),
  ]
  if (targets.length === 0) {
    io.stderr.write(`no kovo.sqlite found\n${USAGE}\n`)
    return 2
  }
  const summaries = targets.flatMap(t => summarizeDb(t.db, { app: t.app }))
  const json =
    JSON.stringify({ generatedBy: 'wave-forensics-summary', runs: summaries }, null, 2) + '\n'
  const md = renderMarkdown(summaries)
  if (opts.out) writeFileSync(opts.out, opts.out.endsWith('.json') ? json : md)
  io.stdout.write(opts.json ? json : md)
  return 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  process.exitCode = main()

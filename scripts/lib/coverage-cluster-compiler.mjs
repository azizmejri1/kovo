#!/usr/bin/env node
/**
 * Coverage-loop gap-analysis: deterministic stage-loss classifier + cross-app coverage-cluster compiler.
 *
 * 1. `classifyGroundTruthLoss(gtEntry, funnelSnapshot)` -> one `kovo.gap-diff/v1` record: the FIRST
 *    funnel stage where the standalone run lost a confirmed `kovo.ground-truth/v2` finding
 *    (S0 static miss -> S1 scheduler drop -> S2 no dynamic 2xx reach -> S3 preflight / S4 choreography /
 *    S5 kernel reject, or CONVERTED) with its `{ failedStage, reasonCode, oracleId, method, pathTemplate,
 *    sinkFamily }` tuple.
 * 2. `compileCoverageClusters(lossRecords, { minApps: 2 })` -> `kovo.coverage-cluster/v1`: losses grouped
 *    by `(lossStage, sinkFamily, reasonCode, oracleId)`, ranked by
 *    `distinctAppsCount * maxCvss * missedFindingsCount`. Only clusters spanning >= `minApps` distinct
 *    repos are actionable (general engine gaps); single-app quirks are quarantined in
 *    `singleAppDiagnostics` (`singleAppDiagnostic: true`). Clusters whose id is already in the shared
 *    fingerprint ledger (`scripts/lib/fingerprint-ledger.mjs`, open ticket or resolved) are skipped.
 *
 * Funnel snapshot shape: see `coverage-gap-types.mjs` (`readCoverageSnapshot` builds one read-only).
 * Secret-free: raw request paths are normalised to templates in-process; bodies, headers, event
 * messages, and `snapshot_json` are never selected; every emitted document passes `findLeaks`.
 *
 *   node scripts/lib/coverage-cluster-compiler.mjs --ground-truth <ledger.jsonl> --sqlite <repo>=<kovo.sqlite>...
 *        [--ledger <fingerprint-ledger.json>] [--min-apps 2]
 * Exit: 0 ok | 1 bad input | 2 unreadable / leak.
 */
import { createHash } from 'node:crypto'
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  ATTEMPT_STAGES,
  ATTEMPT_STAGE_TO_LOSS,
  CONVERTED,
  COVERAGE_CLUSTER_SCHEMA,
  GAP_DIFF_SCHEMA,
  LOSS_STAGES,
  canonicalizeSinkFamily,
  cvssOf,
  dominant,
  findLeaks,
  leadingCode,
  normRow,
  normalizePathTemplate,
  opFromKey,
  opKeyOf,
  sanitizeCode,
  sanitizeLabel,
  sameOp,
  sanitizeMethod,
  sinkFamilyOf,
  stageOfRejection,
  validateGapDiffRecord,
} from './coverage-gap-types.mjs'
import {
  CLOSED_STATUSES,
  OPEN_STATUSES,
  fail,
  fingerprintOf,
  isObj,
  loadLedger,
} from './fingerprint-ledger.mjs'
import { loadGroundTruthLedger, validateGroundTruthRecord } from './ground-truth-schema.mjs'
import { normalizeSlug } from './oss-corpus-manifest.mjs'

const CONFIRMED_GT = new Set(['kernel_confirmed', 'lab_confirmed_kernel_gap'])
const SCHEDULED = new Set(['claimed', 'completed'])
const UNLOCATABLE = 'gt_locator_missing'
const code = (v, fallback) => sanitizeCode(v) ?? fallback
export const MAX_EXEMPLARS = 3
export const DEFAULT_MIN_APPS = 2

const listOf = (snap, k) => (Array.isArray(snap?.[k]) ? snap[k].map(normRow).filter(Boolean) : [])

function indexSnapshot(snap) {
  if (!isObj(snap)) throw fail('funnel snapshot must be an object')
  return {
    staticRows: listOf(snap, 'staticRows'),
    units: listOf(snap, 'schedulerUnits'),
    exchanges: listOf(snap, 'exchanges'),
    attempts: listOf(snap, 'attempts'),
    confirmed: listOf(snap, 'confirmed'),
  }
}

/**
 * Deterministically classify where the standalone run lost one confirmed ground-truth finding.
 * Throws (exit 1) on an invalid or non-confirmed record. Output is a validated `kovo.gap-diff/v1`.
 */
export function classifyGroundTruthLoss(gtEntry, funnelSnapshot) {
  const v = validateGroundTruthRecord(gtEntry)
  if (!v.ok) throw fail(`invalid ground-truth record: ${v.errors.join(',')}`)
  if (!CONFIRMED_GT.has(gtEntry.status)) throw fail('ground-truth record is not confirmed')
  const snap = indexSnapshot(funnelSnapshot)
  const method = sanitizeMethod(gtEntry.method) ?? '*'
  const template = normalizePathTemplate(gtEntry.pathTemplate)
  const gtOracle = gtEntry.oracleId === undefined ? null : code(gtEntry.oracleId, null)
  const sinkFile =
    typeof gtEntry.sinkFile === 'string' && gtEntry.sinkFile ? gtEntry.sinkFile : null
  const gtOp = template ? { method, template } : null

  const staticHits = snap.staticRows.filter(
    r => (gtOp && sameOp(r, gtOp)) || (sinkFile !== null && r.sinkFile === sinkFile),
  )
  const ops = [
    ...(gtOp ? [gtOp] : []),
    ...staticHits
      .filter(r => r.template)
      .map(r => ({ method: r.method ?? '*', template: r.template })),
  ]
  const opIds = new Set(staticHits.map(r => r.opId).filter(Boolean))
  const opKeys = new Set(staticHits.map(r => r.operationKey).filter(Boolean))
  const touches = row => {
    if ((row.opId && opIds.has(row.opId)) || (row.operationKey && opKeys.has(row.operationKey)))
      return true
    const keyed = row.template === null ? opFromKey(row.operationKey) : null
    const probe = keyed ? { ...row, ...keyed } : row
    return ops.some(op => sameOp(probe, op))
  }
  const oracleOk = row => gtOracle === null || code(row.oracleId, null) === gtOracle
  const firstTemplate = staticHits.find(r => r.template)?.template
  const outMethod = method !== '*' ? method : (staticHits.find(r => r.method)?.method ?? '*')
  const out = (failedStage, reasonCode, oracleId) => {
    const rec = {
      schema: GAP_DIFF_SCHEMA,
      fingerprint: gapFingerprint(gtEntry),
      repo: sanitizeLabel(normalizeSlug(gtEntry.repo)),
      vulnClass: code(gtEntry.vulnClass, 'redacted'),
      cvss: cvssOf(gtEntry),
      failedStage,
      reasonCode: code(reasonCode, 'redacted'),
      oracleId: code(oracleId ?? gtOracle ?? 'none', 'redacted'),
      method: outMethod,
      pathTemplate:
        template ?? firstTemplate ?? (gtEntry.pathTemplate === undefined ? 'none' : 'redacted'),
      sinkFamily: code(
        canonicalizeSinkFamily(gtEntry.sinkFamily ?? sinkFamilyOf(gtEntry.vulnClass)),
        'other',
      ),
    }
    const check = validateGapDiffRecord(rec)
    if (!check.ok) throw fail(`internal gap-diff record invalid: ${check.errors.join(',')}`, 2)
    return rec
  }

  const converted = snap.confirmed.filter(c => touches(c) && oracleOk(c))
  if (converted.length)
    return out(
      CONVERTED,
      'confirmed',
      dominant(
        converted.map(c => code(c.oracleId, null)),
        null,
      ),
    )
  if (!gtOp && sinkFile === null) return out('S0_STATIC_MISS', UNLOCATABLE)
  if (!staticHits.length)
    return out('S0_STATIC_MISS', gtOp ? 'no_static_route_row' : 'no_static_sink_row')

  const units = snap.units.filter(touches)
  if (!units.some(u => SCHEDULED.has(u.status)))
    return out(
      'S1_SCHEDULER_DROP',
      units.length
        ? `unit_${dominant(
            units.map(u => code(u.status, null)),
            'unknown',
          )}`
        : 'no_scheduler_unit',
    )

  const exchanges = snap.exchanges.filter(touches)
  const ok2xx = e => Number.isInteger(e.status) && e.status >= 200 && e.status <= 299
  if (!exchanges.some(ok2xx)) {
    const statuses = exchanges.map(e => (Number.isInteger(e.status) ? String(e.status) : null))
    return out(
      'S2_NO_DYNAMIC_REACH',
      exchanges.length ? `reach_status_${dominant(statuses, 'unknown')}` : 'no_exchange',
    )
  }

  const attempts = snap.attempts.filter(a => touches(a) && oracleOk(a))
  if (!attempts.length) return out('S3_PREFLIGHT_REJECT', 'no_verify_attempt')
  const stageIdx = a =>
    Math.max(
      0,
      ATTEMPT_STAGES.indexOf(ATTEMPT_STAGES.includes(a.stage) ? a.stage : stageOfRejection(a)),
    )
  const deepest = Math.max(...attempts.map(stageIdx))
  const atStage = attempts.filter(a => stageIdx(a) === deepest)
  return out(
    ATTEMPT_STAGE_TO_LOSS[ATTEMPT_STAGES[deepest]],
    dominant(
      atStage.map(a => code(a.reasonCode ?? a.failedStage, null)),
      'unknown',
    ),
    dominant(
      atStage.map(a => code(a.oracleId, null)),
      null,
    ),
  )
}

/** Code-shaped fingerprint: the ledger id when it already is a code, else a stable sha256 prefix. */
function gapFingerprint(gtEntry) {
  const fp = fingerprintOf(gtEntry, 'ground-truth')
  const c = sanitizeCode(fp)
  return c && c !== 'redacted'
    ? c
    : `gt-${createHash('sha256').update(fp).digest('hex').slice(0, 16)}`
}

const clusterIdOf = r =>
  `coverage-cluster:${r.failedStage}:${r.sinkFamily}:${r.reasonCode}:${r.oracleId}`
const exemplarKey = e => `${e.repo} ${e.method} ${e.pathTemplate} ${e.fingerprint}`
const byScore = (a, b) =>
  b.score - a.score || (a.clusterId < b.clusterId ? -1 : a.clusterId > b.clusterId ? 1 : 0)

function resolveLedger(opts) {
  if (opts.ledger !== undefined) {
    if (!isObj(opts.ledger) || !isObj(opts.ledger.findings))
      throw fail('ledger must be a fingerprint ledger object')
    return opts.ledger
  }
  return opts.ledgerPath ? loadLedger(opts.ledgerPath) : null
}

/**
 * Cross-app clusters over validated `kovo.gap-diff/v1` records -> `kovo.coverage-cluster/v1`.
 * `minApps` < 2 is rejected: a single-app cluster is never actionable.
 */
export function compileCoverageClusters(lossRecords, opts = {}) {
  if (!Array.isArray(lossRecords)) throw fail('lossRecords must be an array')
  const minApps = opts.minApps ?? DEFAULT_MIN_APPS
  if (!Number.isInteger(minApps) || minApps < DEFAULT_MIN_APPS)
    throw fail(`minApps must be an integer >= ${DEFAULT_MIN_APPS}`)
  const maxExemplars = opts.maxExemplars ?? MAX_EXEMPLARS
  const ledger = resolveLedger(opts)
  lossRecords.forEach((r, i) => {
    const v = validateGapDiffRecord(r)
    if (!v.ok) throw fail(`lossRecords[${i}] invalid: ${v.errors.join(',')}`)
  })
  // Synonym sink families (`http_client_fetch` vs `outbound_http_fetch`) must share one cluster key.
  const records = lossRecords.map(r => ({ ...r, sinkFamily: canonicalizeSinkFamily(r.sinkFamily) }))

  const stageCounts = Object.fromEntries([...LOSS_STAGES, CONVERTED].map(s => [s, 0]))
  const groups = new Map()
  let unlocatable = 0
  for (const r of records) {
    stageCounts[r.failedStage] += 1
    if (r.failedStage === CONVERTED) continue
    if (r.reasonCode === UNLOCATABLE) {
      unlocatable += 1
      continue
    }
    const id = clusterIdOf(r)
    const g = groups.get(id) ?? { clusterId: id, records: [], apps: new Set() }
    g.records.push(r)
    g.apps.add(r.repo)
    groups.set(id, g)
  }

  const actionableClusters = []
  const singleAppDiagnostics = []
  const skippedClusters = []
  for (const g of groups.values()) {
    const first = g.records[0]
    const apps = [...g.apps].sort()
    const maxCvss = Math.max(...g.records.map(r => r.cvss))
    const seen = new Set()
    const exemplars = [...g.records]
      .sort(
        (a, b) =>
          b.cvss - a.cvss ||
          (exemplarKey(a) < exemplarKey(b) ? -1 : exemplarKey(a) > exemplarKey(b) ? 1 : 0),
      )
      .filter(e => !seen.has(e.repo) && seen.add(e.repo))
      .slice(0, maxExemplars)
    const cluster = {
      clusterId: g.clusterId,
      lossStage: first.failedStage,
      sinkFamily: first.sinkFamily,
      reasonCode: first.reasonCode,
      oracleId: first.oracleId,
      distinctAppsCount: apps.length,
      apps,
      missedFindingsCount: g.records.length,
      maxCvss,
      score: Math.round(apps.length * maxCvss * g.records.length * 1000) / 1000,
      singleAppDiagnostic: apps.length < minApps,
      exemplars,
    }
    const ledgerStatus = ledger?.findings?.[g.clusterId]?.status
    if (OPEN_STATUSES.includes(ledgerStatus) || CLOSED_STATUSES.includes(ledgerStatus))
      skippedClusters.push({ ...cluster, ledgerStatus })
    else if (cluster.singleAppDiagnostic) singleAppDiagnostics.push(cluster)
    else actionableClusters.push(cluster)
  }
  for (const list of [actionableClusters, singleAppDiagnostics, skippedClusters]) list.sort(byScore)
  actionableClusters.forEach((c, i) => (c.rank = i + 1))

  const report = {
    schema: COVERAGE_CLUSTER_SCHEMA,
    minApps,
    totals: {
      records: lossRecords.length,
      converted: stageCounts[CONVERTED],
      lost: lossRecords.length - stageCounts[CONVERTED],
      unlocatable,
      apps: new Set(lossRecords.map(r => r.repo)).size,
    },
    stageCounts,
    actionableClusters,
    singleAppDiagnostics,
    skippedClusters,
  }
  const leaks = findLeaks(report)
  if (leaks.length)
    throw fail(`coverage-cluster report failed leak scan (${leaks.length} field(s))`, 2)
  return report
}

/* ---------------- read-only kovo.sqlite -> funnel snapshot ---------------- */

/** Required columns per table; an absent table / column (older data dir) is skipped, never thrown. */
const TABLE_COLUMNS = Object.freeze({
  static_surface_rows: ['method', 'path_template', 'op_id', 'operation_key', 'sink_file'],
  swarm_unit_ledger: ['operation_key', 'status'],
  broker_exchanges: ['method', 'path_and_query', 'status'],
  verification_leads: ['method', 'path_template', 'oracle', 'reject_code'],
  kernel_input_snapshots: ['oracle', 'op_id', 'outcome', 'reason_code'],
  events: ['kind', 'detail'],
})

function tableColumns(db, table) {
  const sql = `SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = ?`
  if (!db.prepare(sql).get(table)) return null
  return new Set(
    db
      .prepare(`PRAGMA table_info(${table})`)
      .all()
      .map(c => c.name),
  )
}

const readable = (db, table) => {
  const cols = tableColumns(db, table)
  return cols && TABLE_COLUMNS[table].every(n => cols.has(n)) ? cols : null
}

function readStatic(db, snap) {
  if (!readable(db, 'static_surface_rows')) return
  const sql = `SELECT method, path_template, op_id, operation_key, sink_file, truncated FROM static_surface_rows`
  for (const r of db.prepare(sql).iterate())
    snap.staticRows.push({
      method: r.method,
      pathTemplate: r.path_template,
      opId: r.op_id,
      operationKey: r.operation_key,
      sinkFile: r.sink_file,
      truncated: r.truncated === 1,
    })
}

function readUnits(db, snap) {
  if (!readable(db, 'swarm_unit_ledger')) return
  for (const r of db.prepare(`SELECT operation_key, status FROM swarm_unit_ledger`).iterate())
    snap.schedulerUnits.push({ operationKey: r.operation_key, status: r.status })
}

/** Raw `path_and_query` is normalised to a template in-process and dropped when it cannot be. */
function readExchanges(db, snap) {
  if (!readable(db, 'broker_exchanges')) return
  const seen = new Set()
  const sql = `SELECT method, path_and_query AS p, status FROM broker_exchanges`
  for (const r of db.prepare(sql).iterate()) {
    const op = opKeyOf(r.method, r.p)
    if (op === null || seen.has(`${op} ${r.status}`)) continue
    seen.add(`${op} ${r.status}`)
    snap.exchanges.push({
      method: r.method,
      pathTemplate: normalizePathTemplate(r.p),
      status: r.status,
    })
  }
}

function readLeads(db, snap) {
  const cols = readable(db, 'verification_leads')
  if (!cols) return
  const fCols = tableColumns(db, 'findings')
  const join = cols.has('superseded_by_finding_id') && fCols?.has('status')
  const sql = join
    ? `SELECT l.method, l.path_template, l.oracle, l.reject_code, l.admit_class, f.status AS finding_status
       FROM verification_leads l LEFT JOIN findings f ON f.id = l.superseded_by_finding_id`
    : `SELECT method, path_template, oracle, reject_code, NULL AS admit_class, NULL AS finding_status FROM verification_leads`
  for (const r of db.prepare(sql).iterate()) {
    const base = { method: r.method, pathTemplate: r.path_template, oracleId: r.oracle }
    if (r.finding_status === 'confirmed') snap.confirmed.push(base)
    else {
      const reasonCode = r.reject_code ?? r.admit_class ?? 'lead_unresolved'
      const stage = stageOfRejection({ failedStage: reasonCode, source: 'verification_leads' })
      snap.attempts.push({ ...base, stage, reasonCode })
    }
  }
}

function readKernelSnapshots(db, snap) {
  if (!readable(db, 'kernel_input_snapshots')) return
  const sql = `SELECT oracle, op_id, outcome, reason_code FROM kernel_input_snapshots`
  for (const r of db.prepare(sql).iterate()) {
    const base = { opId: r.op_id, oracleId: r.oracle }
    if (r.outcome === 'confirmed') snap.confirmed.push(base)
    else snap.attempts.push({ ...base, stage: 'kernel', reasonCode: r.reason_code ?? r.outcome })
  }
}

const isRejection = d =>
  isObj(d) && d.verified !== true && d.outcome !== 'confirmed' && typeof d.operationKey === 'string'

/** Only `kind` + `detail` codes are read (`message` never); rejections carry `operationKey`. */
function readVerifyEvents(db, snap) {
  if (!readable(db, 'events')) return
  const sql = `SELECT detail FROM events WHERE kind = 'v9.option7.verify_result' AND json_valid(detail)`
  for (const r of db.prepare(sql).iterate()) {
    const d = JSON.parse(r.detail)
    if (!isRejection(d)) continue
    const { operationKey, oracleId, failedStage } = d
    const stage = stageOfRejection({ failedStage, source: 'events' })
    const reasonCode = leadingCode(d.reason) ?? failedStage ?? 'unknown'
    snap.attempts.push({ operationKey, oracleId, stage, reasonCode, failedStage })
  }
}

/** One `kovo.sqlite` (opened read-only) -> in-memory funnel snapshot for `classifyGroundTruthLoss`. */
export async function readCoverageSnapshot(path) {
  if (!existsSync(path)) throw fail('kovo.sqlite not found', 2)
  const { DatabaseSync } = await import('node:sqlite')
  const db = new DatabaseSync(path, { readOnly: true })
  try {
    const snap = { staticRows: [], schedulerUnits: [], exchanges: [], attempts: [], confirmed: [] }
    readStatic(db, snap)
    readUnits(db, snap)
    readExchanges(db, snap)
    readLeads(db, snap)
    readKernelSnapshots(db, snap)
    readVerifyEvents(db, snap)
    return snap
  } finally {
    db.close()
  }
}

/* ---------------- CLI ---------------- */

export async function main(argv = process.argv.slice(2), out = s => process.stdout.write(s)) {
  try {
    const { values } = parseArgs({
      args: argv,
      options: {
        'ground-truth': { type: 'string' },
        sqlite: { type: 'string', multiple: true },
        ledger: { type: 'string' },
        'min-apps': { type: 'string' },
      },
      strict: true,
    })
    if (!values['ground-truth'] || !values.sqlite?.length)
      throw fail('pass --ground-truth <ledger.jsonl> --sqlite <repo>=<kovo.sqlite>...')
    const { records } = loadGroundTruthLedger(resolve(values['ground-truth']))
    const snapshots = new Map()
    for (const spec of values.sqlite) {
      const eq = spec.indexOf('=')
      if (eq <= 0) throw fail('--sqlite expects <repo>=<path>')
      snapshots.set(
        normalizeSlug(spec.slice(0, eq)),
        await readCoverageSnapshot(resolve(spec.slice(eq + 1))),
      )
    }
    const losses = records
      .filter(r => CONFIRMED_GT.has(r.status) && snapshots.has(normalizeSlug(r.repo)))
      .map(r => classifyGroundTruthLoss(r, snapshots.get(normalizeSlug(r.repo))))
    const minApps = values['min-apps'] === undefined ? DEFAULT_MIN_APPS : Number(values['min-apps'])
    const report = compileCoverageClusters(losses, {
      minApps,
      ...(values.ledger ? { ledgerPath: resolve(values.ledger) } : {}),
    })
    out(`${JSON.stringify(report, null, 2)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`coverage-cluster-compiler: ${err.message}\n`)
    return err.exitCode ?? (String(err.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main()
}

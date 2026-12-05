#!/usr/bin/env node
/**
 * kovo-why: offline "why was this attempt rejected, and what would have converted it?" for one kovo.sqlite.
 *
 *   node scripts/kovo-why.ts --db <path/to/kovo.sqlite> [--json] [--top 10] [--run <runId>]
 *
 * Two modes, chosen automatically:
 *   1. Native KIS mode: `kernel_input_snapshots` has rows -> each rejected Kernel-Input Snapshot is re-evaluated
 *      against the UNCHANGED kernel under single/pair counterfactual edits (`analyzeCounterfactuals`), yielding ranked,
 *      kernel-verified unlock explanations plus rejecting bypass-pin candidates. `$0`, no network, no LLM.
 *   2. Legacy fallback: no snapshots (pre-KIS DBs) -> reject tuples `{ oracle, opId, failedStage, reasonCode, count }`
 *      are reconstructed from `events` (via the recall-factory projection: enum codes only, never free text),
 *      `broker_exchanges` (method + templated path only) and `findings` (counts), with heuristic remediation buckets.
 *
 * Both modes also emit `unverifiedLeadsOracleGaps`: `verification_leads` (when the table exists) joined with the latest
 * matching `kernel_input_snapshots` row, grouped by `{ admitClass, oracle, rejectCode, missingFact }` — a secret-free
 * oracle-gap radar of which kernel facts keep would-be findings parked as unverified leads.
 *
 * Secret-free by construction: the DB is opened read-only; HTTP bodies, headers, messages, and free-text reasons are
 * never selected or printed. Output is codes, counts, operation templates, and edit names.
 * Exit codes: 0 ok, 1 unreadable DB, 2 usage error.
 */
import { existsSync } from 'node:fs'
import { basename, dirname, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  REASON_REMEDIATION_HINTS, analyzeCounterfactuals, rejectTuplesFromSnapshots,
  type CounterfactualEdit, type CounterfactualStats, type CounterfactualUnlockSummary, type KisRejectTuple,
} from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { parseKernelInputSnapshot, type KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'

export const KOVO_WHY_SCHEMA = 'kovo.why/v1'
export const USAGE = 'Usage: node scripts/kovo-why.ts --db <path/to/kovo.sqlite> [--json] [--top 10] [--run <runId>]'
const DEFAULT_TOP = 10
/** Finite snapshot scan ceiling (OOM guard); hitting it is reported as `truncated`, never silent. */
const MAX_SNAPSHOTS = 200_000

export class KovoWhyUsageError extends Error {
  constructor(message: string) { super(message); this.name = 'KovoWhyUsageError' }
}
export interface KovoWhyOptions { readonly db: string; readonly json: boolean; readonly top: number; readonly runId?: string }

export function parseArgs(argv: readonly string[]): KovoWhyOptions & { help: boolean } {
  let db: string | undefined, json = false, top = DEFAULT_TOP, runId: string | undefined, help = false
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    const value = (): string => {
      const v = argv[++i]
      if (v === undefined || v.startsWith('--')) throw new KovoWhyUsageError(`${a} requires a value`)
      return v
    }
    if (a === '-h' || a === '--help') help = true
    else if (a === '--json') json = true
    else if (a === '--db') db = value()
    else if (a === '--run') runId = value()
    else if (a === '--top') {
      const raw = value()
      if (!/^\d+$/.test(raw) || Number(raw) < 1) throw new KovoWhyUsageError('--top must be a positive integer')
      top = Number(raw)
    } else throw new KovoWhyUsageError(`unknown argument: ${a}`)
  }
  if (!help && !db) throw new KovoWhyUsageError('--db <path/to/kovo.sqlite> is required')
  return { db: db ?? '', json, top, ...(runId ? { runId } : {}), help }
}

// ------------------------------------------------------------------------------------------------
// Secret-free shaping
// ------------------------------------------------------------------------------------------------

const CODE_RE = /^[A-Za-z][A-Za-z0-9_.:-]{0,79}$/
const OPAQUE_SEGMENT_RE = /^(?:[A-Za-z0-9_-]{24,}|\d{6,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i
const OP_METHOD_RE = /^[A-Z]{3,10}$/

/** Identifier-shaped enum codes only; anything else collapses to `redacted`. */
export function safeCode(v: unknown): string {
  if (v === undefined || v === null || v === '') return 'unknown'
  return typeof v === 'string' && CODE_RE.test(v) ? v : 'redacted'
}
/** `METHOD /templated/path[#op]` only: no query, no origin, opaque segments folded to `:opaque`. */
export function safeOpId(v: unknown): string {
  if (typeof v !== 'string' || !v.trim()) return 'unknown'
  const m = /^([A-Za-z]+) (\/[^\s?]*)(?:#([A-Za-z0-9_.:-]{1,80}))?$/.exec(v.trim().split('?')[0]!)
  if (!m || !OP_METHOD_RE.test(m[1]!.toUpperCase())) return 'redacted'
  const path = m[2]!.split('/').map(seg => (OPAQUE_SEGMENT_RE.test(seg) || /[@=]/.test(seg) ? ':opaque' : seg)).join('/').slice(0, 160)
  return `${m[1]!.toUpperCase()} ${path}${m[3] ? `#${m[3]}` : ''}`
}

// ------------------------------------------------------------------------------------------------
// SQLite helpers (read-only)
// ------------------------------------------------------------------------------------------------

const hasTable = (db: DatabaseSync, name: string): boolean =>
  Boolean(db.prepare("SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = ?").get(name))
const hasColumn = (db: DatabaseSync, table: string, column: string): boolean =>
  hasTable(db, table) && (db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>).some(c => c.name === column)
const countOf = (db: DatabaseSync, sql: string, ...args: Array<string | number>): number =>
  Number((db.prepare(sql).get(...args) as { c?: number } | undefined)?.c ?? 0)

// ------------------------------------------------------------------------------------------------
// Native KIS mode
// ------------------------------------------------------------------------------------------------

export interface KisModeReport {
  readonly snapshots: number
  readonly invalidSnapshots: number
  readonly truncated: boolean
  readonly analysis: CounterfactualStats
  readonly topUnlocks: readonly CounterfactualUnlockSummary[]
  readonly topRejectTuples: readonly KisRejectTuple[]
}
function readSnapshots(db: DatabaseSync, runId: string | undefined): { snapshots: KernelInputSnapshotV1[]; invalid: number; truncated: boolean } {
  const sql = `SELECT snapshot_json AS j FROM kernel_input_snapshots ${runId ? 'WHERE run_id = ? ' : ''}ORDER BY run_id, attempt_index LIMIT ?`
  const rows = (runId ? db.prepare(sql).all(runId, MAX_SNAPSHOTS + 1) : db.prepare(sql).all(MAX_SNAPSHOTS + 1)) as Array<{ j: string }>
  const truncated = rows.length > MAX_SNAPSHOTS
  const snapshots: KernelInputSnapshotV1[] = []
  let invalid = 0
  for (const r of rows.slice(0, MAX_SNAPSHOTS)) {
    const s = parseKernelInputSnapshot(r.j)
    if (s) snapshots.push(s)
    else invalid++
  }
  return { snapshots, invalid, truncated }
}
export function kisModeReport(snapshots: readonly KernelInputSnapshotV1[], top: number, extra: { invalid?: number; truncated?: boolean } = {}): KisModeReport {
  let analysis: CounterfactualStats | undefined
  const summaries = analyzeCounterfactuals(snapshots, s => { analysis = s })
  const scrub = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 =>
    ({ ...s, oracle: safeCode(s.oracle), opId: safeOpId(s.opId), reasonCode: safeCode(s.reasonCode),
      failedStage: s.failedStage ? safeCode(s.failedStage) : null })
  return {
    snapshots: snapshots.length, invalidSnapshots: extra.invalid ?? 0, truncated: extra.truncated ?? false, analysis: analysis!,
    topUnlocks: summaries.slice(0, top).map(u => ({
      ...u, sampleOpIds: u.sampleOpIds.map(safeOpId),
      byOriginalReason: Object.fromEntries(Object.entries(u.byOriginalReason).map(([k, n]) => [safeCode(k), n])),
    })),
    topRejectTuples: rejectTuplesFromSnapshots(snapshots.map(scrub)).slice(0, top),
  }
}

// ------------------------------------------------------------------------------------------------
// Legacy fallback mode (pre-KIS kovo.sqlite)
// ------------------------------------------------------------------------------------------------

interface RecallFactoryApi {
  readEventRows(path: string, dbIndex: number): Promise<{ truncated: boolean; rows: Array<{ runId: string; kind: string; detail: string }> }>
  projectEvent(kind: string, detail: string): null | { outcome: string; reasonCode?: string; failedStage?: string; oracle?: string; rejectedBy?: string }
}
const HERE = dirname(fileURLToPath(import.meta.url))
async function recallFactory(): Promise<RecallFactoryApi> {
  return await import(pathToFileURL(resolve(HERE, 'recall-factory.mjs')).href) as RecallFactoryApi
}

export interface RemediationBucket { readonly edit: CounterfactualEdit; readonly count: number; readonly reasonCodes: Readonly<Record<string, number>> }
export interface LegacyModeReport {
  readonly rejected: number
  readonly confirmed: number
  readonly truncated: boolean
  readonly topRejectTuples: readonly KisRejectTuple[]
  readonly remediationBuckets: readonly RemediationBucket[]
  readonly unmappedRejected: number
  readonly findings: { readonly total: number; readonly byVerificationClass: Readonly<Record<string, number>> }
  readonly exchanges: { readonly total: number; readonly withRequestBodyArtifact: number | null }
}

function opIdFromDetail(rawDetail: string, exchangeStmt: ReturnType<DatabaseSync['prepare']> | null): string {
  let d: Record<string, unknown> | null = null
  try { const v: unknown = JSON.parse(rawDetail); d = v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
  }
  if (!d) return 'unknown'
  for (const k of ['opId', 'operationKey']) if (typeof d[k] === 'string' && safeOpId(d[k]) !== 'redacted') return safeOpId(d[k])
  const exId = d.terminalExchangeId ?? d.probeExchangeId ?? d.exchangeId
  if (typeof exId !== 'string' || !exchangeStmt) return 'unknown'
  const ex = exchangeStmt.get(exId) as { method?: string; path_and_query?: string; origin?: string } | undefined
  if (!ex?.method || typeof ex.path_and_query !== 'string') return 'unknown'
  return safeOpId(decodeProtocolRequest({ origin: ex.origin ?? '', method: ex.method, path: ex.path_and_query }).operationKey)
}

export async function legacyModeReport(dbPath: string, db: DatabaseSync, top: number, runId?: string): Promise<LegacyModeReport> {
  const rf = await recallFactory()
  const ev = hasTable(db, 'events') ? await rf.readEventRows(dbPath, 1) : { truncated: false, rows: [] }
  const exchangeStmt = hasTable(db, 'broker_exchanges')
    ? db.prepare('SELECT method, path_and_query, origin FROM broker_exchanges WHERE id = ?') : null
  const tuples = new Map<string, KisRejectTuple>()
  const buckets = new Map<CounterfactualEdit, { count: number; reasons: Map<string, number> }>()
  let rejected = 0, confirmed = 0, unmapped = 0
  for (const row of ev.rows) {
    if (runId && row.runId !== runId) continue
    const a = rf.projectEvent(row.kind, row.detail)
    if (a?.outcome === 'confirmed') confirmed++
    if (a?.outcome !== 'rejected') continue
    rejected++
    const t = {
      oracle: safeCode(a.oracle), opId: opIdFromDetail(row.detail, exchangeStmt), failedStage: safeCode(a.failedStage),
      reasonCode: safeCode(a.reasonCode),
    }
    const key = `${t.oracle}|${t.opId}|${t.failedStage}|${t.reasonCode}`
    tuples.set(key, { ...t, count: (tuples.get(key)?.count ?? 0) + 1 })
    const edit = REASON_REMEDIATION_HINTS[t.reasonCode] ?? REASON_REMEDIATION_HINTS[safeCode(a.rejectedBy)]
    if (!edit) { unmapped++; continue }
    const b = buckets.get(edit) ?? { count: 0, reasons: new Map<string, number>() }
    buckets.set(edit, b)
    b.count++
    b.reasons.set(t.reasonCode, (b.reasons.get(t.reasonCode) ?? 0) + 1)
  }
  const byClass: Record<string, number> = {}
  let findingsTotal = 0
  if (hasColumn(db, 'findings', 'verification_class')) {
    const sql = `SELECT verification_class AS k, count(*) AS c FROM findings ${runId ? 'WHERE run_id = ? ' : ''}GROUP BY verification_class`
    for (const r of (runId ? db.prepare(sql).all(runId) : db.prepare(sql).all()) as Array<{ k: unknown; c: number }>) {
      byClass[safeCode(r.k)] = Number(r.c)
      findingsTotal += Number(r.c)
    }
  }
  const exWhere = runId ? ' WHERE run_id = ?' : ''
  const exArgs = runId ? [runId] : []
  const exchanges = hasTable(db, 'broker_exchanges') ? {
    total: countOf(db, `SELECT count(*) AS c FROM broker_exchanges${exWhere}`, ...exArgs),
    withRequestBodyArtifact: hasColumn(db, 'broker_exchanges', 'req_body_artifact_id')
      ? countOf(db, `SELECT count(*) AS c FROM broker_exchanges WHERE req_body_artifact_id IS NOT NULL${runId ? ' AND run_id = ?' : ''}`, ...exArgs)
      : null,
  } : { total: 0, withRequestBodyArtifact: null }
  return {
    rejected, confirmed, truncated: ev.truncated,
    topRejectTuples: [...tuples.values()].sort((x, y) => y.count - x.count || (x.reasonCode < y.reasonCode ? -1 : 1)).slice(0, top),
    remediationBuckets: [...buckets].map(([edit, b]) => ({
      edit, count: b.count, reasonCodes: Object.fromEntries([...b.reasons].sort(([, x], [, y]) => y - x)),
    })).sort((x, y) => y.count - x.count || (x.edit < y.edit ? -1 : 1)),
    unmappedRejected: unmapped, findings: { total: findingsTotal, byVerificationClass: byClass }, exchanges,
  }
}

// ------------------------------------------------------------------------------------------------
// Unverified-leads oracle-gap join (both modes)
// ------------------------------------------------------------------------------------------------

/** Finite lead scan ceiling (OOM guard); hitting it is reported as `truncated`. */
const MAX_LEADS = 200_000
export interface OracleGapRow {
  readonly admitClass: string; readonly oracle: string; readonly rejectCode: string; readonly missingFact: string; readonly count: number
}
export interface UnverifiedLeadsOracleGaps {
  /** `false` until the `verification_leads` table exists (pre-migration DBs). */
  readonly present: boolean
  readonly leads: number
  /** Leads that joined a Kernel-Input Snapshot (link column, else same run + op, else same run + attempt). */
  readonly joinedSnapshots: number
  readonly truncated: boolean
  readonly rows: readonly OracleGapRow[]
}
const EMPTY_GAPS: UnverifiedLeadsOracleGaps = { present: false, leads: 0, joinedSnapshots: 0, truncated: false, rows: [] }
const firstCol = (cols: ReadonlySet<string>, names: readonly string[]): string | undefined => names.find(n => cols.has(n))
const tableCols = (db: DatabaseSync, t: string): Set<string> =>
  new Set((db.prepare(`PRAGMA table_info(${t})`).all() as Array<{ name: string }>).map(c => c.name))

/** Correlated subquery picking the latest KIS row for a lead `l`, or `NULL` when no join key exists. */
function snapshotJoinSql(lead: ReadonlySet<string>, kis: ReadonlySet<string>): string {
  const link = firstCol(lead, ['kis_id', 'snapshot_id', 'kernel_input_snapshot_id', 'kernel_snapshot_id'])
  if (link) return `l."${link}"`
  if (!lead.has('run_id') || !kis.has('run_id')) return 'NULL'
  const opCol = firstCol(lead, ['op_id', 'operation_key'])
  const on = opCol && kis.has('op_id') ? `k.op_id = l."${opCol}"` : lead.has('attempt_index') ? 'k.attempt_index = l.attempt_index' : ''
  if (!on) return 'NULL'
  return `(SELECT k.id FROM kernel_input_snapshots k WHERE k.run_id = l.run_id AND ${on} ORDER BY k.attempt_index DESC LIMIT 1)`
}

function snapshotMissingFact(json: string | null | undefined): string | undefined {
  if (!json) return undefined
  const s = parseKernelInputSnapshot(json)
  return s ? (s.verdict.missingFact ?? s.failedStage ?? undefined) : undefined
}

/** Group `verification_leads` x `kernel_input_snapshots` into `{ admitClass, oracle, rejectCode, missingFact, count }`. */
export function unverifiedLeadsOracleGaps(db: DatabaseSync, top: number, runId?: string): UnverifiedLeadsOracleGaps {
  if (!hasTable(db, 'verification_leads')) return EMPTY_GAPS
  const lead = tableCols(db, 'verification_leads')
  const kisPresent = hasTable(db, 'kernel_input_snapshots')
  const kis = kisPresent ? tableCols(db, 'kernel_input_snapshots') : new Set<string>()
  const col = (names: readonly string[]): string => { const c = firstCol(lead, names); return c ? `l."${c}"` : 'NULL' }
  const where = runId && lead.has('run_id') ? 'WHERE l.run_id = ? ' : ''
  const sql = `SELECT ${col(['admit_class', 'admission_class', 'lead_class'])} AS admitClass, ${col(['oracle'])} AS oracle, `
    + `${col(['reject_code', 'reason_code'])} AS rejectCode, ${col(['missing_fact'])} AS missingFact, `
    + `${kisPresent ? snapshotJoinSql(lead, kis) : 'NULL'} AS kisId FROM verification_leads l ${where}LIMIT ?`
  const rows = (where ? db.prepare(sql).all(runId!, MAX_LEADS + 1) : db.prepare(sql).all(MAX_LEADS + 1)) as Array<Record<string, unknown>>
  const kisStmt = kisPresent
    ? db.prepare('SELECT oracle, reason_code AS reasonCode, snapshot_json AS j FROM kernel_input_snapshots WHERE id = ?') : null
  const groups = new Map<string, OracleGapRow>()
  const gapKey = (x: OracleGapRow): string => `${x.admitClass}|${x.oracle}|${x.rejectCode}|${x.missingFact}`
  let joined = 0
  for (const r of rows.slice(0, MAX_LEADS)) {
    const k = kisStmt && typeof r.kisId === 'string'
      ? kisStmt.get(r.kisId) as { oracle?: string; reasonCode?: string | null; j?: string } | undefined : undefined
    if (k) joined++
    const g = {
      admitClass: safeCode(r.admitClass), oracle: safeCode(r.oracle ?? k?.oracle), rejectCode: safeCode(r.rejectCode ?? k?.reasonCode),
      missingFact: safeCode(r.missingFact ?? snapshotMissingFact(k?.j)),
    }
    const key = gapKey({ ...g, count: 0 })
    groups.set(key, { ...g, count: (groups.get(key)?.count ?? 0) + 1 })
  }
  const sorted = [...groups.values()].sort((x, y) => y.count - x.count || gapKey(x).localeCompare(gapKey(y)))
  return {
    present: true, leads: Math.min(rows.length, MAX_LEADS), joinedSnapshots: joined, truncated: rows.length > MAX_LEADS,
    rows: sorted.slice(0, top),
  }
}

// ------------------------------------------------------------------------------------------------
// Entry
// ------------------------------------------------------------------------------------------------

export interface KovoWhyReport {
  readonly schema: typeof KOVO_WHY_SCHEMA
  readonly mode: 'kis' | 'legacy'
  readonly db: string
  readonly elapsedMs: number
  readonly kis?: KisModeReport
  readonly legacy?: LegacyModeReport
  readonly unverifiedLeadsOracleGaps: UnverifiedLeadsOracleGaps
}

export async function kovoWhy(opts: KovoWhyOptions): Promise<KovoWhyReport> {
  if (!existsSync(opts.db)) throw new Error('sqlite_not_found')
  const t0 = performance.now()
  const db = new DatabaseSync(opts.db, { readOnly: true })
  try {
    const native = hasTable(db, 'kernel_input_snapshots')
      && countOf(db, `SELECT count(*) AS c FROM kernel_input_snapshots${opts.runId ? ' WHERE run_id = ?' : ''}`, ...(opts.runId ? [opts.runId] : [])) > 0
    const base = {
      schema: KOVO_WHY_SCHEMA, db: basename(opts.db), unverifiedLeadsOracleGaps: unverifiedLeadsOracleGaps(db, opts.top, opts.runId),
    } as const
    if (native) {
      const { snapshots, invalid, truncated } = readSnapshots(db, opts.runId)
      const kis = kisModeReport(snapshots, opts.top, { invalid, truncated })
      return { ...base, mode: 'kis', elapsedMs: Math.round(performance.now() - t0), kis }
    }
    const legacy = await legacyModeReport(opts.db, db, opts.top, opts.runId)
    return { ...base, mode: 'legacy', elapsedMs: Math.round(performance.now() - t0), legacy }
  } finally {
    db.close()
  }
}

const tupleLine = (t: KisRejectTuple): string => `  ${String(t.count).padStart(6)}  ${t.oracle}  ${t.opId}  ${t.failedStage}  ${t.reasonCode}`
export function renderText(r: KovoWhyReport): string {
  const out: string[] = [`kovo-why ${r.mode === 'kis' ? 'native KIS mode' : 'legacy mode (no kernel_input_snapshots)'} — ${r.db} (${r.elapsedMs}ms)`]
  if (r.kis) {
    const a = r.kis.analysis
    out.push(`snapshots ${r.kis.snapshots} (invalid ${r.kis.invalidSnapshots}${r.kis.truncated ? ', TRUNCATED' : ''}) | rejected ${a.totalRejected}`
      + ` | unexplained ${a.unexplained} | unsupported ${a.unsupported} | replayDrift ${a.replayDrift} | nowConfirmed ${a.nowConfirmed}`
      + ` | ${a.kernelEvaluations} kernel evals in ${a.elapsedMs}ms`)
    out.push('', 'TOP COUNTERFACTUAL UNLOCKS (kernel-verified, offline, $0):')
    if (r.kis.topUnlocks.length === 0) out.push('  (none: no single/pair edit converts any rejected snapshot)')
    for (const u of r.kis.topUnlocks) {
      out.push(`  [${u.editSet.join(' + ')}] unlocks ${u.unlockedCount}/${u.totalRejected}  reasons ${JSON.stringify(u.byOriginalReason)}`)
      if (u.sampleOpIds.length) out.push(`      ops: ${u.sampleOpIds.join(' | ')}`)
      const pins = u.candidateBypassPins.map(p => `drop ${p.droppedEdit} from [${p.editSet.join('+')}] => confirmed:false`)
      out.push(`      FP pin candidates: ${pins.join('; ')}`)
    }
    out.push('', 'TOP REJECT TUPLES (count oracle opId failedStage reasonCode):', ...r.kis.topRejectTuples.map(tupleLine))
  }
  if (r.legacy) {
    const l = r.legacy
    out.push(`rejected ${l.rejected} | confirmed ${l.confirmed}${l.truncated ? ' | TRUNCATED' : ''} | findings ${l.findings.total}`
      + ` | exchanges ${l.exchanges.total} (with request-body artifact: ${l.exchanges.withRequestBodyArtifact ?? 'n/a'})`)
    out.push('', 'TOP REJECT TUPLES (count oracle opId failedStage reasonCode):', ...l.topRejectTuples.map(tupleLine))
    out.push('', 'REMEDIATION BUCKETS (heuristic reason->edit map; capture KIS for kernel-verified unlocks):')
    for (const b of l.remediationBuckets) out.push(`  ${String(b.count).padStart(6)}  ${b.edit}  ${JSON.stringify(b.reasonCodes)}`)
    out.push(`  ${String(l.unmappedRejected).padStart(6)}  (no lattice edit maps to these reason codes)`)
  }
  const g = r.unverifiedLeadsOracleGaps
  if (g.present) {
    out.push('', `UNVERIFIED LEADS ORACLE GAPS (leads ${g.leads}, joined to KIS ${g.joinedSnapshots}${g.truncated ? ', TRUNCATED' : ''}):`)
    out.push('  (count admitClass oracle rejectCode missingFact)')
    if (g.rows.length === 0) out.push('  (none)')
    for (const x of g.rows) out.push(`  ${String(x.count).padStart(6)}  ${x.admitClass}  ${x.oracle}  ${x.rejectCode}  ${x.missingFact}`)
  }
  return out.join('\n')
}

export async function main(argv: readonly string[], io = { stdout: process.stdout, stderr: process.stderr }): Promise<number> {
  let opts: ReturnType<typeof parseArgs>
  try { opts = parseArgs(argv) } catch (err) {
    if (!(err instanceof KovoWhyUsageError)) throw err
    io.stderr.write(`${err.message}\n${USAGE}\n`)
    return 2
  }
  if (opts.help) { io.stdout.write(`${USAGE}\n`); return 0 }
  let report: KovoWhyReport
  try { report = await kovoWhy(opts) } catch (err) {
    io.stderr.write(`kovo-why: cannot read database (${err instanceof Error ? safeCode(err.message.split(':')[0]) : 'unknown'})\n`)
    return 1
  }
  io.stdout.write(`${opts.json ? JSON.stringify(report, null, 2) : renderText(report)}\n`)
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = await main(process.argv.slice(2))
}

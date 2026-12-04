#!/usr/bin/env node
/**
 * recall-factory: zero-human recall loop controller.
 *
 *   kovo.sqlite forensics -> failure-class ticket clustering -> $0 cassette lift verification
 *
 * Subcommands:
 *   cluster --sqlite <path>... [--out <json>] [--tickets-out <json>] [--top <n>] [--min-count <n>]
 *           [--target <app>] [--cassettes <dir>] [--baseline <scorecard.json>] [--dry-run]
 *     Opens each kovo.sqlite READ-ONLY (node:sqlite), scans only the `events` rows of kind
 *     `v9.option7.verify_result`, `v9.option7.submit_verify_script` and `world_builder`, and clusters
 *     every rejection by `(reasonCode, failedStage, oracle)`. Emits a secret-free forensics report
 *     (ranked root-cause classes + funnel totals) plus ready-to-queue swarm-scheduler ticket stubs.
 *
 *   verify-lift --baseline <scorecard.json> --candidate <scorecard.json> [--require-lift] [--dry-run]
 *     Fail-closed gate: passes (exit 0) iff candidate.fp === 0 && candidate.twinFp === 0 &&
 *     candidate.confirmed >= baseline.confirmed (strictly `>` with --require-lift). Any FP, twin FP,
 *     TP regression, missing/non-integer field, or unreadable scorecard exits 1.
 *
 * Secret-free by construction: the SQL never selects `events.message` (free-text reasons) and never
 * touches exchange/body tables. From each event `detail` JSON only enum-like code fields are read,
 * and every value must pass `sanitizeCode` (identifier-shaped, no URL/path/email/secret shapes);
 * anything else collapses to `redacted`. Free-text `reason` contributes only its leading snake_case
 * code (e.g. `composite_stage_rejected`), never its prose.
 *
 * `--dry-run`: end-to-end orchestration planning. `cluster` writes no files and prints the plan
 * (cluster -> queue tickets -> record cassettes -> $0 playback -> verify-lift). `verify-lift`
 * evaluates and prints `wouldPass` but never gates (exit 0 unless the arguments are invalid).
 *
 * Exit codes: 0 ok / gate pass, 1 gate failure or unreadable input, 2 usage error.
 * Zero dependencies; stdout is a single JSON document, human notes go to stderr.
 */

import { createHash } from 'node:crypto'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { basename, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

export const USAGE_EXIT_CODE = 2
export const GATE_FAIL_EXIT_CODE = 1
export const FORENSICS_SCHEMA = 'kovo.recall-factory.forensics/v1'
export const TICKET_SCHEMA = 'kovo.recall-factory.ticket/v1'
export const LIFT_SCHEMA = 'kovo.recall-factory.lift/v1'
export const VERIFY_RESULT_KIND = 'v9.option7.verify_result'
export const SUBMIT_VERIFY_SCRIPT_KIND = 'v9.option7.submit_verify_script'
export const WORLD_BUILDER_KIND = 'world_builder'
export const DEFAULT_TOP = 5
export const DEFAULT_MIN_COUNT = 1
/** Finite per-DB scan ceiling (OOM guard); hitting it is reported as `truncated`, never silent. */
export const MAX_EVENTS_PER_DB = 5_000_000
export const SAMPLE_EVENTS_PER_CLUSTER = 3
export const REDACTED = 'redacted'
export const UNKNOWN = 'unknown'

export const USAGE = `Usage:
  node scripts/recall-factory.mjs cluster --sqlite <path>... [--out <json>] [--tickets-out <json>]
        [--top <n>] [--min-count <n>] [--target <app>] [--cassettes <dir>] [--baseline <scorecard.json>]
        [--dry-run]
  node scripts/recall-factory.mjs verify-lift --baseline <scorecard.json> --candidate <scorecard.json>
        [--require-lift] [--dry-run]

cluster      Read-only kovo.sqlite forensics: cluster verify/world-builder rejections by
             (reasonCode, failedStage, oracle), rank root-cause classes, emit ticket stubs.
verify-lift  Fail-closed $0 cassette lift gate: candidate.fp == 0, candidate.twinFp == 0,
             candidate.confirmed >= baseline.confirmed (> with --require-lift).
--dry-run    Plan only: no files written; verify-lift reports wouldPass without gating.

Scorecards: {"confirmed": n, "fp": n, "twinFp": n} at top level (or under "totals"/"scorecard").
Exit: 0 ok/pass, 1 gate fail or unreadable input, 2 usage error.`

export class RecallFactoryUsageError extends Error {
  constructor(message) {
    super(message)
    this.name = 'RecallFactoryUsageError'
  }
}

// ---------------------------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------------------------

const VALUE_FLAGS = new Map([
  ['--out', 'out'],
  ['--tickets-out', 'ticketsOut'],
  ['--top', 'top'],
  ['--min-count', 'minCount'],
  ['--target', 'target'],
  ['--cassettes', 'cassettes'],
  ['--baseline', 'baseline'],
  ['--candidate', 'candidate'],
])
const BOOL_FLAGS = new Map([
  ['--dry-run', 'dryRun'],
  ['--require-lift', 'requireLift'],
])
const COMMANDS = new Set(['cluster', 'verify-lift'])

function positiveInt(flag, raw) {
  if (!/^\d+$/.test(raw) || Number(raw) < 1) throw new RecallFactoryUsageError(`${flag} must be a positive integer`)
  return Number(raw)
}

/** Pure argv parser (argv excludes node + script). Throws RecallFactoryUsageError. */
export function parseArgs(argv) {
  const opts = { command: null, sqlite: [], dryRun: false, requireLift: false, help: false }
  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i]
    if (raw === '-h' || raw === '--help') { opts.help = true; continue }
    if (raw === '--sqlite') {
      let n = 0
      while (i + 1 < argv.length && !argv[i + 1].startsWith('--')) { opts.sqlite.push(argv[++i]); n++ }
      if (n === 0) throw new RecallFactoryUsageError('--sqlite requires at least one path')
      continue
    }
    const eq = raw.indexOf('=')
    const flag = raw.startsWith('--') && eq > 0 ? raw.slice(0, eq) : raw
    if (BOOL_FLAGS.has(flag) && flag === raw) { opts[BOOL_FLAGS.get(flag)] = true; continue }
    if (VALUE_FLAGS.has(flag)) {
      let value
      if (flag !== raw) value = raw.slice(eq + 1)
      else {
        if (i + 1 >= argv.length) throw new RecallFactoryUsageError(`${flag} requires a value`)
        value = argv[++i]
      }
      if (!value) throw new RecallFactoryUsageError(`${flag} requires a value`)
      opts[VALUE_FLAGS.get(flag)] = value
      continue
    }
    if (raw.startsWith('-')) throw new RecallFactoryUsageError(`unknown flag: ${raw}`)
    if (opts.command === null) {
      if (!COMMANDS.has(raw)) throw new RecallFactoryUsageError(`unknown subcommand: ${raw}`)
      opts.command = raw
      continue
    }
    throw new RecallFactoryUsageError(`unexpected argument: ${raw}`)
  }
  if (opts.help) return opts
  if (opts.command === null) throw new RecallFactoryUsageError('missing subcommand (cluster | verify-lift)')
  opts.top = opts.top === undefined ? DEFAULT_TOP : positiveInt('--top', opts.top)
  opts.minCount = opts.minCount === undefined ? DEFAULT_MIN_COUNT : positiveInt('--min-count', opts.minCount)
  if (opts.command === 'cluster') {
    if (opts.sqlite.length === 0) throw new RecallFactoryUsageError('cluster requires --sqlite <path>...')
    if (opts.candidate !== undefined) throw new RecallFactoryUsageError('--candidate is only valid for verify-lift')
    if (opts.requireLift) throw new RecallFactoryUsageError('--require-lift is only valid for verify-lift')
  } else {
    if (!opts.baseline || !opts.candidate) throw new RecallFactoryUsageError('verify-lift requires --baseline and --candidate')
    for (const f of ['sqlite', 'ticketsOut', 'target', 'cassettes']) {
      const set = f === 'sqlite' ? opts.sqlite.length > 0 : opts[f] !== undefined
      if (set) throw new RecallFactoryUsageError(`--${f === 'ticketsOut' ? 'tickets-out' : f} is only valid for cluster`)
    }
  }
  return opts
}

// ---------------------------------------------------------------------------------------------
// Secret-free code sanitization
// ---------------------------------------------------------------------------------------------

const CODE_RE = /^[A-Za-z][A-Za-z0-9_.:-]{0,79}$/
const SECRET_PREFIX_RE = /^(?:sk|pk|rk|ghp|gho|ghs|ghu|github_pat|xox[abprs]|eyJ|AKIA|ASIA|glpat|npm_)[A-Za-z0-9_-]*/
const LONG_DIGITS_RE = /\d{8,}/
const LONG_OPAQUE_SEGMENT_RE = /[A-Za-z0-9]{32,}/
const IPV4_LIKE_RE = /\d{1,3}\.\d{1,3}\.\d{1,3}/
const DOMAIN_LIKE_RE = /[A-Za-z0-9-]+\.(?:com|net|org|io|dev|app|local|localhost|internal|test|sh|co|ai)\b/i
const LEADING_REASON_CODE_RE = /^([a-z][a-z0-9]*(?:_[a-z0-9]+)+)(?=$|[\s:;,.(])/

/**
 * Accept only identifier-shaped enum codes; everything else (URLs, paths, emails, IPs, hosts,
 * secret-looking tokens, prose, non-strings) collapses to `redacted` (or `fallback` when absent).
 */
export function sanitizeCode(value, fallback = UNKNOWN) {
  if (value === undefined || value === null || value === '') return fallback
  if (typeof value !== 'string') return REDACTED
  if (!CODE_RE.test(value)) return REDACTED
  if (SECRET_PREFIX_RE.test(value) && /[0-9]/.test(value) && value.length >= 16) return REDACTED
  if (LONG_DIGITS_RE.test(value) || LONG_OPAQUE_SEGMENT_RE.test(value)) return REDACTED
  if (IPV4_LIKE_RE.test(value) || DOMAIN_LIKE_RE.test(value)) return REDACTED
  return value
}

const RUN_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/

/** Run ids are opaque host-minted ids (UUIDs), not codes: shape-check only. */
export function sanitizeRunId(value) {
  if (value === undefined || value === null || value === '') return UNKNOWN
  return typeof value === 'string' && RUN_ID_RE.test(value) ? value : REDACTED
}

/** Leading snake_case code of a free-text reason (`composite_stage_rejected: ...`), never the prose. */
export function leadingReasonCode(reason) {
  if (typeof reason !== 'string') return null
  const m = LEADING_REASON_CODE_RE.exec(reason.trimStart())
  if (!m) return null
  const code = sanitizeCode(m[1], null)
  return code === REDACTED ? null : code
}

// ---------------------------------------------------------------------------------------------
// Event -> attempt projection
// ---------------------------------------------------------------------------------------------

function parseDetail(raw) {
  if (typeof raw !== 'string' || raw.length === 0) return null
  try {
    const v = JSON.parse(raw)
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}

function firstCode(...candidates) {
  for (const c of candidates) {
    if (c === undefined || c === null || c === '') continue
    const s = sanitizeCode(c, null)
    if (s !== null) return s
  }
  return UNKNOWN
}

function verifyAttempt(tool, d) {
  const confirmed = tool === 'verify_chain' ? (d.verified === true || d.outcome === 'confirmed') : d.confirmed === true
  if (confirmed) return { tool, outcome: 'confirmed' }
  // Scorecard parity: a composite stage wins over the outer failedStage.
  const failedStage = firstCode(d.compositeFailedStage, d.failedStage)
  const reasonCode = firstCode(d.errorCode, leadingReasonCode(d.reason), d.rejectedBy)
  const oracle = firstCode(d.oracleId, d.oracle, d.vulnClass, d.invariant)
  return { tool, outcome: 'rejected', reasonCode, failedStage, oracle, rejectedBy: firstCode(d.rejectedBy) }
}

function worldBuilderAttempt(d) {
  const fault = d.flashSeederFault ?? null
  const stage = d.skippedReason !== undefined ? 'world_skipped'
    : d.stopReason !== undefined ? 'world_stopped'
    : fault !== null ? 'flash_seeder_fault'
    : Number(d.unsynthesizable) > 0 ? 'world_unsynthesizable'
    : Number(d.personas) === 0 ? 'world_no_personas'
    : null
  if (stage === null) return { tool: 'world_builder', outcome: 'ok' }
  const reasonCode = stage === 'world_unsynthesizable' ? 'unsynthesizable_nodes'
    : stage === 'world_no_personas' ? 'no_personas_materialized'
    : firstCode(d.skippedReason, d.stopReason, fault)
  return { tool: 'world_builder', outcome: 'rejected', reasonCode, failedStage: stage, oracle: 'world_builder', rejectedBy: firstCode(d.flashSeederStatus, 'world_builder') }
}

/** Project one events row ({kind, detail}) into a secret-free attempt, or null when irrelevant. */
export function projectEvent(kind, rawDetail) {
  const d = parseDetail(rawDetail)
  if (d === null) return { tool: toolOfKind(kind), outcome: 'malformed' }
  if (kind === VERIFY_RESULT_KIND) return verifyAttempt('verify_chain', d)
  if (kind === SUBMIT_VERIFY_SCRIPT_KIND) return verifyAttempt('submit_verify_script', d)
  if (isWorldBuilderKind(kind)) return worldBuilderAttempt(d)
  return null
}

function isWorldBuilderKind(kind) {
  return kind === WORLD_BUILDER_KIND || kind.endsWith(`.${WORLD_BUILDER_KIND}`)
}

function toolOfKind(kind) {
  if (kind === VERIFY_RESULT_KIND) return 'verify_chain'
  if (kind === SUBMIT_VERIFY_SCRIPT_KIND) return 'submit_verify_script'
  return 'world_builder'
}

// ---------------------------------------------------------------------------------------------
// Clustering
// ---------------------------------------------------------------------------------------------

export function clusterKey(a) {
  return `${a.reasonCode}|${a.failedStage}|${a.oracle}`
}

function emptyToolTotals() {
  return { events: 0, confirmed: 0, rejected: 0, ok: 0, malformed: 0 }
}

/**
 * Cluster projected rows. `rows`: iterable of `{ db, eventId, runId, kind, detail }`.
 * Pure (no I/O); deterministic ranking: count desc, distinct runs desc, key asc.
 */
export function clusterRows(rows) {
  const byTool = {}
  const clusters = new Map()
  let rejected = 0
  for (const row of rows) {
    const a = projectEvent(row.kind, row.detail)
    if (a === null) continue
    const t = (byTool[a.tool] ??= emptyToolTotals())
    t.events++
    t[a.outcome]++
    if (a.outcome !== 'rejected') continue
    rejected++
    const key = clusterKey(a)
    let c = clusters.get(key)
    if (!c) {
      c = { key, reasonCode: a.reasonCode, failedStage: a.failedStage, oracle: a.oracle, count: 0, tools: new Map(), rejectedBy: new Map(), runs: new Set(), dbs: new Set(), samples: [] }
      clusters.set(key, c)
    }
    c.count++
    c.tools.set(a.tool, (c.tools.get(a.tool) ?? 0) + 1)
    c.rejectedBy.set(a.rejectedBy, (c.rejectedBy.get(a.rejectedBy) ?? 0) + 1)
    const runId = sanitizeRunId(row.runId)
    c.runs.add(`${row.db}:${runId}`)
    c.dbs.add(row.db)
    if (c.samples.length < SAMPLE_EVENTS_PER_CLUSTER) c.samples.push({ db: row.db, eventId: Number(row.eventId), runId })
  }
  const ranked = [...clusters.values()]
    .sort((x, y) => y.count - x.count || y.runs.size - x.runs.size || (x.key < y.key ? -1 : x.key > y.key ? 1 : 0))
    .map((c, i) => ({
      rank: i + 1,
      key: c.key,
      reasonCode: c.reasonCode,
      failedStage: c.failedStage,
      oracle: c.oracle,
      count: c.count,
      share: rejected === 0 ? 0 : Math.round((c.count / rejected) * 10_000) / 10_000,
      runs: c.runs.size,
      dbs: [...c.dbs].sort((a, b) => a - b),
      tools: Object.fromEntries([...c.tools].sort(([a], [b]) => (a < b ? -1 : 1))),
      rejectedBy: Object.fromEntries([...c.rejectedBy].sort(([a], [b]) => (a < b ? -1 : 1))),
      sampleEvents: c.samples,
    }))
  const totals = { events: 0, confirmed: 0, rejected, ok: 0, malformed: 0 }
  for (const t of Object.values(byTool)) {
    totals.events += t.events
    totals.confirmed += t.confirmed
    totals.ok += t.ok
    totals.malformed += t.malformed
  }
  return { totals, byTool: Object.fromEntries(Object.entries(byTool).sort(([a], [b]) => (a < b ? -1 : 1))), clusters: ranked }
}

// ---------------------------------------------------------------------------------------------
// SQLite reading (read-only, events table only, never `message`)
// ---------------------------------------------------------------------------------------------

const EVENTS_SQL = `SELECT id, run_id, kind, detail FROM events
  WHERE kind IN (?, ?, ?) OR kind LIKE ?
  ORDER BY id LIMIT ?`

async function openReadOnly(path) {
  const { DatabaseSync } = await import('node:sqlite')
  return new DatabaseSync(path, { readOnly: true })
}

/** Read the relevant events of one DB as row objects (1-based `db` index). */
export async function readEventRows(path, dbIndex, maxEvents = MAX_EVENTS_PER_DB) {
  if (!existsSync(path)) throw new Error(`sqlite_not_found: db#${dbIndex}`)
  const db = await openReadOnly(path)
  try {
    const hasEvents = db.prepare(`SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'events'`).get()
    if (!hasEvents) throw new Error(`events_table_missing: db#${dbIndex}`)
    const rows = db.prepare(EVENTS_SQL).all(VERIFY_RESULT_KIND, SUBMIT_VERIFY_SCRIPT_KIND, WORLD_BUILDER_KIND, `%.${WORLD_BUILDER_KIND}`, maxEvents + 1)
    const truncated = rows.length > maxEvents
    const kept = truncated ? rows.slice(0, maxEvents) : rows
    return {
      truncated,
      rows: kept.map(r => ({ db: dbIndex, eventId: r.id, runId: r.run_id, kind: r.kind, detail: r.detail })),
    }
  } finally {
    db.close()
  }
}

// ---------------------------------------------------------------------------------------------
// Ticket stubs + orchestration plan
// ---------------------------------------------------------------------------------------------

function slug(s) {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40).replace(/-+$/g, '') || 'x'
}

export function priorityOf(share, rank) {
  if (rank === 1 || share >= 0.25) return 'P0'
  if (share >= 0.1) return 'P1'
  return 'P2'
}

export function liftCommands(opts) {
  const target = opts.target ?? '<target-app>'
  const cassettes = opts.cassettes ?? '<cassette-dir>'
  const baseline = opts.baseline ?? '<baseline-scorecard.json>'
  return {
    record: `kovo-bench run --suite mechanism-kit --target ${target} --mode agentic --profile-filter OpenRouter --record-cassettes ${cassettes} --out ${baseline}`,
    playback: `kovo-bench run --suite mechanism-kit --target ${target} --mode agentic --playback-cassettes ${cassettes} --out <candidate-scorecard.json>`,
    verifyLift: `node scripts/recall-factory.mjs verify-lift --baseline ${baseline} --candidate <candidate-scorecard.json>`,
  }
}

/** Ready-to-queue swarm-scheduler ticket stubs for the top-ranked failure classes. */
export function buildTicketStubs(clusters, opts = {}) {
  const top = opts.top ?? DEFAULT_TOP
  const minCount = opts.minCount ?? DEFAULT_MIN_COUNT
  const cmds = liftCommands(opts)
  return clusters
    .filter(c => c.count >= minCount)
    .slice(0, top)
    .map(c => {
      const hash = createHash('sha256').update(c.key).digest('hex').slice(0, 8)
      const name = slug(`${c.reasonCode}-${c.failedStage}`)
      const id = `recall-${name}-${hash}`
      const tools = Object.keys(c.tools).join(', ')
      return {
        schema: TICKET_SCHEMA,
        id,
        stream: id,
        branch: `agents/${id}`,
        priority: priorityOf(c.share, c.rank),
        tier: 'standard',
        mode: 'implement',
        title: `Recall: eliminate failure class ${c.reasonCode} @ ${c.failedStage} (${c.oracle})`,
        lease: [],
        failureClass: { reasonCode: c.reasonCode, failedStage: c.failedStage, oracle: c.oracle, count: c.count, share: c.share, runs: c.runs, tools: c.tools, rejectedBy: c.rejectedBy, sampleEvents: c.sampleEvents },
        brief: [
          `Root-cause failure class #${c.rank}: reasonCode=${c.reasonCode} failedStage=${c.failedStage} oracle=${c.oracle} (${c.count} rejected attempts, share ${(c.share * 100).toFixed(1)}%, ${c.runs} run(s); tools: ${tools}).`,
          'Start from the exact failing attempts (sampleEvents: db index + events.id) via a structured node -e query over kovo.sqlite events.detail; never load raw bodies, logs, or event messages.',
          'Classify and fix the MECHANISM behind this class in src/server/ (shared primitive / host-side capability), not a per-app point patch; do not touch harness-only recall scripts.',
          'Add a fast (<5s) class-level guard with a vulnerable case and a clean-twin (0 FP) case.',
          'Prove lift at $0 via cassette playback, then gate with verify-lift (candidate fp == 0, twinFp == 0, confirmed >= baseline).',
        ].join('\n'),
        acceptance: { gate: 'verify-lift', requires: { fp: 0, twinFp: 0, confirmed: '>= baseline.confirmed' }, commands: [cmds.playback, cmds.verifyLift] },
      }
    })
}

export function orchestrationPlan(report, opts) {
  const cmds = liftCommands(opts)
  return [
    { step: 1, action: 'cluster', detail: `read-only forensics over ${report.sources.length} kovo.sqlite db(s); ${report.totals.rejected} rejected attempts in ${report.clusters.length} failure class(es)` },
    { step: 2, action: 'queue_tickets', detail: `${report.tickets.length} ticket stub(s) -> swarm-scheduler`, tickets: report.tickets.map(t => ({ id: t.id, priority: t.priority })) },
    { step: 3, action: 'record_cassettes', command: cmds.record, detail: 'live diagnostic baseline (only when no cassettes exist yet)' },
    { step: 4, action: 'playback_candidate', command: cmds.playback, detail: '$0-LLM cassette playback on the fixed tree' },
    { step: 5, action: 'verify_lift', command: cmds.verifyLift, detail: 'fail-closed: fp == 0, twinFp == 0, confirmed >= baseline' },
  ]
}

/** Full cluster pipeline over DB paths -> report object (no file writes). */
export async function clusterDatabases(paths, opts = {}) {
  const sources = []
  const allRows = []
  for (let i = 0; i < paths.length; i++) {
    const { rows, truncated } = await readEventRows(resolve(paths[i]), i + 1, opts.maxEvents ?? MAX_EVENTS_PER_DB)
    sources.push({ db: i + 1, file: sanitizeCode(basename(paths[i]), REDACTED), relevantEvents: rows.length, truncated })
    for (const r of rows) allRows.push(r)
  }
  const { totals, byTool, clusters } = clusterRows(allRows)
  const report = { schema: FORENSICS_SCHEMA, sources, totals, byTool, clusters, tickets: [] }
  report.tickets = buildTicketStubs(clusters, opts)
  return report
}

// ---------------------------------------------------------------------------------------------
// verify-lift
// ---------------------------------------------------------------------------------------------

function scorecardField(card, field) {
  for (const scope of [card, card?.totals, card?.scorecard]) {
    if (scope && typeof scope === 'object' && Object.hasOwn(scope, field)) return scope[field]
  }
  return undefined
}

function readCount(card, field, side, failures) {
  const v = scorecardField(card, field)
  if (!Number.isSafeInteger(v) || v < 0) {
    failures.push(`${side}_${field}_${v === undefined ? 'missing' : 'invalid'}`)
    return null
  }
  return v
}

/**
 * Pure fail-closed lift evaluation. Returns `{ pass, verdict, failures, baseline, candidate, delta }`.
 * Any missing/invalid field is a failure (never a silent pass).
 */
export function evaluateLift(baselineCard, candidateCard, opts = {}) {
  const failures = []
  const base = { confirmed: readCount(baselineCard, 'confirmed', 'baseline', failures) }
  const cand = {
    confirmed: readCount(candidateCard, 'confirmed', 'candidate', failures),
    fp: readCount(candidateCard, 'fp', 'candidate', failures),
    twinFp: readCount(candidateCard, 'twinFp', 'candidate', failures),
  }
  if (cand.fp !== null && cand.fp !== 0) failures.push('candidate_fp_nonzero')
  if (cand.twinFp !== null && cand.twinFp !== 0) failures.push('candidate_twin_fp_nonzero')
  const delta = base.confirmed !== null && cand.confirmed !== null ? cand.confirmed - base.confirmed : null
  if (delta !== null && delta < 0) failures.push('tp_regression')
  if (delta === 0 && opts.requireLift) failures.push('no_tp_lift')
  const pass = failures.length === 0
  const verdict = !pass ? 'fail' : delta > 0 ? 'lift' : 'no_regression'
  return { pass, verdict, failures, baseline: base, candidate: cand, delta }
}

function loadScorecard(path, side) {
  try {
    return { card: JSON.parse(readFileSync(path, 'utf8')) }
  } catch (err) {
    const code = err && typeof err === 'object' && 'code' in err && err.code === 'ENOENT' ? 'not_found' : err instanceof SyntaxError ? 'malformed_json' : 'unreadable'
    return { error: `${side}_scorecard_${code}` }
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

function writeJson(path, value) {
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`)
}

async function runCluster(opts, io) {
  let report
  try {
    report = await clusterDatabases(opts.sqlite, opts)
  } catch (err) {
    const code = err instanceof Error ? err.message.split(':')[0] : 'cluster_failed'
    io.stdout.write(`${JSON.stringify({ schema: FORENSICS_SCHEMA, error: sanitizeCode(code, 'cluster_failed') })}\n`)
    io.stderr.write(`recall-factory: cluster failed (${err instanceof Error ? err.message : 'unknown'})\n`)
    return GATE_FAIL_EXIT_CODE
  }
  if (opts.dryRun) {
    const plan = orchestrationPlan(report, opts)
    io.stdout.write(`${JSON.stringify({ dryRun: true, wouldWrite: [opts.out, opts.ticketsOut].filter(Boolean), plan, report }, null, 2)}\n`)
    io.stderr.write(`recall-factory: dry-run, ${report.clusters.length} class(es), ${report.tickets.length} ticket(s), no files written\n`)
    return 0
  }
  if (opts.out) writeJson(opts.out, report)
  if (opts.ticketsOut) writeJson(opts.ticketsOut, report.tickets)
  io.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  const top = report.clusters[0]
  io.stderr.write(`recall-factory: ${report.totals.rejected} rejected / ${report.totals.confirmed} confirmed; ${report.clusters.length} class(es)${top ? `; top=${top.key} x${top.count}` : ''}\n`)
  return 0
}

function runVerifyLift(opts, io) {
  const b = loadScorecard(opts.baseline, 'baseline')
  const c = loadScorecard(opts.candidate, 'candidate')
  const loadFailures = [b.error, c.error].filter(Boolean)
  const result = loadFailures.length
    ? { pass: false, verdict: 'fail', failures: loadFailures, baseline: null, candidate: null, delta: null }
    : evaluateLift(b.card, c.card, { requireLift: opts.requireLift })
  if (opts.dryRun) {
    io.stdout.write(`${JSON.stringify({ schema: LIFT_SCHEMA, dryRun: true, gate: 'dry_run', wouldPass: result.pass, ...result }, null, 2)}\n`)
    io.stderr.write(`recall-factory: verify-lift dry-run (wouldPass=${result.pass}); not gating\n`)
    return 0
  }
  io.stdout.write(`${JSON.stringify({ schema: LIFT_SCHEMA, gate: result.pass ? 'pass' : 'fail', ...result }, null, 2)}\n`)
  io.stderr.write(`recall-factory: verify-lift ${result.pass ? 'PASS' : 'FAIL'} (${result.verdict}${result.failures.length ? `: ${result.failures.join(', ')}` : ''})\n`)
  return result.pass ? 0 : GATE_FAIL_EXIT_CODE
}

export async function main(argv, io = { stdout: process.stdout, stderr: process.stderr }) {
  let opts
  try {
    opts = parseArgs(argv)
  } catch (err) {
    if (!(err instanceof RecallFactoryUsageError)) throw err
    io.stderr.write(`recall-factory: ${err.message}\n${USAGE}\n`)
    return USAGE_EXIT_CODE
  }
  if (opts.help) {
    io.stdout.write(`${USAGE}\n`)
    return 0
  }
  return opts.command === 'cluster' ? runCluster(opts, io) : runVerifyLift(opts, io)
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = await main(process.argv.slice(2))
}

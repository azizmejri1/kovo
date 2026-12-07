/**
 * Shared read-only `node:sqlite` funnel-ledger reader for `kovo.sqlite` and its sibling
 * `agent-sessions/*.sqlite` durable transcripts (consumed by `scripts/recall-death-map.mjs`).
 *
 * Secret-free contract: only counts and sanitized codes leave this module. It never selects
 * request/response bodies, headers, cookies, paths, event `message` text, or transcript content;
 * every emitted string is a code (`[A-Za-z0-9_.:-]`, <= 64 chars) or `redacted`. Every table read
 * is schema-probed first, so older / partial data dirs degrade to `null` instead of throwing.
 */
import { existsSync, readdirSync } from 'node:fs'
import { join } from 'node:path'

const REDACTED = 'redacted'
const SESSIONS_DIR = 'agent-sessions'

const CODE_RE = /^[A-Za-z0-9_.:-]{1,64}$/
const SECRETISH_RE =
  /(?:bearer|token|secret|password|passwd|cookie|session=|api[_-]?key|eyJ[A-Za-z0-9])/i

/** A stable code or `redacted`: never a URL, path, header value, or free text. */
export function sanitizeCode(value) {
  if (value === undefined || value === null) return null
  const s = String(value).trim()
  if (!CODE_RE.test(s) || SECRETISH_RE.test(s)) return REDACTED
  return s
}

/** Target labels come from directory names; keep them code-shaped too. */
export function sanitizeLabel(value) {
  const s = String(value)
    .replace(/[^A-Za-z0-9_.:-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64)
  return s && !SECRETISH_RE.test(s) ? s : REDACTED
}

/** Leading machine code of a free-text reason (`missing_x: details` -> `missing_x`). */
function leadingCode(reason) {
  if (typeof reason !== 'string') return null
  const m = /^([a-z][a-z0-9_.-]{2,63})(?=$|[:\s(])/.exec(reason.trim())
  return m ? m[1] : null
}

const num = v => (typeof v === 'number' && Number.isFinite(v) ? v : null)

function parseJsonObject(raw) {
  if (typeof raw !== 'string' || raw.length === 0) return null
  try {
    const v = JSON.parse(raw)
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
}

function bump(map, key, by = 1) {
  if (key === null || key === undefined) return
  map.set(key, (map.get(key) ?? 0) + by)
}

function maxOf(...values) {
  const nums = values.filter(v => v !== null)
  return nums.length ? Math.max(...nums) : null
}

async function openReadOnly(path) {
  const { DatabaseSync } = await import('node:sqlite')
  return new DatabaseSync(path, { readOnly: true })
}

/** Column set of `table`, or `null` when the table is absent (older schema). */
function tableColumns(db, table) {
  const exists = db
    .prepare(`SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = ?`)
    .get(table)
  if (!exists) return null
  return new Set(
    db
      .prepare(`PRAGMA table_info(${table})`)
      .all()
      .map(c => c.name),
  )
}

const countRows = (db, table) =>
  tableColumns(db, table) ? db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n : null

/** Only `kind` + `detail` are read; `message` is never selected. */
const EVENT_KINDS_SQL = `SELECT kind, detail FROM events
  WHERE kind IN ('session.static_surface.built', 'phase0.completed', 'autorize.ledger.tenant_headers_hydrated',
    'v9.option7.verify_result')
    OR kind LIKE 'autorize.harvest.%'
    OR (json_valid(detail) AND (json_extract(detail, '$.tool') IS NOT NULL
      OR json_extract(detail, '$.toolName') IS NOT NULL))`

function readEvents(db, acc) {
  const cols = tableColumns(db, 'events')
  if (!cols || !cols.has('kind') || !cols.has('detail')) return
  for (const row of db.prepare(EVENT_KINDS_SQL).iterate()) {
    const d = parseJsonObject(row.detail) ?? {}
    const kind = row.kind
    if (kind === 'session.static_surface.built') {
      acc.paired = maxOf(acc.paired, num(d.serverActionsPaired))
      acc.sourceOnly = maxOf(acc.sourceOnly, num(d.serverActionsSourceOnly))
      const th = num(d.tenantHeaders) ?? num(d.tenantHeadersObserved) ?? num(d.tenantHeaderHints)
      acc.tenantHeaders = maxOf(acc.tenantHeaders, th)
    } else if (kind === 'autorize.ledger.tenant_headers_hydrated') {
      acc.tenantHeaders = maxOf(
        acc.tenantHeaders,
        num(d.observed) ?? num(d.count) ?? num(d.added) ?? num(d.hydrated),
      )
    } else if (kind === 'phase0.completed') {
      acc.harvestEvent = maxOf(
        acc.harvestEvent,
        num(d.harvested2xxOps) ?? num(d.ops2xx) ?? num(d.harvested),
      )
    } else if (kind.startsWith('autorize.harvest.')) {
      if (/2xx|harvested|ops/.test(kind))
        acc.harvestEvent = maxOf(acc.harvestEvent, num(d.count) ?? num(d.value) ?? num(d.n))
    }
    if (
      kind === 'v9.option7.verify_result' &&
      d.confirmed !== true &&
      d.verified !== true &&
      d.outcome !== 'confirmed'
    ) {
      const code = sanitizeCode(
        d.errorCode ?? leadingCode(d.reason) ?? d.rejectedBy ?? d.failedStage ?? 'unknown',
      )
      bump(acc.rejections, code)
    }
    const tool = d.tool ?? d.toolName
    if (typeof tool === 'string') bump(acc.tools, sanitizeCode(tool))
  }
}

function readFindings(db) {
  const cols = tableColumns(db, 'findings')
  if (!cols) return 0
  if (cols.has('status'))
    return db.prepare(`SELECT COUNT(*) AS n FROM findings WHERE status = 'confirmed'`).get().n
  if (cols.has('finding'))
    return db
      .prepare(
        `SELECT COUNT(*) AS n FROM findings WHERE json_extract(finding, '$.status') = 'confirmed'`,
      )
      .get().n
  return 0
}

/** Counts only: `path_and_query` is aggregated inside SQLite and never returned. */
function readExchanges(db) {
  for (const table of ['broker_exchanges', 'http_exchanges']) {
    const cols = tableColumns(db, table)
    if (!cols || !cols.has('status')) continue
    const total = db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n
    const ok = db
      .prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE status BETWEEN 200 AND 299`)
      .get().n
    const pathCol = cols.has('path_and_query') ? 'path_and_query' : cols.has('path') ? 'path' : null
    const ops =
      cols.has('method') && pathCol
        ? db
            .prepare(
              `SELECT COUNT(DISTINCT method || ' ' || ${pathCol}) AS n FROM ${table} WHERE status BETWEEN 200 AND 299`,
            )
            .get().n
        : ok
    return { total, ok, ops }
  }
  return null
}

function readTurns(db) {
  for (const table of ['assignments', 'runs']) {
    const cols = tableColumns(db, table)
    if (cols?.has('turns_used')) {
      const n = db.prepare(`SELECT COALESCE(SUM(turns_used), 0) AS n FROM ${table}`).get().n
      if (n > 0) return n
    }
  }
  return null
}

/**
 * Kernel-input snapshots + verification-lead rejections. Always merged into `rejections`
 * (never skipped when `events` already carried verify rejections: each table is its own stage).
 */
function readStageRejections(db, rejections) {
  const kis = tableColumns(db, 'kernel_input_snapshots')
  if (kis?.has('reason_code') && kis.has('outcome')) {
    const rows = db
      .prepare(`SELECT reason_code AS code, COUNT(*) AS n FROM kernel_input_snapshots
      WHERE outcome <> 'confirmed' AND reason_code IS NOT NULL GROUP BY reason_code`)
      .all()
    for (const r of rows) bump(rejections, sanitizeCode(r.code), r.n)
  }
  const leads = tableColumns(db, 'verification_leads')
  if (leads?.has('reject_code')) {
    const rows = db
      .prepare(`SELECT reject_code AS code, COUNT(*) AS n FROM verification_leads
      WHERE reject_code IS NOT NULL GROUP BY reject_code`)
      .all()
    for (const r of rows) bump(rejections, sanitizeCode(r.code), r.n)
  }
}

/**
 * Durable transcript turns from `<dataDir>/agent-sessions/*.sqlite` (`entries.record` JSON):
 * counts assistant messages only; transcript text is parsed in-process and never returned.
 */
export async function readAgentSessions(dataDir) {
  const dir = join(dataDir, SESSIONS_DIR)
  if (!existsSync(dir)) return { sessions: 0, turns: 0 }
  let sessions = 0
  let turns = 0
  for (const name of readdirSync(dir).sort()) {
    if (!name.endsWith('.sqlite')) continue
    const db = await openReadOnly(join(dir, name))
    try {
      const cols = tableColumns(db, 'entries')
      if (!cols?.has('record')) continue
      sessions += 1
      for (const row of db.prepare('SELECT record FROM entries').iterate()) {
        const models = parseJsonObject(row.record)?.model
        if (Array.isArray(models)) turns += models.filter(m => m?.role === 'assistant').length
      }
    } finally {
      db.close()
    }
  }
  return { sessions, turns }
}

/** One `kovo.sqlite` -> secret-free funnel counters (see module doc for the output contract). */
export async function readFunnel(path) {
  const db = await openReadOnly(path)
  try {
    const acc = {
      paired: null,
      sourceOnly: null,
      tenantHeaders: null,
      harvestEvent: null,
      rejections: new Map(),
      tools: new Map(),
    }
    const confirmed = readFindings(db)
    readEvents(db, acc)
    readStageRejections(db, acc.rejections)
    return {
      ...acc,
      confirmed,
      exchanges: readExchanges(db),
      turns: readTurns(db),
      stageRows: {
        endpoints: countRows(db, 'endpoints'),
        staticSurfaceRows: countRows(db, 'static_surface_rows'),
        swarmUnits: countRows(db, 'swarm_unit_ledger'),
        verificationLeads: countRows(db, 'verification_leads'),
        kernelInputSnapshots: countRows(db, 'kernel_input_snapshots'),
      },
    }
  } finally {
    db.close()
  }
}

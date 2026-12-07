#!/usr/bin/env node
/**
 * Recall Death-Map (`$0` LLM, defensive QA recall-funnel extractor for Council briefs).
 *
 *   node scripts/recall-death-map.mjs --runs-dir <dir> [--sqlite <name>=<path>]... [--ub-json <path>]
 *        [--json | --markdown]
 *
 * Opens every `kovo.sqlite` READ-ONLY (node:sqlite) and projects ONLY structured, secret-free funnel
 * counters per target: confirmed findings, harvested 2xx operations, paired vs source-only server
 * actions, observed tenant headers, agentic 2xx rate, turn spend by tool, and the top rejection reason
 * codes. It never selects request/response bodies, headers, cookies, paths, or event `message` text;
 * every emitted string is a sanitized code (`[A-Za-z0-9_.:-]`, <= 64 chars) or `redacted`.
 *
 * Objective Recall-Council triggers (see `.agents/skills/council-plan/SKILL.md`):
 *   FUNNEL_CLIFF      confirmed === 0 AND (agentic2xxRate < 0.25 OR pairedActionRatio < 0.5 OR any
 *                     single rejection reason count >= 10)
 *   LOW_CONVERSION    ubCeiling > confirmed (needs --ub-json from scripts/oracle-upper-bound.ts)
 *   RANKED_BOTTLENECK the #1 highest-leverage funnel cliff across all scanned targets
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { basename, dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'

export const SCHEMA = 'kovo.recall-death-map/v1'
export const SQLITE_NAME = 'kovo.sqlite'
export const LOW_2XX_RATE = 0.25
export const LOW_PAIRED_RATIO = 0.5
export const REJECTION_CLIFF_COUNT = 10
export const TOP_N = 3
export const MAX_MARKDOWN_LINES = 45
/** Finite directory-walk ceilings (OOM guard); hitting one is reported as `truncated`, never silent. */
export const MAX_WALK_DEPTH = 12
export const MAX_DBS = 1000
export const REDACTED = 'redacted'

export const USAGE = `Usage:
  node scripts/recall-death-map.mjs --runs-dir <dir> [--sqlite <name>=<path>]... [--ub-json <path>]
       [--json | --markdown]`

class UsageError extends Error {}

// ---------------------------------------------------------------------------------------------
// Sanitizers (secret-free output contract)
// ---------------------------------------------------------------------------------------------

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
function sanitizeLabel(value) {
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

function num(v) {
  return typeof v === 'number' && Number.isFinite(v) ? v : null
}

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

// ---------------------------------------------------------------------------------------------
// SQLite extraction (read-only, defensive against older/missing schemas)
// ---------------------------------------------------------------------------------------------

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

function bump(map, key, by = 1) {
  if (key === null || key === undefined) return
  map.set(key, (map.get(key) ?? 0) + by)
}

function topEntries(map, keyName, n = TOP_N) {
  return [...map.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .slice(0, n)
    .map(([k, count]) => ({ [keyName]: k, count }))
}

function maxOf(...values) {
  const nums = values.filter(v => v !== null)
  return nums.length ? Math.max(...nums) : null
}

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
    const d = parseDetail(row.detail) ?? {}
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

function readSecondaryRejections(db, rejections) {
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

async function openReadOnly(path) {
  const { DatabaseSync } = await import('node:sqlite')
  return new DatabaseSync(path, { readOnly: true })
}

/** Extract one target's secret-free funnel metrics from its kovo.sqlite. */
export async function extractTarget(target, path) {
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
    if (acc.rejections.size === 0) readSecondaryRejections(db, acc.rejections)
    const ex = readExchanges(db)
    const turns = readTurns(db)
    const toolCalls = [...acc.tools.values()].reduce((a, b) => a + b, 0)
    const actions = (acc.paired ?? 0) + (acc.sourceOnly ?? 0)
    return {
      target: sanitizeLabel(target),
      confirmed,
      harvested2xxOps: ex?.ops ?? acc.harvestEvent ?? 0,
      pairedActions: acc.paired,
      sourceOnlyActions: acc.sourceOnly,
      pairedActionRatio: actions > 0 ? round3((acc.paired ?? 0) / actions) : null,
      tenantHeadersObserved: acc.tenantHeaders,
      http2xx: ex?.ok ?? null,
      httpTotal: ex?.total ?? null,
      agentic2xxRate: ex && ex.total > 0 ? round3(ex.ok / ex.total) : null,
      turnsTotal: turns ?? (toolCalls > 0 ? toolCalls : 0),
      turnSpendByTool: topEntries(acc.tools, 'tool'),
      top3Rejections: topEntries(acc.rejections, 'reasonCode'),
      ubCeiling: null,
    }
  } finally {
    db.close()
  }
}

function round3(x) {
  return Math.round(x * 1000) / 1000
}

// ---------------------------------------------------------------------------------------------
// Upper-bound merge + triggers
// ---------------------------------------------------------------------------------------------

/** `oracle-upper-bound.ts` scorecard -> { app: confirmable-vuln-case count }. */
export function ubCeilingsByApp(scorecard) {
  const out = new Map()
  const cases = Array.isArray(scorecard?.cases) ? scorecard.cases : []
  for (const c of cases) {
    if (!c || typeof c.app !== 'string') continue
    const app = c.app.toLowerCase()
    if (!out.has(app)) out.set(app, 0)
    if (c.expectedConfirmed === true && c.confirmed === true && c.outcome !== 'skipped')
      out.set(app, out.get(app) + 1)
  }
  return out
}

function matchUb(target, ub) {
  const t = target.toLowerCase()
  if (ub.has(t)) return ub.get(t)
  const hits = [...ub.keys()].filter(app => t.includes(app)).sort((a, b) => b.length - a.length)
  return hits.length ? ub.get(hits[0]) : null
}

/** Per-target trigger evaluation; `cliffScore` (0..3) ranks leverage across targets. */
export function evaluateTriggers(m) {
  const reasons = []
  let cliffScore = 0
  if (m.confirmed === 0) {
    if (m.agentic2xxRate !== null && m.agentic2xxRate < LOW_2XX_RATE) {
      reasons.push('low_2xx_rate')
      cliffScore += (LOW_2XX_RATE - m.agentic2xxRate) / LOW_2XX_RATE
    }
    if (m.pairedActionRatio !== null && m.pairedActionRatio < LOW_PAIRED_RATIO) {
      reasons.push('low_paired_action_ratio')
      cliffScore += (LOW_PAIRED_RATIO - m.pairedActionRatio) / LOW_PAIRED_RATIO
    }
    const topRej = m.top3Rejections[0]
    if (topRej && topRej.count >= REJECTION_CLIFF_COUNT) {
      reasons.push(`rejection_wall:${topRej.reasonCode}`)
      cliffScore += Math.min(1, topRej.count / (REJECTION_CLIFF_COUNT * 10))
    }
  }
  const triggers = []
  if (reasons.length) triggers.push('FUNNEL_CLIFF')
  if (m.ubCeiling !== null && m.ubCeiling > m.confirmed) triggers.push('LOW_CONVERSION')
  return { triggers, cliffReasons: reasons, cliffScore: round3(cliffScore) }
}

/** The single highest-leverage cliff: largest cliffScore, then widest UB gap, then most 2xx-starved. */
export function rankBottleneck(targets) {
  const cliffs = targets.filter(t => t.triggers.includes('FUNNEL_CLIFF'))
  if (!cliffs.length) return null
  const gap = t => (t.ubCeiling ?? 0) - t.confirmed
  const sorted = [...cliffs].sort(
    (a, b) =>
      b.cliffScore - a.cliffScore ||
      gap(b) - gap(a) ||
      (a.target < b.target ? -1 : a.target > b.target ? 1 : 0),
  )
  const top = sorted[0]
  return {
    target: top.target,
    cliff: top.cliffReasons[0],
    cliffReasons: top.cliffReasons,
    cliffScore: top.cliffScore,
  }
}

// ---------------------------------------------------------------------------------------------
// Discovery + rendering
// ---------------------------------------------------------------------------------------------

/** Find `kovo.sqlite` files under `root`; the target label is the nearest dir name relative to root. */
export function discoverSqlite(root) {
  const found = []
  let truncated = false
  const walk = (dir, depth) => {
    if (found.length >= MAX_DBS) {
      truncated = true
      return
    }
    let entries
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch (err) {
      if (err && (err.code === 'EACCES' || err.code === 'ENOENT')) return
      throw err
    }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const p = join(dir, e.name)
      if (e.isFile() && e.name === SQLITE_NAME) {
        if (found.length >= MAX_DBS) {
          truncated = true
          return
        }
        const rel = relative(root, dirname(p))
        found.push({
          target: rel
            ? (rel
                .split(/[\\/]/)
                .filter(s => s !== 'data' && s !== 'kovo-data')
                .pop() ?? basename(root))
            : basename(root),
          path: p,
        })
      } else if (
        e.isDirectory() &&
        depth < MAX_WALK_DEPTH &&
        e.name !== 'node_modules' &&
        !e.name.startsWith('.')
      ) {
        walk(p, depth + 1)
      } else if (e.isDirectory() && depth >= MAX_WALK_DEPTH) {
        truncated = true
      }
    }
  }
  walk(root, 0)
  return { found, truncated }
}

const fmt = v => (v === null || v === undefined ? '-' : String(v))

export function renderMarkdown(report) {
  const lines = [
    `### Recall death-map (${report.targets.length} targets, $0 LLM)`,
    '',
    '| target | conf | ub | 2xx ops | 2xx rate | paired/src-only | tenant hdrs | turns | top tools | top rejections | triggers |',
    '|---|---|---|---|---|---|---|---|---|---|---|',
  ]
  for (const t of report.targets) {
    const tools = t.turnSpendByTool.map(x => `${x.tool}:${x.count}`).join(' ') || '-'
    const rej = t.top3Rejections.map(x => `${x.reasonCode}:${x.count}`).join(' ') || '-'
    const rate =
      t.agentic2xxRate === null ? '-' : `${t.agentic2xxRate} (${t.http2xx}/${t.httpTotal})`
    lines.push(
      `| ${t.target} | ${t.confirmed} | ${fmt(t.ubCeiling)} | ${t.harvested2xxOps} | ${rate} | ` +
        `${fmt(t.pairedActions)}/${fmt(t.sourceOnlyActions)} | ${fmt(t.tenantHeadersObserved)} | ${t.turnsTotal} | ` +
        `${tools} | ${rej} | ${t.triggers.join(' ') || '-'} |`,
    )
  }
  lines.push('', '**Triggers**')
  const fired = report.targets.filter(t => t.triggers.length)
  if (!fired.length) lines.push('- none (no FUNNEL_CLIFF / LOW_CONVERSION)')
  for (const t of fired) {
    const parts = []
    if (t.triggers.includes('FUNNEL_CLIFF'))
      parts.push(`FUNNEL_CLIFF [${t.cliffReasons.join(', ')}] score=${t.cliffScore}`)
    if (t.triggers.includes('LOW_CONVERSION'))
      parts.push(`LOW_CONVERSION ub=${t.ubCeiling} > confirmed=${t.confirmed}`)
    lines.push(`- ${t.target}: ${parts.join('; ')}`)
  }
  const b = report.rankedBottleneck
  lines.push(
    b
      ? `- RANKED_BOTTLENECK #1: ${b.target} — ${b.cliff} (score=${b.cliffScore})`
      : '- RANKED_BOTTLENECK: none',
  )
  if (report.truncated) lines.push('- note: discovery truncated (walk depth / DB ceiling hit)')
  if (lines.length > MAX_MARKDOWN_LINES) {
    const keep = lines.slice(0, MAX_MARKDOWN_LINES - 1)
    keep.push(`- … ${lines.length - MAX_MARKDOWN_LINES + 1} more lines omitted (use --json)`)
    return keep.join('\n')
  }
  return lines.join('\n')
}

export async function buildReport({ runsDir, sqlite = [], ubJson } = {}) {
  const inputs = []
  let truncated = false
  if (runsDir) {
    const root = resolve(runsDir)
    if (!existsSync(root) || !statSync(root).isDirectory())
      throw new UsageError(`runs_dir_not_found: ${basename(root)}`)
    const d = discoverSqlite(root)
    inputs.push(...d.found)
    truncated = d.truncated
  }
  for (const spec of sqlite) {
    const eq = spec.indexOf('=')
    if (eq <= 0) throw new UsageError('--sqlite expects <name>=<path>')
    const path = resolve(spec.slice(eq + 1))
    if (!existsSync(path))
      throw new UsageError(`sqlite_not_found: ${sanitizeLabel(spec.slice(0, eq))}`)
    inputs.push({ target: spec.slice(0, eq), path })
  }
  if (!inputs.length)
    throw new UsageError('no kovo.sqlite found (pass --runs-dir <dir> or --sqlite <name>=<path>)')
  const ub = ubJson ? ubCeilingsByApp(JSON.parse(readFileSync(resolve(ubJson), 'utf8'))) : null
  const targets = []
  for (const input of inputs) {
    const m = await extractTarget(input.target, input.path)
    if (ub) m.ubCeiling = matchUb(m.target, ub)
    targets.push({ ...m, ...evaluateTriggers(m) })
  }
  return { schema: SCHEMA, truncated, targets, rankedBottleneck: rankBottleneck(targets) }
}

export async function main(argv = process.argv.slice(2), write = s => process.stdout.write(s)) {
  try {
    const { values } = parseArgs({
      args: argv,
      options: {
        'runs-dir': { type: 'string' },
        sqlite: { type: 'string', multiple: true },
        'ub-json': { type: 'string' },
        json: { type: 'boolean' },
        markdown: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
      strict: true,
    })
    if (values.help) {
      write(`${USAGE}\n`)
      return 0
    }
    if (values.json && values.markdown) throw new UsageError('pass only one of --json / --markdown')
    const report = await buildReport({
      runsDir: values['runs-dir'],
      sqlite: values.sqlite ?? [],
      ubJson: values['ub-json'],
    })
    write(values.json ? `${JSON.stringify(report)}\n` : `${renderMarkdown(report)}\n`)
    return 0
  } catch (error) {
    if (error instanceof UsageError || error?.code === 'ERR_PARSE_ARGS_UNKNOWN_OPTION') {
      process.stderr.write(`recall-death-map: ${error.message}\n${USAGE}\n`)
      return 2
    }
    throw error
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then(code => {
    process.exitCode = code
  })
}

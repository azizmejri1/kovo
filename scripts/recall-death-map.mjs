#!/usr/bin/env node
/**
 * Recall Death-Map (`$0` LLM, defensive QA recall-funnel extractor for Council briefs).
 *
 *   node scripts/recall-death-map.mjs --runs-dir <dir> [--sqlite <name>=<path>]... [--ub-json <path>]
 *        [--ground-truth <ledger.jsonl>] [--corpus-manifest <path>] [--json | --markdown]
 *
 * Opens every `kovo.sqlite` READ-ONLY (node:sqlite) and projects ONLY structured, secret-free funnel
 * counters per target: confirmed findings, harvested 2xx operations, paired vs source-only server
 * actions, observed tenant headers, agentic 2xx rate, turn spend by tool, and the top rejection reason
 * codes. It never selects request/response bodies, headers, cookies, paths, or event `message` text;
 * every emitted string is a sanitized code (`[A-Za-z0-9_.:-]`, <= 64 chars) or `redacted`.
 * All SQLite access goes through the shared read-only `scripts/lib/sqlite-funnel-reader.mjs`; kernel-input
 * snapshot and verification-lead rejections are always merged with `events` verify rejections.
 *
 * Ceilings join by EXACT target label only (no substring guessing): `--ub-json` per-app upper bound and
 * `--ground-truth` `kovo.ground-truth/v2` confirmed records (`scripts/lib/ground-truth-schema.mjs`).
 * `--corpus-manifest` (`scripts/lib/oss-corpus-manifest.mjs`) tags each target's cohort; held-out targets
 * are firewalled (score counters only, never triggers / rejection detail / RANKED_BOTTLENECK).
 *
 * Objective Recall-Council triggers (see `.agents/skills/council-plan/SKILL.md`):
 *   FUNNEL_CLIFF      confirmed === 0 AND (agentic2xxRate < 0.25 OR pairedActionRatio < 0.5 OR any
 *                     single rejection reason count >= 10)
 *   LOW_CONVERSION    max(ubCeiling, groundTruthCeiling) > confirmed (needs --ub-json from
 *                     scripts/oracle-upper-bound.ts and/or --ground-truth)
 *   RANKED_BOTTLENECK the #1 highest-leverage funnel cliff across all scanned targets
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { basename, dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { groundTruthCeilingsByLabel, loadGroundTruthLedger } from './lib/ground-truth-schema.mjs'
import { cohortForLabel, isHeldOut, loadManifest } from './lib/oss-corpus-manifest.mjs'
import { readAgentSessions, readFunnel, sanitizeLabel } from './lib/sqlite-funnel-reader.mjs'

export { sanitizeCode } from './lib/sqlite-funnel-reader.mjs'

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

export const USAGE = `Usage:
  node scripts/recall-death-map.mjs --runs-dir <dir> [--sqlite <name>=<path>]... [--ub-json <path>]
       [--ground-truth <ledger.jsonl>] [--corpus-manifest <path>] [--json | --markdown]`

class UsageError extends Error {}

function topEntries(map, keyName, n = TOP_N) {
  return [...map.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .slice(0, n)
    .map(([k, count]) => ({ [keyName]: k, count }))
}

/** Extract one target's secret-free funnel metrics from its kovo.sqlite (+ sibling transcripts). */
export async function extractTarget(target, path) {
  const f = await readFunnel(path)
  const transcripts = await readAgentSessions(dirname(path))
  const ex = f.exchanges
  const toolCalls = [...f.tools.values()].reduce((a, b) => a + b, 0)
  const actions = (f.paired ?? 0) + (f.sourceOnly ?? 0)
  return {
    target: sanitizeLabel(target),
    confirmed: f.confirmed,
    harvested2xxOps: ex?.ops ?? f.harvestEvent ?? 0,
    pairedActions: f.paired,
    sourceOnlyActions: f.sourceOnly,
    pairedActionRatio: actions > 0 ? round3((f.paired ?? 0) / actions) : null,
    tenantHeadersObserved: f.tenantHeaders,
    http2xx: ex?.ok ?? null,
    httpTotal: ex?.total ?? null,
    agentic2xxRate: ex && ex.total > 0 ? round3(ex.ok / ex.total) : null,
    turnsTotal: f.turns ?? (toolCalls > 0 ? toolCalls : 0),
    durableTranscriptTurns: transcripts.turns,
    transcriptSessions: transcripts.sessions,
    stageRows: f.stageRows,
    turnSpendByTool: topEntries(f.tools, 'tool'),
    top3Rejections: topEntries(f.rejections, 'reasonCode'),
    ubCeiling: null,
    groundTruthCeiling: null,
    cohort: null,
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

/** Exact label join (no substring matching): a target is either the ledger key or unmatched. */
const exactJoin = (target, map) => map?.get(target.toLowerCase()) ?? null

/** Recall ceiling: the larger of the oracle upper bound and the ground-truth v2 confirmed count. */
const ceilingOf = m =>
  m.ubCeiling === null && m.groundTruthCeiling === null
    ? null
    : Math.max(m.ubCeiling ?? 0, m.groundTruthCeiling ?? 0)

/**
 * Cohort firewall: held-out targets keep their score counters but never feed Council tuning
 * (no triggers, cliff reasons, rejection or tool detail, and no RANKED_BOTTLENECK candidacy).
 */
function firewallHeldOut(t) {
  if (!isHeldOut(t.cohort)) return t
  const withheld = { turnSpendByTool: [], top3Rejections: [], triggers: [], cliffReasons: [] }
  return { ...t, ...withheld, cliffScore: 0, firewalled: true }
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
  const ceiling = ceilingOf(m)
  if (ceiling !== null && ceiling > m.confirmed) triggers.push('LOW_CONVERSION')
  return { triggers, cliffReasons: reasons, cliffScore: round3(cliffScore) }
}

/** The single highest-leverage cliff: largest cliffScore, then widest UB gap, then most 2xx-starved. */
export function rankBottleneck(targets) {
  const cliffs = targets.filter(t => t.triggers.includes('FUNNEL_CLIFF'))
  if (!cliffs.length) return null
  const gap = t => (ceilingOf(t) ?? 0) - t.confirmed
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
const gtCell = t => (t.groundTruthCeiling === null ? '' : ` gt:${t.groundTruthCeiling}`)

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
      `| ${t.target} | ${t.confirmed} | ${fmt(t.ubCeiling)}${gtCell(t)} | ${t.harvested2xxOps} | ${rate} | ` +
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
      parts.push(`LOW_CONVERSION ub=${ceilingOf(t)} > confirmed=${t.confirmed}`)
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

/** Strict v2 ledger load: any invalid line (incl. static-only records) fails the whole report. */
function loadGroundTruthCeilings(path) {
  const { records, rejected } = loadGroundTruthLedger(resolve(path))
  if (rejected.length) throw new UsageError(`ground_truth_invalid_lines: ${rejected.length}`)
  return groundTruthCeilingsByLabel(records)
}

export async function buildReport({
  runsDir,
  sqlite = [],
  ubJson,
  groundTruth,
  corpusManifest,
} = {}) {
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
  const gt = groundTruth ? loadGroundTruthCeilings(groundTruth) : null
  const manifest = corpusManifest ? loadManifest(resolve(corpusManifest)) : null
  const targets = []
  for (const input of inputs) {
    const m = await extractTarget(input.target, input.path)
    m.ubCeiling = exactJoin(m.target, ub)
    m.groundTruthCeiling = exactJoin(m.target, gt)
    if (manifest) m.cohort = cohortForLabel(manifest, m.target)
    targets.push(firewallHeldOut({ ...m, ...evaluateTriggers(m) }))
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
        'ground-truth': { type: 'string' },
        'corpus-manifest': { type: 'string' },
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
      groundTruth: values['ground-truth'],
      corpusManifest: values['corpus-manifest'],
    })
    write(values.json ? `${JSON.stringify(report)}\n` : `${renderMarkdown(report)}\n`)
    return 0
  } catch (error) {
    if (error instanceof UsageError || error?.code === 'ERR_PARSE_ARGS_UNKNOWN_OPTION') {
      process.stderr.write(`recall-death-map: ${error.message}\n${USAGE}\n`)
      return 2
    }
    if (Number.isInteger(error?.exitCode)) {
      process.stderr.write(`recall-death-map: ${error.message}\n`)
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

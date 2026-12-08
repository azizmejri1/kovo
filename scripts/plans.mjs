#!/usr/bin/env node
/**
 * Structured single source of truth for coordinator plans: `<stateDir>/plans.json` (active plans)
 * plus `<stateDir>/plans-archive.json` (completed / superseded plans). `priorities.md` is a
 * deterministic render of ONLY `status === "active"` plans, in the exact `## Plan <ID>: <Title>` /
 * `- [ ]` wave / nested item / `- [ ] Exit Gate <ID>: ...` grammar parsed by
 * `scripts/parallel-pulse.sh` (follow-through) and `scripts/lib/next-council-ledger.mjs`.
 * Completed / superseded plans leave the render the moment they transition (structural invariant,
 * no line/count/TTL caps) and get a compact summary appended to `priorities-archive.md`.
 * All writes are atomic (`writeFileAtomic`: temp file + rename). $0 LLM, zero deps.
 *
 * Usage: node scripts/plans.mjs <command> [--state-dir <dir>] [--repo-dir <dir>]
 *   init [--from-md <path>]                      bootstrap plans.json from an existing priorities.md
 *   add --json '<plan>' | --file <path>          add / upsert an active plan
 *   tick <planId> <waveOrItemId|exitGate> [--undone] | tick <planId> --exit-gate [--undone]
 *   complete <planId> [--note <text>]
 *   supersede <planId> --by <otherId> [--reason <text>]
 *   render                                       re-render priorities.md
 *   list [--json]                                active plan summary
 * Env: KOVO_STATE_DIR (default ~/.config/kovo).
 */
import { execFileSync } from 'node:child_process'
import { copyFileSync, existsSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  ARCHIVE_TITLE,
  CLOSED_STATUS_RE,
  kovoStateDir,
  stripLiveBlock,
  writeFileAtomic,
} from './sync-priorities.mjs'

export const PLANS_VERSION = 1
export const PRIORITIES_TITLE = '# Kovo Active Priorities'
export const FEEDER_HEADING = '## Continuous Productive Recall Feeder'
const DEFAULT_REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ID_RE = /^[A-Za-z0-9][\w.-]*$/
const CHECK_RE = /^(\s*)[-*+]\s+\[([ xX])\]\s+(.*)$/
const EXIT_RE = /^exit\s+gate\b/i
const plain = s => String(s ?? '').replace(/[`*_]/g, '')
const oneLine = s =>
  String(s ?? '')
    .replace(/\s+/g, ' ')
    .trim()

export function planPaths(stateDir = kovoStateDir()) {
  return {
    stateDir,
    plans: join(stateDir, 'plans.json'),
    archive: join(stateDir, 'plans-archive.json'),
    priorities: join(stateDir, 'priorities.md'),
    archiveMd: join(stateDir, 'priorities-archive.md'),
  }
}

function readJsonStrict(path, fallback) {
  if (!existsSync(path)) return fallback
  return JSON.parse(readFileSync(path, 'utf8'))
}
const writeJson = (path, value) => writeFileAtomic(path, `${JSON.stringify(value, null, 2)}\n`)

export function loadState(stateDir) {
  const p = planPaths(stateDir)
  const raw = readJsonStrict(p.plans, null)
  if (raw === null)
    throw new Error(`no plans.json in ${stateDir} (run: node scripts/plans.mjs init)`)
  if (raw.version !== PLANS_VERSION || !Array.isArray(raw.plans))
    throw new Error(`${p.plans}: unsupported schema`)
  return {
    version: PLANS_VERSION,
    northStar: String(raw.northStar ?? ''),
    feeder: (raw.feeder ?? []).map(String),
    plans: raw.plans,
  }
}
export function loadArchive(stateDir) {
  const arr = readJsonStrict(planPaths(stateDir).archive, [])
  if (!Array.isArray(arr)) throw new Error('plans-archive.json must be an array')
  return arr
}

/** Validate + normalize a plan (fail closed on duplicate / malformed ids; fills missing ids). */
export function normalizePlan(input, { now = new Date().toISOString(), existing = null } = {}) {
  if (!input || typeof input !== 'object') throw new Error('plan must be an object')
  const id = String(input.id ?? '')
  if (!ID_RE.test(id)) throw new Error(`invalid plan id: ${JSON.stringify(input.id)}`)
  const title = oneLine(input.title)
  if (!title) throw new Error(`plan ${id}: title is required`)
  const seen = new Set(['exitGate'])
  const claim = (raw, fallback) => {
    const wid = String(raw ?? fallback)
    if (!ID_RE.test(wid)) throw new Error(`plan ${id}: invalid wave/item id ${JSON.stringify(raw)}`)
    if (seen.has(wid)) throw new Error(`plan ${id}: duplicate wave/item id ${wid}`)
    seen.add(wid)
    return wid
  }
  if (input.waves != null && !Array.isArray(input.waves))
    throw new Error(`plan ${id}: waves must be an array`)
  const waves = (input.waves ?? []).map((w, wi) => {
    const label = oneLine(w?.label)
    if (!label) throw new Error(`plan ${id}: wave ${wi} needs a label`)
    const wid = claim(w.id, `w${wi}`)
    const items = (w.items ?? []).map((it, ii) => {
      const il = oneLine(it?.label)
      if (!il) throw new Error(`plan ${id}: item ${wid}/${ii} needs a label`)
      return {
        id: claim(it.id, `${id.toLowerCase()}-${wid}-i${ii}`),
        label: il,
        done: it.done === true,
      }
    })
    return {
      id: wid,
      label,
      done: w.done === true || (items.length > 0 && items.every(i => i.done)),
      items,
    }
  })
  const gateLabel = oneLine(input.exitGate?.label)
  if (!gateLabel) throw new Error(`plan ${id}: exitGate.label is required`)
  const status = input.status ?? 'active'
  if (status !== 'active')
    throw new Error(`plan ${id}: only active plans live in plans.json (got ${status})`)
  return {
    id,
    title,
    status,
    meta: (input.meta ?? []).map(oneLine).filter(Boolean),
    waves,
    exitGate: { label: gateLabel, done: input.exitGate?.done === true },
    createdAt: existing?.createdAt ?? input.createdAt ?? now,
    updatedAt: now,
  }
}

function leavesOf(plan) {
  const out = []
  for (const w of plan.waves) {
    if (w.items.length === 0) out.push({ label: w.label, done: w.done })
    else for (const it of w.items) out.push({ label: it.label, done: w.done || it.done })
  }
  out.push({ label: exitGateText(plan), done: plan.exitGate.done })
  return out
}
export function summarizePlan(plan) {
  const leaves = leavesOf(plan)
  return {
    id: plan.id,
    title: plan.title,
    done: leaves.filter(l => l.done).length,
    total: leaves.length,
    next: leaves.find(l => !l.done)?.label ?? null,
    updatedAt: plan.updatedAt,
  }
}
export const isPlanFinished = plan => plan.exitGate.done && leavesOf(plan).every(l => l.done)

function exitGateText(plan) {
  const label = plan.exitGate.label
  return EXIT_RE.test(plain(label)) ? label : `Exit Gate ${plan.id}: ${label}`
}
const box = done => (done ? '[x]' : '[ ]')

export function renderPlanSection(plan) {
  const lines = [`## Plan ${plan.id}: ${plan.title}`]
  // Meta lines never render a `Status: <closed>` line: that would close an active plan in the parsers.
  for (const m of plan.meta) if (!CLOSED_STATUS_RE.test(m)) lines.push(m)
  if (plan.meta.length) lines.push('')
  for (const w of plan.waves) {
    lines.push(`- ${box(w.done)} ${w.label}`)
    for (const it of w.items) lines.push(`  - ${box(w.done || it.done)} ${it.label}`)
  }
  lines.push(`- ${box(plan.exitGate.done)} ${exitGateText(plan)}`)
  return lines.join('\n')
}

export function fmtUtc(now) {
  const d = new Date(now)
  const p = n => String(n).padStart(2, '0')
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())} UTC`
}

export function mainShortSha(repoDir = DEFAULT_REPO) {
  try {
    const sha = execFileSync('git', ['-C', repoDir, 'rev-parse', '--short', 'main'], {
      encoding: 'utf8',
      timeout: 5000,
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    return sha.trim() || '?'
  } catch {
    return '?' // no repo / no `main` ref: the header shows `?` rather than a stale SHA
  }
}

/** Pure render of priorities.md: ONLY `status === "active"` plans, in parser-compatible grammar. */
export function renderPrioritiesText(state, { now = Date.now(), sha = '?' } = {}) {
  const out = [`${PRIORITIES_TITLE} — Updated ${fmtUtc(now)} (\`main\` = \`${sha}\`)`, '']
  if (state.northStar) out.push(`> **North Star:** ${oneLine(state.northStar)}`)
  out.push(
    '> Generated from `plans.json` by `node scripts/plans.mjs` — do not hand-edit. Live status: `live-status.md` · ' +
      'archive: `plans-archive.json` / `priorities-archive.md`.',
  )
  for (const plan of state.plans.filter(p => p.status === 'active'))
    out.push('', renderPlanSection(plan))
  if (state.feeder.length) out.push('', FEEDER_HEADING, ...state.feeder.map(f => `- ${oneLine(f)}`))
  return `${out.join('\n')}\n`
}

/** Render + atomically write `<stateDir>/priorities.md`. Returns `{ path, wrote }`. */
export function renderPriorities({
  stateDir = kovoStateDir(),
  repoDir = DEFAULT_REPO,
  now = Date.now(),
  sha,
} = {}) {
  const p = planPaths(stateDir)
  const text = renderPrioritiesText(loadState(stateDir), { now, sha: sha ?? mainShortSha(repoDir) })
  const prev = existsSync(p.priorities) ? readFileSync(p.priorities, 'utf8') : null
  if (prev === text) return { path: p.priorities, wrote: false }
  writeFileAtomic(p.priorities, text)
  return { path: p.priorities, wrote: true }
}

/**
 * Parse a legacy curated priorities.md into `{ northStar, feeder, plans, archived }`. Plans with a
 * closed `Status:` line (superseded / completed / ...) land in `archived` instead of `plans`.
 */
export function parsePrioritiesMd(text, { now = new Date().toISOString() } = {}) {
  const res = { northStar: '', feeder: [], plans: [], archived: [] }
  let sec = null
  let fence = false
  const flush = () => {
    if (sec?.kind !== 'plan') return
    const raw = sec.raw
    const plan = normalizePlan(
      { ...raw, exitGate: raw.exitGate ?? { label: `Exit Gate ${raw.id}` } },
      { now },
    )
    if (!raw.closed) return res.plans.push(plan)
    const status = /superseded/i.test(raw.closed) ? 'superseded' : 'completed'
    const by = /superseded\b.*?\bby\s+`?([A-Za-z0-9][\w.-]*)/i.exec(raw.closed)?.[1]
    res.archived.push({
      ...plan,
      status,
      archivedAt: now,
      ...(by ? { supersededBy: by } : {}),
      reason: oneLine(raw.closed),
    })
  }
  for (const line of stripLiveBlock(text).split(/\r?\n/)) {
    if (/^\s*(```|~~~)/.test(line)) fence = !fence
    const h = fence ? null : /^(#{1,2})\s+(.*?)\s*#*\s*$/.exec(line)
    if (h) {
      flush()
      const m = /^plan\s+([A-Za-z0-9][\w.-]*?)\s*(?::|\s[—–-]+|\s|$)\s*(.*)$/i.exec(h[2])
      if (m)
        sec = {
          kind: 'plan',
          raw: { id: m[1], title: m[2] || m[1], meta: [], waves: [], exitGate: null, closed: null },
        }
      else sec = /^continuous\b/i.test(h[2]) ? { kind: 'feeder' } : null
      continue
    }
    const ns = /^>\s*\*\*north star:?\*\*:?\s*(.*)$/i.exec(line)
    if (ns && !res.northStar) {
      res.northStar = oneLine(ns[1])
      continue
    }
    if (!sec || fence || !line.trim() || /^\s*-{3,}\s*$/.test(line)) continue
    if (sec.kind === 'feeder') {
      res.feeder.push(oneLine(line.replace(/^\s*[-*+]\s+/, '')))
      continue
    }
    const raw = sec.raw
    if (CLOSED_STATUS_RE.test(line)) {
      raw.closed = oneLine(line)
      continue
    }
    const c = CHECK_RE.exec(line)
    if (!c) {
      raw.meta.push(oneLine(line))
      continue
    }
    const done = c[2] !== ' '
    const label = oneLine(c[3])
    const nested = c[1].replace(/\t/g, '  ').length > 0
    if (!nested && EXIT_RE.test(plain(label))) raw.exitGate = { label, done }
    else if (nested && raw.waves.length) raw.waves[raw.waves.length - 1].items.push({ label, done })
    else raw.waves.push({ id: waveIdFor(label, raw.waves), label, done, items: [] })
  }
  flush()
  return res
}
function waveIdFor(label, waves) {
  const m = /^(?:wave|phase|stage|step)\s*([\w.-]+)/i.exec(plain(label))
  const id = m ? `w${m[1].replace(/[^\w.-]/g, '').toLowerCase()}` : `w${waves.length}`
  return waves.some(w => w.id === id) ? `w${waves.length}` : id
}

function appendArchiveMd(path, plan) {
  const s = summarizePlan(plan)
  const day = String(plan.archivedAt).slice(0, 10)
  const head =
    plan.status === 'superseded'
      ? `Status: superseded${plan.supersededBy ? ` by ${plan.supersededBy}` : ''}`
      : 'Status: completed'
  const lines = [
    `## Plan ${plan.id}: ${plan.title}`,
    `${head} · archived ${day} · ${s.done}/${s.total} done · ${exitGateText(plan)}`,
  ]
  if (plan.reason)
    lines.push(`${plan.status === 'superseded' ? 'Reason' : 'Note'}: ${oneLine(plan.reason)}`)
  const prev = existsSync(path) ? readFileSync(path, 'utf8') : ''
  const base = prev.trim() ? prev.replace(/\s+$/, '') : ARCHIVE_TITLE
  writeFileAtomic(path, `${base}\n\n${lines.join('\n')}\n`)
}

/** Move an active plan to the archive (JSON first so an interrupted run never loses a plan). */
export function archivePlan({
  stateDir,
  planId,
  status,
  supersededBy,
  reason,
  now = new Date().toISOString(),
  repoDir,
}) {
  const p = planPaths(stateDir)
  const state = loadState(stateDir)
  const idx = state.plans.findIndex(pl => pl.id === planId)
  if (idx < 0) throw new Error(`no active plan ${planId}`)
  const plan = { ...state.plans[idx], status, archivedAt: now, updatedAt: now }
  if (supersededBy) plan.supersededBy = supersededBy
  if (reason) plan.reason = reason
  writeJson(p.archive, [...loadArchive(stateDir), plan])
  state.plans.splice(idx, 1)
  writeJson(p.plans, state)
  appendArchiveMd(p.archiveMd, plan)
  renderPriorities({ stateDir, repoDir })
  return plan
}

export function initPlans({
  stateDir = kovoStateDir(),
  fromMd,
  repoDir,
  now = new Date().toISOString(),
} = {}) {
  const p = planPaths(stateDir)
  if (existsSync(p.plans)) throw new Error(`${p.plans} already exists`)
  const src = fromMd ?? p.priorities
  const parsed = existsSync(src)
    ? parsePrioritiesMd(readFileSync(src, 'utf8'), { now })
    : { northStar: '', feeder: [], plans: [], archived: [] }
  // Keep the hand-curated original: the render replaces priorities.md with the active-only view.
  if (existsSync(p.priorities))
    copyFileSync(p.priorities, join(stateDir, 'priorities.pre-plans-json.md'))
  if (parsed.archived.length) writeJson(p.archive, [...loadArchive(stateDir), ...parsed.archived])
  writeJson(p.plans, {
    version: PLANS_VERSION,
    northStar: parsed.northStar,
    feeder: parsed.feeder,
    plans: parsed.plans,
  })
  for (const plan of parsed.archived) appendArchiveMd(p.archiveMd, plan)
  renderPriorities({ stateDir, repoDir })
  return { imported: parsed.plans.map(x => x.id), archived: parsed.archived.map(x => x.id) }
}

export function addPlan({
  stateDir = kovoStateDir(),
  plan,
  repoDir,
  now = new Date().toISOString(),
}) {
  const state = loadState(stateDir)
  const idx = state.plans.findIndex(pl => pl.id === plan?.id)
  const next = normalizePlan(plan, { now, existing: idx >= 0 ? state.plans[idx] : null })
  if (idx >= 0) state.plans[idx] = next
  else state.plans.push(next)
  writeJson(planPaths(stateDir).plans, state)
  renderPriorities({ stateDir, repoDir })
  return { plan: next, upserted: idx >= 0 }
}

/** Tick (or `undone`) a wave, item, or the exit gate; auto-archives a fully finished plan. */
export function tickPlan({
  stateDir = kovoStateDir(),
  planId,
  target,
  undone = false,
  repoDir,
  now = new Date().toISOString(),
}) {
  const state = loadState(stateDir)
  const plan = state.plans.find(pl => pl.id === planId)
  if (!plan) throw new Error(`no active plan ${planId}`)
  const done = !undone
  if (target === 'exitGate') plan.exitGate.done = done
  else {
    const wave = plan.waves.find(w => w.id === target)
    const owner = wave ?? plan.waves.find(w => w.items.some(i => i.id === target))
    if (!owner) throw new Error(`plan ${planId}: no wave/item ${target}`)
    if (wave) {
      wave.done = done
      for (const it of wave.items) it.done = done
    } else {
      owner.items.find(i => i.id === target).done = done
      owner.done = owner.items.every(i => i.done)
    }
  }
  plan.updatedAt = now
  writeJson(planPaths(stateDir).plans, state)
  if (isPlanFinished(plan)) {
    archivePlan({ stateDir, planId, status: 'completed', now, repoDir })
    return { plan, archived: true }
  }
  renderPriorities({ stateDir, repoDir })
  return { plan, archived: false }
}

export function parseArgs(argv) {
  const opts = { _: [] }
  const valued = {
    '--state-dir': 'stateDir',
    '--repo-dir': 'repoDir',
    '--from-md': 'fromMd',
    '--json': 'json',
    '--file': 'file',
    '--note': 'note',
    '--by': 'by',
    '--reason': 'reason',
  }
  const bool = { '--undone': 'undone', '--exit-gate': 'exitGate' }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (bool[a]) opts[bool[a]] = true
    else if (a === '--json' && (i + 1 >= argv.length || argv[i + 1].startsWith('--')))
      opts.jsonOut = true
    else if (valued[a]) {
      if (i + 1 >= argv.length) throw new Error(`${a} requires a value`)
      opts[valued[a]] = argv[++i]
    } else if (a.startsWith('--')) throw new Error(`unknown argument: ${a}`)
    else opts._.push(a)
  }
  return opts
}

export function runCli(argv, { stdout = process.stdout } = {}) {
  const o = parseArgs(argv)
  const [cmd, ...pos] = o._
  const stateDir = o.stateDir ? resolve(o.stateDir) : kovoStateDir()
  const repoDir = o.repoDir ? resolve(o.repoDir) : DEFAULT_REPO
  const say = s => stdout.write(`${s}\n`)
  if (cmd === 'init') {
    const r = initPlans({ stateDir, repoDir, fromMd: o.fromMd && resolve(o.fromMd) })
    return say(`[plans] init: ${r.imported.length} active plan(s), ${r.archived.length} archived`)
  }
  if (cmd === 'add') {
    const text = o.file ? readFileSync(resolve(o.file), 'utf8') : o.json
    if (!text) throw new Error('add requires --json <plan> or --file <path>')
    const r = addPlan({ stateDir, repoDir, plan: JSON.parse(text) })
    return say(`[plans] ${r.upserted ? 'updated' : 'added'} ${r.plan.id}`)
  }
  if (cmd === 'tick') {
    const [planId, t] = pos
    const target = o.exitGate || t === 'exit-gate' ? 'exitGate' : t
    if (!planId || !target)
      throw new Error('usage: tick <planId> <waveOrItemId|exitGate> [--undone]')
    const r = tickPlan({ stateDir, repoDir, planId, target, undone: o.undone === true })
    return say(
      `[plans] ${o.undone ? 'unticked' : 'ticked'} ${planId}/${target}${r.archived ? ' — plan completed + archived' : ''}`,
    )
  }
  if (cmd === 'complete' || cmd === 'supersede') {
    const [planId] = pos
    if (!planId) throw new Error(`usage: ${cmd} <planId>`)
    if (cmd === 'supersede' && !o.by) throw new Error('supersede requires --by <otherId>')
    const status = cmd === 'complete' ? 'completed' : 'superseded'
    archivePlan({
      stateDir,
      repoDir,
      planId,
      status,
      supersededBy: o.by,
      reason: o.note ?? o.reason,
    })
    return say(`[plans] ${planId} ${status}${o.by ? ` by ${o.by}` : ''} → plans-archive.json`)
  }
  if (cmd === 'render') {
    const r = renderPriorities({ stateDir, repoDir })
    return say(`[plans] ${r.wrote ? 'rendered' : 'unchanged'} ${r.path}`)
  }
  if (cmd === 'list') {
    const rows = loadState(stateDir)
      .plans.filter(p => p.status === 'active')
      .map(summarizePlan)
    if (o.jsonOut) return say(JSON.stringify(rows, null, 2))
    if (!rows.length) return say('[plans] no active plans')
    for (const r of rows)
      say(`${r.id}  ${r.done}/${r.total}  next: ${r.next ?? '—'}  (updated ${r.updatedAt})`)
    return
  }
  throw new Error(
    `unknown command: ${cmd ?? '(none)'} — expected init|add|tick|complete|supersede|render|list`,
  )
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  try {
    runCli(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`[plans] error: ${err?.message ?? err}\n`)
    process.exitCode = 1
  }
}

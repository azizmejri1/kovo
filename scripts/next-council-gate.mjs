#!/usr/bin/env node
/**
 * Next-council `$0` objective gate (`.agents/skills/next-council/SKILL.md` Step 1). Decides, with zero
 * LLM calls, whether the room pipelines the next recall architecture council (`PROPOSE_NEXT_COUNCIL`
 * + ranked top-3 slate), quietly refreshes warm-farm telemetry first (`REFRESH_DATA_FIRST`), or stays
 * 100% silent (`YIELD`). Never vibe-scheduled: every branch is a threshold on structured signals.
 *
 * Signals: `main-red.lock`, `priorities.md` `## Plan C<N>` sections (active councils, Wave-0 %), the
 * next-council ledger (proposals, snoozes, last warm-farm sweep), `recall-death-map.mjs` JSON (reject
 * clusters, UB gaps, coverage, clean-twin FP), `pool-scheduler.mjs status --json` (headless headroom),
 * and `parallel-pulse.sh --json` (`repeatPatchEscalations`).
 * State: atomic JSON ledger `${KOVO_STATE_DIR:-~/.config/kovo}/next-council-ledger.json` (`--ledger`).
 * Usage: [--json] [--ledger p] [--red-lock p] [--priorities p] [--death-map-json p | --runs-dir d]
 *   [--pool-json p] [--pulse-json p] [--now iso] [--skip-telemetry-probe] [signal overrides...]
 *   | --record-proposal <json> | --snooze <topic> [--hours 24] | --mark-sweep <json>
 * Exit: 0 ok (any action) | 1 bad input | 2 corrupt ledger / unreadable signal file.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { computeDelta } from './bug-hunt-gate.mjs'
import { atomicWriteFile, fail, isObj } from './lib/fingerprint-ledger.mjs'
import { baseApp, homeNodeFor, loadWarmFarmTopology } from './lib/warm-farm-topology.mjs'

export const SCHEMA = 'kovo.next-council-gate/v1'
export const LEDGER_SCHEMA = 'kovo.next-council-ledger/v1'
/** The canonical 8-app warm-farm certification fleet. */
export const CANONICAL_APPS = Object.freeze([
  ...['formbricks', 'twenty', 'documenso', 'directus'],
  ...['chatwoot', 'label-studio', 'xwiki', 'grafana'],
])
export const CORE_VULN_CLASSES = Object.freeze([
  ...['authz', 'ssrf', 'ssti'],
  ...['sqli', 'file_upload', 'auth_state_machine'],
])
export const PROPOSAL_STATUSES = Object.freeze(['proposed', 'launched', 'snoozed', 'completed'])
export const DEFAULT_THRESHOLDS = Object.freeze({
  maxActiveCouncils: 2,
  recallTargetPct: 80,
  minHeadroomPct: 25,
  maxSweepAgeHours: 24,
  maxCommitsSinceSweep: 20,
  minApps: 4,
  wave0CrossedPct: 70,
  rejectClusterMin: 5,
  rejectClusterMinApps: 2,
  lowRecallPct: 60,
  highCamPct: 75,
  lowConversionPct: 25,
  zeroClassMin: 2,
  maxNetLocDelta: 3000,
})
const TOP_N = 3
const MAX_PROPOSALS = 200
const MAX_SNOOZES = 200
const LOC_WINDOW_COUNCILS = 3
const TOPIC_RE = /^[A-Za-z0-9_.:/-]{1,120}$/
const HOUR_MS = 3_600_000
const SCRIPTS_DIR = dirname(fileURLToPath(import.meta.url))
const CONFIG_DIR = join(homedir(), '.config', 'kovo')
const STATE_DIR = process.env.KOVO_STATE_DIR || CONFIG_DIR
const GATE_DIR = process.env.KOVO_GATE_STATE_DIR || STATE_DIR

const ANTI_FP = Object.freeze({
  FUNNEL_CLIFF:
    'Unblock premises only; every new confirmation still clears the untouched kernel at 0 clean-twin FP.',
  BREADTH_CONVERSION_GAP:
    'Class lift must ship a vulnerable + clean-twin loopback pair; 0 FP on held-out twins before any flip.',
  ARCH_DEBT_TRIPWIRE:
    'Behavior-preserving simplification: parity corpus + clean twins must stay byte-identical.',
  RUNWAY_PIPELINING:
    'Read-only deliberation; any resulting stream is gated by the 0-FP clean-twin sweep.',
})

const finiteOrNull = v => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const round1 = x => Math.round(x * 10) / 10
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0)
const isoMs = v => (typeof v === 'string' && Number.isFinite(Date.parse(v)) ? Date.parse(v) : null)
const sanitizeTopicPart = s =>
  String(s)
    .replace(/[^A-Za-z0-9_.:/-]/g, '_')
    .slice(0, 96)

// ---------------------------------------------------------------------------------------------
// Ledger
// ---------------------------------------------------------------------------------------------

export function emptyLedger() {
  return {
    schema: LEDGER_SCHEMA,
    proposals: [],
    snoozedTopics: {},
    lastSweepAt: null,
    lastSweepSha: null,
    appsCovered: [],
    recallPct: null,
    cleanTwinFp: null,
    camCompletionPct: null,
    confirmationConversionPct: null,
    confirmedByVulnClass: null,
  }
}

/** Missing ledger -> empty; unparseable / non-object ledger fails closed (exit 2, never overwritten). */
export function loadLedger(path) {
  if (!existsSync(path)) return emptyLedger()
  let raw
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw fail(`corrupt ledger ${path}: ${err.message} (fix or delete it)`, 2)
  }
  if (!isObj(raw)) throw fail(`corrupt ledger ${path}: top level must be an object`, 2)
  const base = emptyLedger()
  return {
    ...base,
    ...raw,
    schema: LEDGER_SCHEMA,
    proposals: Array.isArray(raw.proposals) ? raw.proposals.filter(isObj) : [],
    snoozedTopics: isObj(raw.snoozedTopics) ? raw.snoozedTopics : {},
    appsCovered: Array.isArray(raw.appsCovered)
      ? raw.appsCovered.filter(a => typeof a === 'string')
      : [],
  }
}

const saveLedger = (path, ledger) => atomicWriteFile(path, `${JSON.stringify(ledger, null, 2)}\n`)

function nowIso(now) {
  const ms = isoMs(now)
  if (now !== undefined && ms === null) throw fail(`--now: invalid ISO timestamp`)
  return new Date(ms ?? Date.now()).toISOString()
}

/** Keep only unexpired snoozes (bounded), so the ledger never grows without limit. */
function pruneSnoozes(snoozed, nowMs) {
  const live = Object.entries(snoozed).filter(([, until]) => (isoMs(until) ?? 0) > nowMs)
  return Object.fromEntries(live.sort((a, b) => cmpStr(b[1], a[1])).slice(0, MAX_SNOOZES))
}

export function recordProposal({ ledgerPath, proposal, now }) {
  const at = nowIso(now)
  const id =
    typeof proposal.id === 'string' && proposal.id.trim() ? proposal.id.trim() : proposal.slug
  if (typeof id !== 'string' || !id.trim())
    throw fail('--record-proposal: needs a non-empty `id` or `slug`')
  if (typeof proposal.topic !== 'string' || !TOPIC_RE.test(proposal.topic))
    throw fail('--record-proposal: `topic` must match [A-Za-z0-9_.:/-]{1,120}')
  const status = proposal.status ?? 'proposed'
  if (!PROPOSAL_STATUSES.includes(status))
    throw fail(`--record-proposal: status must be ${PROPOSAL_STATUSES.join('|')}`)
  const snoozeUntilIso = proposal.snoozeUntilIso ?? null
  if (snoozeUntilIso !== null && isoMs(snoozeUntilIso) === null)
    throw fail('--record-proposal: `snoozeUntilIso` must be an ISO timestamp')
  const ledger = loadLedger(ledgerPath)
  const prev = ledger.proposals.find(p => p.id === id) ?? {}
  const entry = {
    ...prev,
    ...proposal,
    id,
    status,
    triggerReasons: Array.isArray(proposal.triggerReasons)
      ? proposal.triggerReasons
      : (prev.triggerReasons ?? []),
    createdAt: proposal.createdAt ?? prev.createdAt ?? at,
    updatedAt: at,
    snoozeUntilIso,
  }
  ledger.proposals = [...ledger.proposals.filter(p => p.id !== id), entry].slice(-MAX_PROPOSALS)
  if (status === 'snoozed' && snoozeUntilIso) ledger.snoozedTopics[entry.topic] = snoozeUntilIso
  ledger.snoozedTopics = pruneSnoozes(ledger.snoozedTopics, Date.parse(at))
  saveLedger(ledgerPath, ledger)
  return { action: 'RECORDED_PROPOSAL', proposal: entry, ledger: ledgerPath }
}

export function snoozeTopic({ ledgerPath, topic, hours = 24, now }) {
  if (typeof topic !== 'string' || !TOPIC_RE.test(topic))
    throw fail('--snooze: topic must match [A-Za-z0-9_.:/-]{1,120}')
  if (!Number.isFinite(hours) || hours <= 0) throw fail('--hours must be a positive number')
  const at = Date.parse(nowIso(now))
  const until = new Date(at + hours * HOUR_MS).toISOString()
  const ledger = loadLedger(ledgerPath)
  ledger.snoozedTopics = pruneSnoozes({ ...ledger.snoozedTopics, [topic]: until }, at)
  saveLedger(ledgerPath, ledger)
  return { action: 'SNOOZED', topic, snoozeUntilIso: until, ledger: ledgerPath }
}

export function markSweep({ ledgerPath, sweep, now }) {
  const at = sweep.lastSweepAt ?? nowIso(now)
  if (isoMs(at) === null) throw fail('--mark-sweep: `lastSweepAt` must be an ISO timestamp')
  const apps = sweep.appsCovered
  if (!Array.isArray(apps) || !apps.every(a => typeof a === 'string'))
    throw fail('--mark-sweep: `appsCovered` must be an array of app names')
  for (const k of ['recallPct', 'cleanTwinFp', 'camCompletionPct', 'confirmationConversionPct']) {
    if (sweep[k] !== undefined && sweep[k] !== null && finiteOrNull(sweep[k]) === null)
      throw fail(`--mark-sweep: \`${k}\` must be a number`)
  }
  if (sweep.confirmedByVulnClass !== undefined && !isObj(sweep.confirmedByVulnClass))
    throw fail('--mark-sweep: `confirmedByVulnClass` must be an object')
  const ledger = loadLedger(ledgerPath)
  const pick = k => (sweep[k] === undefined ? null : sweep[k])
  Object.assign(ledger, {
    lastSweepAt: new Date(isoMs(at)).toISOString(),
    lastSweepSha: typeof sweep.lastSweepSha === 'string' ? sweep.lastSweepSha : null,
    appsCovered: [...new Set(apps.map(a => baseApp(a.toLowerCase())))].sort(),
    recallPct: pick('recallPct'),
    cleanTwinFp: pick('cleanTwinFp'),
    camCompletionPct: pick('camCompletionPct'),
    confirmationConversionPct: pick('confirmationConversionPct'),
    confirmedByVulnClass: pick('confirmedByVulnClass'),
  })
  saveLedger(ledgerPath, ledger)
  return {
    action: 'MARKED_SWEEP',
    lastSweepAt: ledger.lastSweepAt,
    appsCovered: ledger.appsCovered,
    ledger: ledgerPath,
  }
}

// ---------------------------------------------------------------------------------------------
// priorities.md council state
// ---------------------------------------------------------------------------------------------

const CLOSED_RE =
  /^\s*status\s*:\s*\**\s*(done|closed|complete|completed|superseded|abandoned|cancell?ed)\b/i

/**
 * Parse `## Plan C<N>: <Title>` council sections (room-manager Proactive Reflex #7 format): top-level
 * `- [ ]` items are waves, nested items their streams, `Exit Gate` closes the plan.
 */
export function parsePrioritiesCouncilState(text) {
  const plans = []
  let cur = null
  let fence = false
  for (const line of String(text ?? '').split(/\r?\n/)) {
    if (/^\s*(```|~~~)/.test(line)) {
      fence = !fence
      continue
    }
    if (fence) continue
    const h = /^(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line)
    if (h && h[1].length <= 2) {
      const m = /^plan\s+(c\d+)\b[\s:—–-]*(.*)$/i.exec(h[2])
      cur = m
        ? { id: m[1].toUpperCase(), title: m[2].trim().slice(0, 160), closed: false, items: [] }
        : null
      if (cur) plans.push(cur)
      continue
    }
    if (!cur) continue
    if (CLOSED_RE.test(line)) cur.closed = true
    const it = /^(\s*)[-*+]\s+\[([ xX])\]\s+(.*)$/.exec(line)
    if (it)
      cur.items.push({
        indent: it[1].replace(/\t/g, '  ').length,
        checked: it[2] !== ' ',
        text: it[3].trim(),
      })
  }
  const out = plans.map(p => {
    const top = p.items.length ? Math.min(...p.items.map(i => i.indent)) : 0
    const stages = []
    for (const it of p.items) {
      if (it.indent <= top || !stages.length) stages.push({ head: it, children: [] })
      else stages[stages.length - 1].children.push(it)
    }
    // A checked wave head ticks all of its streams; otherwise each leaf reports its own box.
    const leavesOf = st =>
      (st.children.length ? st.children : [st.head]).map(l => st.head.checked || l.checked)
    const leaves = stages.flatMap(leavesOf)
    const done = leaves.filter(Boolean).length
    const plain = st => st.head.text.replace(/[`*_]/g, '')
    const exitChecked = stages.some(st => /^exit\s+gate\b/i.test(plain(st)) && st.head.checked)
    const wave0 = stages.find(st => /^wave\s*0\b/i.test(plain(st)))
    const w0 = wave0 ? leavesOf(wave0) : null
    const complete = p.closed || exitChecked || (leaves.length > 0 && done === leaves.length)
    return {
      id: p.id,
      title: p.title,
      done,
      total: leaves.length,
      complete,
      queued: !complete && done === 0,
      wave0Pct: w0 ? round1((100 * w0.filter(Boolean).length) / w0.length) : null,
    }
  })
  const active = out.filter(p => !p.complete)
  const w0s = active.map(p => p.wave0Pct).filter(v => v !== null)
  return {
    plans: out,
    activePlanIds: active.map(p => p.id),
    activeWave0Pct: w0s.length ? Math.max(...w0s) : null,
    queuedBlueprints: active.filter(p => p.queued).length,
  }
}

/** Active = unfinished priorities councils + ledger `launched` councils not yet written into priorities. */
export function countActiveCouncils(prioritiesState, ledger) {
  const known = new Set(prioritiesState.plans.map(p => p.id))
  const launched = ledger.proposals.filter(
    p => p.status === 'launched' && !known.has(String(p.planId ?? p.id).toUpperCase()),
  )
  return prioritiesState.activePlanIds.length + launched.length
}

// ---------------------------------------------------------------------------------------------
// Telemetry projection (death-map, pool, pulse)
// ---------------------------------------------------------------------------------------------

const ceilingOf = t => {
  const ub = finiteOrNull(t.ubCeiling)
  const gt = finiteOrNull(t.groundTruthCeiling)
  return ub === null && gt === null ? null : Math.max(ub ?? 0, gt ?? 0)
}

/** Project a `kovo.recall-death-map/v1` report into gate signals (held-out targets never feed triggers). */
export function deathMapSignals(report) {
  const targets = Array.isArray(report?.targets) ? report.targets.filter(isObj) : []
  const isTwin = t => baseApp(t.target) !== t.target
  const live = targets.filter(t => !isTwin(t))
  const twins = targets.filter(isTwin)
  const tunable = live.filter(t => !t.firewalled)
  const clusters = new Map()
  for (const t of tunable) {
    for (const r of Array.isArray(t.top3Rejections) ? t.top3Rejections : []) {
      if (typeof r?.reasonCode !== 'string' || !finiteOrNull(r.count)) continue
      const c = clusters.get(r.reasonCode) ?? {
        reasonCode: r.reasonCode,
        total: 0,
        apps: new Set(),
      }
      c.total += r.count
      c.apps.add(baseApp(t.target))
      clusters.set(r.reasonCode, c)
    }
  }
  const withCeiling = live.filter(t => ceilingOf(t) !== null && ceilingOf(t) > 0)
  const ceilingSum = withCeiling.reduce((a, t) => a + ceilingOf(t), 0)
  const hitSum = withCeiling.reduce((a, t) => a + Math.min(t.confirmed ?? 0, ceilingOf(t)), 0)
  return {
    appsCovered: [...new Set(targets.map(t => baseApp(String(t.target).toLowerCase())))].sort(),
    cleanTwinFp: twins.length
      ? twins.reduce((a, t) => a + (finiteOrNull(t.confirmed) ?? 0), 0)
      : null,
    recallPct:
      finiteOrNull(report?.recallPct) ??
      (ceilingSum > 0 ? round1((100 * hitSum) / ceilingSum) : null),
    rejectionClusters: [...clusters.values()]
      .map(c => ({ reasonCode: c.reasonCode, total: c.total, apps: [...c.apps].sort() }))
      .sort((a, b) => b.total - a.total || cmpStr(a.reasonCode, b.reasonCode)),
    ubGaps: tunable
      .filter(t => ceilingOf(t) !== null && ceilingOf(t) > (t.confirmed ?? 0))
      .map(t => ({ app: baseApp(t.target), ceiling: ceilingOf(t), confirmed: t.confirmed ?? 0 })),
    camCompletionPct: finiteOrNull(report?.camCompletionPct),
    confirmationConversionPct: finiteOrNull(report?.confirmationConversionPct),
    confirmedByVulnClass: isObj(report?.confirmedByVulnClass) ? report.confirmedByVulnClass : null,
    generatedAt: isoMs(report?.generatedAt) === null ? null : report.generatedAt,
  }
}

/** Max effective free headroom (%) across online headless (non-interactive) pool nodes. */
export function headlessHeadroomPct(pool) {
  if (!isObj(pool) || !Array.isArray(pool.nodes)) return null
  const ratios = pool.nodes
    .filter(n => isObj(n) && n.online && !n.interactive)
    .map(n => finiteOrNull(n.headroom?.effectiveFreeRatio))
    .filter(v => v !== null)
  return ratios.length ? round1(Math.max(...ratios) * 100) : 0
}

/** Net non-test LOC over the last 3 completed councils; a simplification pass resets the window. */
export function netLocAcrossCouncils(ledger) {
  const done = ledger.proposals
    .filter(p => p.status === 'completed')
    .sort((a, b) =>
      cmpStr(String(a.updatedAt ?? a.createdAt ?? ''), String(b.updatedAt ?? b.createdAt ?? '')),
    )
    .slice(-LOC_WINDOW_COUNCILS)
  if (done.some(p => p.simplificationPass === true)) return 0
  const deltas = done.map(p => finiteOrNull(p.netLocDelta)).filter(v => v !== null)
  return deltas.length ? deltas.reduce((a, b) => a + b, 0) : null
}

// ---------------------------------------------------------------------------------------------
// Pure evaluation
// ---------------------------------------------------------------------------------------------

function leaseStatusFor(candidate, s) {
  const activeText = (s.activePlanTitles ?? []).join(' \n ')
  const key = candidate.topic.split(':').slice(1).join(':')
  if (
    s.activeCouncils > 0 &&
    (candidate.trigger === 'ARCH_DEBT_TRIPWIRE' || (key && activeText.includes(key)))
  )
    return 'WAIT_FOR_CUTOVER'
  return s.activeCouncils === 0 ? 'SAFE_TO_CODE_NOW' : 'SAFE_TO_PLAN_NOW'
}

/** Slate titles by topic kind (`<kind>:<key>`). */
const TITLES = Object.freeze({
  reject: k => `Collapse the ${k} rejection wall`,
  conversion: k =>
    k === 'cam'
      ? 'Turn completed CAM coverage into kernel confirmations'
      : 'Convert upper-bound-confirmable cases into live confirmations',
  recall: () => 'Lift fleet recall floor across the warm farm',
  class: k => `First live ${k} confirmations across the fleet`,
  debt: k =>
    k === 'simplification-pass'
      ? 'Simplification pass over the last 3 councils'
      : `Systemic refactor of repeat-patched ${k}`,
  runway: () => 'Pipeline the next recall blueprint from the latest death-map',
})

/** Every candidate the signals support (pre-snooze); `trigger` names the objective rule it evidences. */
function candidatePool(s, t, fired) {
  const covered = (s.appsCovered ?? []).filter(a => CANONICAL_APPS.includes(a))
  const out = []
  const add = (trigger, topic, impact, evidence, targetApps = covered) => {
    const [kind, ...rest] = topic.split(':')
    const title = TITLES[kind](rest.join(':'))
    const impactScore = Math.min(100, Math.round(impact))
    out.push({ topic, title, impactScore, trigger, evidence, targetApps })
  }
  if (fired.FUNNEL_CLIFF) {
    for (const c of s.rejectionClusters ?? []) {
      if (c.total < t.rejectClusterMin || c.apps.length < t.rejectClusterMinApps) continue
      const ev = [`${c.reasonCode}: ${c.total} rejections across ${c.apps.length} apps`]
      const topic = `reject:${sanitizeTopicPart(c.reasonCode)}`
      add('FUNNEL_CLIFF', topic, 20 + 2 * c.total + 10 * c.apps.length, ev, c.apps)
    }
    const gaps = s.ubGaps ?? []
    if (gaps.length) {
      const gapTotal = gaps.reduce((a, g) => a + (g.ceiling - g.confirmed), 0)
      const ev = gaps.map(g => `${g.app}: ubCeiling ${g.ceiling} > confirmed ${g.confirmed}`)
      const apps = [...new Set(gaps.map(g => g.app))].sort()
      add('FUNNEL_CLIFF', 'conversion:ub-gap', 30 + 8 * gapTotal, ev, apps)
    }
    if (s.recallPct !== null && s.recallPct < t.lowRecallPct) {
      const ev = [`fleet recallPct ${s.recallPct} < ${t.lowRecallPct}`]
      add('FUNNEL_CLIFF', 'recall:fleet-floor', 30 + t.lowRecallPct - s.recallPct, ev)
    }
  }
  if (fired.BREADTH_CONVERSION_GAP) {
    const n = (s.zeroClasses ?? []).length
    for (const cls of s.zeroClasses ?? []) {
      add('BREADTH_CONVERSION_GAP', `class:${cls}`, 40 + 5 * n, [
        `${cls}: 0 live confirmations (${n} core classes at 0)`,
      ])
    }
    if (s.camGap) {
      const [cam, conv] = [s.camCompletionPct, s.confirmationConversionPct]
      const ev = [`CAM completion ${cam}% vs confirmation conversion ${conv}%`]
      add('BREADTH_CONVERSION_GAP', 'conversion:cam', cam - conv, ev)
    }
  }
  if (fired.ARCH_DEBT_TRIPWIRE) {
    for (const e of s.repeatPatchEscalations ?? []) {
      const file = String(e?.file ?? 'unknown')
      const reasons = Array.isArray(e?.reasons) ? e.reasons.map(String) : []
      const why = reasons.length ? ` (${reasons.join('; ')})` : ''
      const ev = [`ESCALATE ARCHITECTURE MOVE: ${file}${why}`]
      add('ARCH_DEBT_TRIPWIRE', `debt:${sanitizeTopicPart(file)}`, 35 + 5 * reasons.length, ev, [])
    }
    const over = (s.netLocDelta ?? 0) - t.maxNetLocDelta
    if (over > 0) {
      const ev = [`net non-test LOC +${s.netLocDelta} across last ${LOC_WINDOW_COUNCILS} councils`]
      add('ARCH_DEBT_TRIPWIRE', 'debt:simplification-pass', 30 + over / 100, ev, [])
    }
  }
  if (fired.RUNWAY_PIPELINING) {
    const ev = [
      `active council Wave 0 at ${s.activeWave0Pct}%, ${s.queuedBlueprints} queued blueprints`,
    ]
    add('RUNWAY_PIPELINING', 'runway:next-blueprint', 25, ev)
  }
  return out
}

/** Deterministic top-N slate: impact desc, then topic asc; snoozed topics are excluded. */
export function rankCouncilCandidates(
  candidates,
  { snoozedTopics = {}, nowMs, signals = {}, limit = TOP_N } = {},
) {
  const snoozed = topic => (isoMs(snoozedTopics[topic]) ?? 0) > nowMs
  return candidates
    .filter(c => !snoozed(c.topic) && c.evidence.length > 0)
    .sort((a, b) => b.impactScore - a.impactScore || cmpStr(a.topic, b.topic))
    .slice(0, limit)
    .map((c, i) => ({
      rank: i + 1,
      ...c,
      leaseStatus: leaseStatusFor(c, signals),
      antiFpNote: ANTI_FP[c.trigger],
    }))
}

/**
 * Pure gate. `signals` is the normalized projection of every input (see `collectSignals`); the action
 * branches strictly in the order YIELD -> REFRESH_DATA_FIRST -> PROPOSE_NEXT_COUNCIL -> YIELD.
 */
export function evaluateNextCouncilGate(signals, thresholds = {}) {
  const t = { ...DEFAULT_THRESHOLDS, ...thresholds }
  const s = { ...signals }
  const nowMs = Date.parse(s.now)
  const base = { schema: SCHEMA, now: s.now }
  const summary = {
    activeCouncils: s.activeCouncils,
    activeWave0Pct: s.activeWave0Pct ?? null,
    queuedBlueprints: s.queuedBlueprints ?? 0,
    headroomPct: s.headroomPct ?? null,
    recallPct: s.recallPct ?? null,
    cleanTwinFp: s.cleanTwinFp ?? null,
    appsCovered: (s.appsCovered ?? []).length,
    sweepAgeHours: s.sweepAgeHours ?? null,
    nonTestCommitsSinceSweep: s.nonTestCommitsSinceSweep ?? null,
    netLocDelta: s.netLocDelta ?? null,
  }
  const yieldOn = reason => ({ ...base, action: 'YIELD', reason, signals: summary, candidates: [] })
  if (s.redLock?.present)
    return { ...yieldOn('main_red_lock'), redLockReason: s.redLock.reason ?? null }
  if (s.activeCouncils >= t.maxActiveCouncils) return yieldOn('council_pipeline_full')
  const covered = (s.appsCovered ?? []).filter(a => CANONICAL_APPS.includes(a))
  if (
    (s.recallPct ?? -1) >= t.recallTargetPct &&
    s.cleanTwinFp === 0 &&
    covered.length >= CANONICAL_APPS.length
  )
    return yieldOn('recall_target_met')
  if (s.headroomPct !== null && s.headroomPct !== undefined && s.headroomPct < t.minHeadroomPct)
    return yieldOn('low_cluster_headroom')

  const stale = []
  if (!s.hasTelemetry) stale.push('no_death_map_data')
  if (s.sweepAgeHours === null || s.sweepAgeHours === undefined) stale.push('sweep_age_unknown')
  else if (s.sweepAgeHours > t.maxSweepAgeHours) stale.push('sweep_age_exceeded')
  if ((s.nonTestCommitsSinceSweep ?? 0) > t.maxCommitsSinceSweep)
    stale.push('commits_since_sweep_exceeded')
  if (s.sweepShaUnreachable) stale.push('sweep_sha_unreachable')
  if (covered.length < t.minApps) stale.push('apps_covered_below_min')
  if (stale.length) {
    const missingApps = CANONICAL_APPS.filter(a => !covered.includes(a))
    const refreshApps = stale.some(r => r !== 'apps_covered_below_min')
      ? [...CANONICAL_APPS]
      : missingApps
    return {
      ...base,
      action: 'REFRESH_DATA_FIRST',
      reason: stale[0],
      staleReasons: stale,
      missingApps,
      refreshPlan: refreshApps.map(app => ({ app, node: s.homeNodes?.[app] ?? null })),
      signals: summary,
      candidates: [],
    }
  }

  const classes = isObj(s.confirmedByVulnClass) ? s.confirmedByVulnClass : null
  s.zeroClasses = classes ? CORE_VULN_CLASSES.filter(c => !(finiteOrNull(classes[c]) > 0)) : []
  s.camGap =
    finiteOrNull(s.camCompletionPct) !== null &&
    finiteOrNull(s.confirmationConversionPct) !== null &&
    s.camCompletionPct >= t.highCamPct &&
    s.confirmationConversionPct < t.lowConversionPct
  const fired = {
    RUNWAY_PIPELINING:
      (s.activeWave0Pct ?? -1) >= t.wave0CrossedPct && (s.queuedBlueprints ?? 0) === 0,
    FUNNEL_CLIFF:
      (s.rejectionClusters ?? []).some(
        c => c.total >= t.rejectClusterMin && c.apps.length >= t.rejectClusterMinApps,
      ) ||
      (s.ubGaps ?? []).length > 0 ||
      (s.recallPct !== null && s.recallPct !== undefined && s.recallPct < t.lowRecallPct),
    BREADTH_CONVERSION_GAP: s.camGap || s.zeroClasses.length >= t.zeroClassMin,
    ARCH_DEBT_TRIPWIRE:
      (s.repeatPatchEscalations ?? []).length > 0 || (s.netLocDelta ?? 0) > t.maxNetLocDelta,
  }
  if (s.zeroClasses.length < t.zeroClassMin) s.zeroClasses = []
  const all = candidatePool(s, t, fired)
  const snoozedTopics = s.snoozedTopics ?? {}
  const candidates = rankCouncilCandidates(all, { snoozedTopics, nowMs, signals: s })
  const live = rankCouncilCandidates(all, { snoozedTopics, nowMs, signals: s, limit: Infinity })
  // A trigger fires only while it still has a non-snoozed candidate; runway pipelines any live topic.
  const triggers = Object.keys(fired).filter(
    k =>
      fired[k] && (k === 'RUNWAY_PIPELINING' ? live.length > 0 : live.some(c => c.trigger === k)),
  )
  const snoozed = [...new Set(all.map(c => c.topic))]
    .filter(tp => (isoMs(snoozedTopics[tp]) ?? 0) > nowMs)
    .sort()
  if (!triggers.length) return { ...yieldOn('no_triggers_fired'), snoozedTopics: snoozed }
  return {
    ...base,
    action: 'PROPOSE_NEXT_COUNCIL',
    reason: triggers[0],
    triggers,
    candidates,
    snoozedTopics: snoozed,
    signals: summary,
  }
}

// ---------------------------------------------------------------------------------------------
// IO collection
// ---------------------------------------------------------------------------------------------

function readJsonFile(path, flag) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw fail(`${flag}: cannot read JSON ${path} (${err.message})`, 2)
  }
}

/** Live pool probe with a short timeout; unavailability is reported, never silently treated as headroom. */
function probePool(probeErrors) {
  const script = join(SCRIPTS_DIR, 'pool-scheduler.mjs')
  try {
    const out = execFileSync(
      process.execPath,
      [script, 'status', '--json', '--ssh-timeout-ms', '1500'],
      {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        timeout: 6000,
      },
    )
    return JSON.parse(out)
  } catch (err) {
    probeErrors.push(`pool_status_unavailable:${err.code ?? 'error'}`)
    return null
  }
}

async function loadDeathMap(o, sources) {
  if (o.deathMapJson) {
    sources.deathMap = 'json'
    return { report: readJsonFile(o.deathMapJson, '--death-map-json'), mtimeMs: null }
  }
  if (!o.runsDir || o.skipProbe) return { report: null, mtimeMs: null }
  const { buildReport, discoverSqlite } = await import('./recall-death-map.mjs')
  const { found } = discoverSqlite(resolve(o.runsDir))
  if (!found.length) {
    sources.deathMap = 'runs-dir-empty'
    return { report: null, mtimeMs: null }
  }
  sources.deathMap = 'runs-dir'
  const mtimeMs = Math.max(...found.map(f => statSync(f.path).mtimeMs))
  return { report: await buildReport({ runsDir: o.runsDir }), mtimeMs }
}

/** Gather every gate input from host state; overrides (`o.overrides`) win for hermetic tests. */
export async function collectSignals(o) {
  const now = nowIso(o.now)
  const nowMs = Date.parse(now)
  const sources = { deathMap: 'none', pool: 'none', pulse: 'none', priorities: 'none' }
  const probeErrors = []
  const redLock = existsSync(o.redLockPath)
    ? {
        present: true,
        reason: readFileSync(o.redLockPath, 'utf8').split('\n')[0].trim().slice(0, 200) || null,
      }
    : { present: false, reason: null }
  if (redLock.present) return { now, redLock, sources, probeErrors }
  const ledger = loadLedger(o.ledgerPath)
  let prioritiesText = ''
  if (existsSync(o.prioritiesPath)) {
    prioritiesText = readFileSync(o.prioritiesPath, 'utf8')
    sources.priorities = 'file'
  }
  const pri = parsePrioritiesCouncilState(prioritiesText)
  const { report, mtimeMs } = await loadDeathMap(o, sources)
  const dm = report ? deathMapSignals(report) : null
  let pool = null
  if (o.poolJson) {
    pool = readJsonFile(o.poolJson, '--pool-json')
    sources.pool = 'json'
  } else if (!o.skipProbe) {
    pool = probePool(probeErrors)
    sources.pool = pool ? 'live' : 'unavailable'
  }
  let pulse = null
  if (o.pulseJson) {
    pulse = readJsonFile(o.pulseJson, '--pulse-json')
    sources.pulse = 'json'
  }
  const sweepCandidates = [isoMs(ledger.lastSweepAt), isoMs(dm?.generatedAt), mtimeMs].filter(
    v => v !== null,
  )
  const sweepMs = sweepCandidates.length ? Math.max(...sweepCandidates) : null
  let commits = null
  let sweepShaUnreachable = false
  if (o.overrides.nonTestCommitsSinceSweep === undefined && ledger.lastSweepSha) {
    try {
      commits = computeDelta(o.repo, ledger.lastSweepSha).nonTestCommits
    } catch (err) {
      sweepShaUnreachable = true
      probeErrors.push(`sweep_sha_unreachable:${err.exitCode ?? 'error'}`)
    }
  }
  const apps = [...new Set([...(dm?.appsCovered ?? []), ...ledger.appsCovered])].sort()
  const pick = (a, b) => (a !== null && a !== undefined ? a : (b ?? null))
  const topology = loadWarmFarmTopology()
  const ov = o.overrides
  return {
    now,
    redLock,
    activeCouncils: ov.activeCouncils ?? countActiveCouncils(pri, ledger),
    activePlanTitles: pri.plans.filter(p => !p.complete).map(p => `${p.id} ${p.title}`),
    activeWave0Pct: ov.activeWave0Pct ?? pri.activeWave0Pct,
    queuedBlueprints: ov.queuedBlueprints ?? pri.queuedBlueprints,
    headroomPct: headlessHeadroomPct(pool),
    hasTelemetry: dm !== null || ledger.lastSweepAt !== null,
    sweepAgeHours: sweepMs === null ? null : round1((nowMs - sweepMs) / HOUR_MS),
    nonTestCommitsSinceSweep: ov.nonTestCommitsSinceSweep ?? commits,
    sweepShaUnreachable,
    appsCovered: apps,
    recallPct: pick(dm?.recallPct, finiteOrNull(ledger.recallPct)),
    cleanTwinFp: pick(dm?.cleanTwinFp, finiteOrNull(ledger.cleanTwinFp)),
    rejectionClusters: dm?.rejectionClusters ?? [],
    ubGaps: dm?.ubGaps ?? [],
    camCompletionPct: pick(dm?.camCompletionPct, finiteOrNull(ledger.camCompletionPct)),
    confirmationConversionPct: pick(
      dm?.confirmationConversionPct,
      finiteOrNull(ledger.confirmationConversionPct),
    ),
    confirmedByVulnClass:
      dm?.confirmedByVulnClass ??
      (isObj(ledger.confirmedByVulnClass) ? ledger.confirmedByVulnClass : null),
    repeatPatchEscalations: Array.isArray(pulse?.repeatPatchEscalations)
      ? pulse.repeatPatchEscalations
      : [],
    netLocDelta: ov.netLocDelta ?? netLocAcrossCouncils(ledger),
    snoozedTopics: pruneSnoozes(ledger.snoozedTopics, nowMs),
    homeNodes: Object.fromEntries(CANONICAL_APPS.map(a => [a, homeNodeFor(topology, a)])),
    sources,
    probeErrors,
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

export function renderSummary(r) {
  const lines = [`next-council-gate: ${r.action} (${r.reason})`]
  if (r.action === 'REFRESH_DATA_FIRST') {
    lines.push(`  stale: ${r.staleReasons.join(', ')}`)
    lines.push(`  refresh: ${r.refreshPlan.map(p => `${p.app}@${p.node ?? '?'}`).join(' ')}`)
  }
  for (const c of r.candidates ?? []) {
    lines.push(
      `  #${c.rank} [${c.impactScore}] ${c.topic} — ${c.title} (${c.trigger}, ${c.leaseStatus})`,
    )
    for (const e of c.evidence.slice(0, 3)) lines.push(`      · ${e}`)
  }
  return lines.join('\n')
}

function jsonObject(raw, flag) {
  let v
  try {
    v = JSON.parse(raw)
  } catch (err) {
    throw fail(`${flag}: invalid JSON (${err.message})`)
  }
  if (!isObj(v)) throw fail(`${flag}: expected a JSON object`)
  return v
}

function numFlag(raw, flag, { min = 0, int = true } = {}) {
  if (raw === undefined) return undefined
  const n = Number(raw)
  if (!Number.isFinite(n) || (int && !Number.isInteger(n)) || n < min)
    throw fail(`${flag} must be ${int ? 'an integer' : 'a number'} >= ${min}`)
  return n
}

const OPTIONS = {
  json: { type: 'boolean', default: false },
  ledger: { type: 'string', default: join(STATE_DIR, 'next-council-ledger.json') },
  'red-lock': { type: 'string', default: join(GATE_DIR, 'main-red.lock') },
  priorities: { type: 'string', default: join(STATE_DIR, 'priorities.md') },
  repo: { type: 'string', default: '.' },
  'death-map-json': { type: 'string' },
  'runs-dir': { type: 'string' },
  'pool-json': { type: 'string' },
  'pulse-json': { type: 'string' },
  now: { type: 'string' },
  'skip-telemetry-probe': { type: 'boolean', default: false },
  'non-test-commits-since-sweep': { type: 'string' },
  'net-loc-delta': { type: 'string' },
  'active-councils': { type: 'string' },
  'active-wave0-pct': { type: 'string' },
  'queued-blueprints': { type: 'string' },
  'max-sweep-age-hours': { type: 'string' },
  'max-commits-since-sweep': { type: 'string' },
  'min-apps': { type: 'string' },
  'record-proposal': { type: 'string' },
  snooze: { type: 'string' },
  hours: { type: 'string', default: '24' },
  'mark-sweep': { type: 'string' },
  help: { type: 'boolean', short: 'h' },
}

export async function main(argv = process.argv.slice(2), out = s => process.stdout.write(s)) {
  try {
    const { values: v } = parseArgs({ args: argv, options: OPTIONS, strict: true })
    if (v.help) {
      out(`${readFileSync(fileURLToPath(import.meta.url), 'utf8').split('*/')[0]}*/\n`)
      return 0
    }
    const ledgerPath = resolve(v.ledger)
    const mutations = ['record-proposal', 'snooze', 'mark-sweep'].filter(k => v[k] !== undefined)
    if (mutations.length > 1) throw fail(`--${mutations.join(' / --')} are mutually exclusive`)
    let result
    if (v['record-proposal'] !== undefined) {
      const proposal = jsonObject(v['record-proposal'], '--record-proposal')
      result = recordProposal({ ledgerPath, proposal, now: v.now })
    } else if (v.snooze !== undefined) {
      const hours = numFlag(v.hours, '--hours', { min: 0, int: false })
      result = snoozeTopic({ ledgerPath, topic: v.snooze, hours, now: v.now })
    } else if (v['mark-sweep'] !== undefined) {
      const sweep = jsonObject(v['mark-sweep'], '--mark-sweep')
      result = markSweep({ ledgerPath, sweep, now: v.now })
    } else {
      const num = (flag, o) => numFlag(v[flag], `--${flag}`, o)
      const overrides = {
        nonTestCommitsSinceSweep: num('non-test-commits-since-sweep'),
        netLocDelta: num('net-loc-delta', { min: -Infinity }),
        activeCouncils: num('active-councils'),
        activeWave0Pct: num('active-wave0-pct', { int: false }),
        queuedBlueprints: num('queued-blueprints'),
      }
      const thresholds = Object.fromEntries(
        Object.entries({
          maxSweepAgeHours: num('max-sweep-age-hours', { int: false }),
          maxCommitsSinceSweep: num('max-commits-since-sweep'),
          minApps: num('min-apps'),
        }).filter(([, n]) => n !== undefined),
      )
      const opt = p => (p === undefined ? undefined : resolve(p))
      const signals = await collectSignals({
        now: v.now,
        repo: resolve(v.repo),
        ledgerPath,
        redLockPath: resolve(v['red-lock']),
        prioritiesPath: resolve(v.priorities),
        deathMapJson: opt(v['death-map-json']),
        runsDir: opt(v['runs-dir']),
        poolJson: opt(v['pool-json']),
        pulseJson: opt(v['pulse-json']),
        skipProbe: v['skip-telemetry-probe'],
        overrides,
      })
      result = {
        ...evaluateNextCouncilGate(signals, thresholds),
        sources: signals.sources,
        probeErrors: signals.probeErrors,
        ledger: ledgerPath,
      }
      if (!v.json) {
        out(`${renderSummary(result)}\n`)
        return 0
      }
    }
    out(`${JSON.stringify(result)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`next-council-gate: ${err.message}\n`)
    return err.exitCode ?? (String(err.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then(code => {
    process.exitCode = code
  })
}

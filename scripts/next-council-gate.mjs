#!/usr/bin/env node
/**
 * Next-council `$0` objective gate (`.agents/skills/next-council/SKILL.md` Step 1). Decides, with zero
 * LLM calls, whether the room pipelines the next recall architecture council (`PROPOSE_NEXT_COUNCIL`
 * + ranked top-3 slate), quietly refreshes warm-farm telemetry first (`REFRESH_DATA_FIRST`), or stays
 * 100% silent (`YIELD`). Never vibe-scheduled: every branch is a threshold on structured signals.
 *
 * Signals: `main-red.lock`, `priorities.md` `## Plan C<N>` sections (coding councils, Wave-0 %), the
 * next-council ledger (proposals, deliberating councils, snoozes, last warm-farm sweep),
 * `recall-death-map.mjs` JSON (reject clusters, UB gaps, coverage, clean-twin FP),
 * `pool-scheduler.mjs status --json` (headless headroom, weekly Claude quota), and
 * `parallel-pulse.sh --json` (`repeatPatchEscalations`). Pipeline full = `codingCouncils >= 3 ||
 * deliberatingCouncils >= 2` (`--max-coding-councils` / `--max-deliberating-councils`).
 * Diminishing returns (`RECOMMEND_TRAJECTORY_AUDIT`): completed-council recall snapshots plateau
 * (`--plateau-councils`, default 2) or complexity rises while recall stays flat -> the coordinator
 * runs `.agents/skills/trajectory-audit/SKILL.md` instead of another incremental seam council.
 * State: atomic JSON ledger `${KOVO_STATE_DIR:-~/.config/kovo}/next-council-ledger.json` (`--ledger`).
 * Usage: [--json] [--ledger p] [--red-lock p] [--priorities p] [--death-map-json p | --runs-dir d]
 *   [--pool-json p] [--pulse-json p] [--now iso] [--skip-telemetry-probe] [--plateau-councils n]
 *   [signal overrides...]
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
import { fail, isObj } from './lib/fingerprint-ledger.mjs'
import {
  cmpStr,
  councilTrajectory,
  countCouncils,
  evaluateTrajectoryAudit,
  finiteOrNull,
  HOUR_MS,
  isoMs,
  loadLedger,
  nowIso,
  parsePrioritiesCouncilState,
  pruneSnoozes,
  recordProposal,
  round1,
  markSweep,
  snoozeTopic,
  TRAJECTORY_AUDIT_TOPIC,
} from './lib/next-council-ledger.mjs'
import { baseApp, homeNodeFor, loadWarmFarmTopology } from './lib/warm-farm-topology.mjs'

export {
  countCouncils,
  emptyLedger,
  LEDGER_SCHEMA,
  loadLedger,
  markSweep,
  parsePrioritiesCouncilState,
  PROPOSAL_STATUSES,
  recordProposal,
  snoozeTopic,
  TRAJECTORY_AUDIT_TOPIC,
} from './lib/next-council-ledger.mjs'

export const SCHEMA = 'kovo.next-council-gate/v1'
/** The canonical 8-app warm-farm certification fleet. */
export const CANONICAL_APPS = Object.freeze([
  ...['formbricks', 'twenty', 'documenso', 'directus'],
  ...['chatwoot', 'label-studio', 'xwiki', 'grafana'],
])
export const CORE_VULN_CLASSES = Object.freeze([
  ...['authz', 'ssrf', 'ssti'],
  ...['sqli', 'file_upload', 'auth_state_machine'],
])
export const DEFAULT_THRESHOLDS = Object.freeze({
  /** Legacy combined cap, used only when a caller passes `activeCouncils` without the split counters. */
  maxActiveCouncils: 2,
  maxCodingCouncils: 3,
  maxDeliberatingCouncils: 2,
  /** Consumed share of the weekly Claude quota at which the gate yields (`claude_quota_guard`). */
  maxClaudeQuotaWeeklyPct: 60,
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
  /** Consecutive completed councils with non-increasing recallPct that recommend a trajectory audit. */
  plateauCouncils: 2,
})
export const TRAJECTORY_AUDIT_SKILL = '.agents/skills/trajectory-audit/SKILL.md'
const TOP_N = 3
const LOC_WINDOW_COUNCILS = 3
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

const sanitizeTopicPart = s =>
  String(s)
    .replace(/[^A-Za-z0-9_.:/-]/g, '_')
    .slice(0, 96)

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

/**
 * Consumed % of the weekly Claude quota from `pool-scheduler.mjs status --json`: an explicit
 * `claudeQuotaWeeklyPct` (consumed) wins, else `100 - usageQuota.weeklyPct` (pool reports remaining);
 * non-CLI `agy-usage-non-cli` snapshots never count.
 */
export function claudeQuotaWeeklyUsedPct(pool) {
  if (!isObj(pool)) return null
  const used = finiteOrNull(pool.claudeQuotaWeeklyPct)
  if (used !== null) return used
  // Antigravity IDE snapshots track the IDE's own quota, not `claude` CLI sessions (pool-disk-quota.mjs).
  if (pool.usageQuota?.source === 'agy-usage-non-cli') return null
  const remaining = finiteOrNull(pool.usageQuota?.weeklyPct)
  return remaining === null ? null : round1(100 - remaining)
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
  // Only coding councils hold file leases; read-only deliberation never blocks a cutover.
  const coding = s.codingCouncils ?? s.activeCouncils ?? 0
  if (
    coding > 0 &&
    (candidate.trigger === 'ARCH_DEBT_TRIPWIRE' || (key && activeText.includes(key)))
  )
    return 'WAIT_FOR_CUTOVER'
  return coding === 0 ? 'SAFE_TO_CODE_NOW' : 'SAFE_TO_PLAN_NOW'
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
 * branches strictly in the order YIELD -> REFRESH_DATA_FIRST -> RECOMMEND_TRAJECTORY_AUDIT ->
 * PROPOSE_NEXT_COUNCIL -> YIELD.
 */
export function evaluateNextCouncilGate(signals, thresholds = {}) {
  const t = { ...DEFAULT_THRESHOLDS, ...thresholds }
  const s = { ...signals }
  const nowMs = Date.parse(s.now)
  const base = { schema: SCHEMA, now: s.now }
  // Split counters are authoritative; a bare legacy `activeCouncils` keeps the old combined cap.
  const split = s.codingCouncils != null || s.deliberatingCouncils != null
  const coding = split ? (s.codingCouncils ?? 0) : null
  const deliberating = split ? (s.deliberatingCouncils ?? 0) : null
  const summary = {
    activeCouncils: split ? coding + deliberating : s.activeCouncils,
    codingCouncils: coding,
    deliberatingCouncils: deliberating,
    claudeQuotaWeeklyPct: finiteOrNull(s.claudeQuotaWeeklyPct),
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
  const full = split
    ? coding >= t.maxCodingCouncils || deliberating >= t.maxDeliberatingCouncils
    : s.activeCouncils >= t.maxActiveCouncils
  if (full) return yieldOn('council_pipeline_full')
  if ((summary.claudeQuotaWeeklyPct ?? -1) >= t.maxClaudeQuotaWeeklyPct)
    return yieldOn('claude_quota_guard')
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
  const trajectoryAudit = evaluateTrajectoryAudit({
    trajectory: s.councilTrajectory,
    plateauCouncils: t.plateauCouncils,
    recallPct: s.recallPct ?? null,
    netLocDelta: s.netLocDelta ?? null,
    archDebt: fired.ARCH_DEBT_TRIPWIRE,
    confirmedByVulnClass: classes,
    nonAuthzClasses: CORE_VULN_CLASSES.filter(c => c !== 'authz'),
    snoozeUntil: snoozedTopics[TRAJECTORY_AUDIT_TOPIC] ?? null,
    nowMs,
  })
  const candidates = rankCouncilCandidates(all, { snoozedTopics, nowMs, signals: s })
  const live = rankCouncilCandidates(all, { snoozedTopics, nowMs, signals: s, limit: Infinity })
  // A trigger fires only while it still has a non-snoozed candidate; runway pipelines any live topic.
  const triggers = Object.keys(fired).filter(
    k =>
      fired[k] && (k === 'RUNWAY_PIPELINING' ? live.length > 0 : live.some(c => c.trigger === k)),
  )
  const snoozed = [...new Set([...all.map(c => c.topic), TRAJECTORY_AUDIT_TOPIC])]
    .filter(tp => (isoMs(snoozedTopics[tp]) ?? 0) > nowMs)
    .sort()
  if (trajectoryAudit.recommended)
    return {
      ...base,
      action: 'RECOMMEND_TRAJECTORY_AUDIT',
      reason: trajectoryAudit.reasons[0],
      skill: TRAJECTORY_AUDIT_SKILL,
      instruction: `Run ${TRAJECTORY_AUDIT_SKILL}; hold incremental seam councils (candidates are context only).`,
      trajectoryAudit,
      triggers,
      candidates,
      snoozedTopics: snoozed,
      signals: summary,
    }
  if (!triggers.length)
    return { ...yieldOn('no_triggers_fired'), snoozedTopics: snoozed, trajectoryAudit }
  return {
    ...base,
    action: 'PROPOSE_NEXT_COUNCIL',
    reason: triggers[0],
    triggers,
    candidates,
    snoozedTopics: snoozed,
    signals: summary,
    trajectoryAudit,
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

/**
 * Council load signals. Split overrides (`--coding-councils` / `--deliberating-councils`) win per
 * counter; a lone legacy `--active-councils` keeps the combined counter (and its combined cap).
 */
function councilLoad(ov, counted) {
  const legacy = ov.codingCouncils === undefined && ov.deliberatingCouncils === undefined
  if (legacy && ov.activeCouncils !== undefined) return { activeCouncils: ov.activeCouncils }
  const codingCouncils = ov.codingCouncils ?? counted.codingCouncils
  const deliberatingCouncils = ov.deliberatingCouncils ?? counted.deliberatingCouncils
  return {
    activeCouncils: codingCouncils + deliberatingCouncils,
    codingCouncils,
    deliberatingCouncils,
  }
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
    ...councilLoad(ov, countCouncils(pri, ledger, nowMs)),
    claudeQuotaWeeklyPct: claudeQuotaWeeklyUsedPct(pool),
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
    councilTrajectory: councilTrajectory(ledger),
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
  if (r.action === 'RECOMMEND_TRAJECTORY_AUDIT')
    lines.push(`  trajectory-audit: ${r.trajectoryAudit.reasons.join(', ')} -> ${r.instruction}`)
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
  'coding-councils': { type: 'string' },
  'deliberating-councils': { type: 'string' },
  'max-coding-councils': { type: 'string' },
  'max-deliberating-councils': { type: 'string' },
  'active-wave0-pct': { type: 'string' },
  'queued-blueprints': { type: 'string' },
  'max-sweep-age-hours': { type: 'string' },
  'max-commits-since-sweep': { type: 'string' },
  'min-apps': { type: 'string' },
  'plateau-councils': { type: 'string' },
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
        codingCouncils: num('coding-councils'),
        deliberatingCouncils: num('deliberating-councils'),
        activeWave0Pct: num('active-wave0-pct', { int: false }),
        queuedBlueprints: num('queued-blueprints'),
      }
      const thresholds = Object.fromEntries(
        Object.entries({
          maxSweepAgeHours: num('max-sweep-age-hours', { int: false }),
          maxCommitsSinceSweep: num('max-commits-since-sweep'),
          minApps: num('min-apps'),
          plateauCouncils: num('plateau-councils', { min: 2 }),
          maxCodingCouncils: num('max-coding-councils', { min: 1 }),
          maxDeliberatingCouncils: num('max-deliberating-councils', { min: 1 }),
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

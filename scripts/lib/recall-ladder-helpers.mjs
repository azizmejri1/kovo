/**
 * Pure 5-stage recall-ladder projection (`$0` LLM, defensive QA recall funnel).
 *
 * Input: a `kovo.oracle-upper-bound` scorecard (`scripts/oracle-upper-bound.ts`, `UpperBoundCaseResult[]`)
 * plus an optional `kovo.recall-death-map` report (`scripts/recall-death-map.mjs` `buildReport` / `--json`).
 * Output: per-case stages `S1:discovered | S2:premise | S3:fixture_mint | S4:$0_confirm | clean_fp |
 * S5:flash_confirm | top_blocker` and aggregate counters. Shared by `scripts/recall-ladder.mjs` and
 * `scripts/shadow-warm-farm-sentinel.mjs` (one projection, zero duplicate logic).
 * Every emitted string is a sanitized code (`[A-Za-z0-9_.:-]`, <= 64 chars) or `redacted`.
 */
import { sanitizeCode } from '../recall-death-map.mjs'

export const LADDER_SCHEMA = 'kovo.recall-ladder.v1'
/** `$0` ceiling lift (vs the baseline) that justifies spending a live Flash wave. */
export const LIVE_WAVE_LIFT = 3
export const MAX_CODE_CHARS = 64
export const STAGES = Object.freeze(['S1', 'S2', 'S3', 'S4'])

/** Reject codes meaning the probe never reached productive data on the surface (S1 died). */
const DISCOVERY_CODES = new Set([
  'probe_not_ok_or_empty_data',
  'probe_not_2xx',
  'endpoint_not_found',
  'endpoint_not_discovered',
  'no_exchanges',
  'no_candidate_endpoint',
  'route_not_found',
])
const PREMISE_CODES = new Set([
  'missing_role_restriction_premise',
  'unverified_role_restriction_premise',
  'cross_tenant_denial_not_role_premise',
  'actor_role_not_below_required',
])
const FIXTURE_CODES = new Set([
  'no_victim_setup',
  'missing_victim_setup_exchange',
  'preflight_no_victim_setup',
  'preflight_victim_seed_slot_missing',
  'object_missing',
  'seed_not_2xx',
  'seed_lacks_canary',
])
const PREMISE_RE = /(?:^|_)premise(?:_|$)/
const FIXTURE_RE = /victim_setup|victim_seed|seed_slot/

/** Sanitized code (never a URL, path, header value or free text). */
export function code(value) {
  const s = sanitizeCode(value)
  return s === null ? null : s.slice(0, MAX_CODE_CHARS)
}

/** Exact `rejectedBy:failedStage` blocker, sanitized and capped at 64 chars. */
export function blockerCode(rejectedBy, failedStage) {
  const parts = [code(rejectedBy) ?? '-', code(failedStage) ?? '-']
  return parts.join(':').slice(0, MAX_CODE_CHARS)
}

/** Which of S1..S4 a reject-code set kills (first stage wins). */
export function deathStage(codes) {
  const list = codes.filter(c => typeof c === 'string')
  if (list.some(c => DISCOVERY_CODES.has(c))) return 'S1'
  if (list.some(c => PREMISE_CODES.has(c) || PREMISE_RE.test(c))) return 'S2'
  if (list.some(c => FIXTURE_CODES.has(c) || FIXTURE_RE.test(c))) return 'S3'
  return 'S4'
}

/** Death-map targets for `app`: exact label, then longest substring; clean twins only match `-clean` labels. */
export function deathMapTargetFor(report, app, variant) {
  const targets = Array.isArray(report?.targets) ? report.targets : []
  const a = String(app ?? '').toLowerCase()
  if (!a) return null
  const isClean = variant === 'clean'
  const pool = targets.filter(t => {
    const label = String(t?.target ?? '').toLowerCase()
    return label.includes(a) && /clean/.test(label.replace(a, '')) === isClean
  })
  const exact = pool.find(t => String(t.target).toLowerCase() === (isClean ? `${a}-clean` : a))
  if (exact) return exact
  return pool.sort((x, y) => String(x.target).length - String(y.target).length)[0] ?? null
}

/** S5 from the live run's death-map: vuln passes on >= 1 confirmed finding, clean twin on zero. */
function s5For(vuln, dmTarget) {
  if (!dmTarget || !Number.isFinite(Number(dmTarget.confirmed))) return 'unmeasured'
  const confirmed = Number(dmTarget.confirmed)
  return (vuln ? confirmed > 0 : confirmed === 0) ? 'pass' : 'fail'
}

/** Project one `UpperBoundCaseResult` onto the 5-stage ladder. */
export function projectCase(c, deathMap = null) {
  const vuln = c?.expectedConfirmed === true
  const base = {
    id: code(c?.id) ?? 'redacted',
    app: code(c?.app) ?? 'redacted',
    variant: c?.variant === 'clean' || !vuln ? 'clean' : 'vuln',
    oracleFamily: code(c?.oracleFamily),
  }
  const dmTarget = deathMap ? deathMapTargetFor(deathMap, c?.app, base.variant) : null
  if (c?.outcome !== 'ran') {
    return {
      ...base,
      skipped: true,
      s1Discovered: 'unknown',
      s2Premise: 'na',
      s3FixtureMint: 'na',
      s4Confirm: 'fail',
      cleanFp: false,
      s5FlashConfirm: 'unmeasured',
      deathStage: null,
      topBlocker: blockerCode('skipped', c?.skipReason ?? 'unknown'),
    }
  }
  const confirmed = c.confirmed === true
  const top = Array.isArray(c.topRejectedAttempts) ? c.topRejectedAttempts[0] : undefined
  const topBlocker = confirmed ? null : blockerCode(c.rejectedBy, c.failedStage)
  if (!vuln) {
    const s4Confirm = confirmed ? 'fail' : 'pass'
    return {
      ...base,
      skipped: false,
      s1Discovered: dmTarget ? (Number(dmTarget.harvested2xxOps) > 0 ? 'pass' : 'fail') : 'unknown',
      s2Premise: 'na',
      s3FixtureMint: 'na',
      s4Confirm,
      cleanFp: confirmed,
      s5FlashConfirm: s5For(false, dmTarget),
      deathStage: null,
      topBlocker: confirmed ? 'clean_fp' : null,
    }
  }
  if (confirmed) {
    return {
      ...base,
      skipped: false,
      s1Discovered: 'pass',
      s2Premise: 'pass',
      s3FixtureMint: 'pass',
      s4Confirm: 'pass',
      cleanFp: false,
      s5FlashConfirm: s5For(true, dmTarget),
      deathStage: null,
      topBlocker: null,
    }
  }
  const codes = [c.rejectedBy, c.failedStage, top?.reasonCode, top?.failedStage]
  let stage = deathStage(codes)
  const noAttempt = codes.every(x => !x || x === '-') && !(Number(c.verifyRejections) > 0) && !top
  const no2xx = dmTarget !== null && Number(dmTarget.harvested2xxOps) === 0
  if (noAttempt || no2xx) stage = 'S1'
  const after = (s, own) => (STAGES.indexOf(stage) < STAGES.indexOf(s) ? 'na' : own)
  return {
    ...base,
    skipped: false,
    s1Discovered: stage === 'S1' ? 'fail' : 'pass',
    s2Premise: after('S2', stage === 'S2' ? 'fail' : 'pass'),
    s3FixtureMint: after('S3', stage === 'S3' ? 'fail' : 'pass'),
    s4Confirm: 'fail',
    cleanFp: false,
    s5FlashConfirm: s5For(true, dmTarget),
    deathStage: stage,
    topBlocker: noAttempt ? 'no_attempt:-' : topBlocker,
  }
}

/** Baseline `$0` ceiling from a ladder report, a sentinel scorecard, or a raw upper-bound scorecard. */
export function baselineS4Ceiling(doc) {
  if (!doc || typeof doc !== 'object') return null
  const candidates = [
    doc.ladderSummary?.liftBaselineS4Ceiling,
    doc.s4Ceiling,
    doc.ladderSummary?.s4Ceiling,
    doc.ceiling?.vulnConfirmed,
  ]
  for (const v of candidates) if (Number.isFinite(v)) return Number(v)
  if (Array.isArray(doc.cases))
    return doc.cases.filter(
      c => c?.outcome === 'ran' && c.expectedConfirmed === true && c.confirmed === true,
    ).length
  return null
}

/** Lift vs baseline; `null` without a baseline (never triggers a live wave blindly). */
export function liftSignal(s4Ceiling, baselineS4) {
  if (!Number.isFinite(baselineS4)) return { milestoneLiftDelta: null, triggerLiveWave: false }
  const milestoneLiftDelta = s4Ceiling - baselineS4
  return { milestoneLiftDelta, triggerLiveWave: milestoneLiftDelta >= LIVE_WAVE_LIFT }
}

/** Aggregate counters over projected cases. */
export function aggregateLadder(cases, baselineS4 = null) {
  const ran = cases.filter(c => !c.skipped)
  const vulns = ran.filter(c => c.variant === 'vuln')
  const stageBottlenecks = Object.fromEntries(STAGES.map(s => [s, 0]))
  const blockers = new Map()
  for (const c of vulns) {
    if (c.deathStage) stageBottlenecks[c.deathStage]++
    if (c.topBlocker) blockers.set(c.topBlocker, (blockers.get(c.topBlocker) ?? 0) + 1)
  }
  const s4Ceiling = vulns.filter(c => c.s4Confirm === 'pass').length
  const gapApps = new Set(
    vulns.filter(c => c.s4Confirm === 'pass' && c.s5FlashConfirm === 'fail').map(c => c.app),
  )
  const measured = vulns.filter(c => c.s5FlashConfirm !== 'unmeasured')
  return {
    s4Ceiling,
    vulnTotal: vulns.length,
    cleanTotal: ran.length - vulns.length,
    cleanTwinFp: ran.filter(c => c.cleanFp).length,
    skipped: cases.length - ran.length,
    stageBottlenecks,
    topBlockers: [...blockers.entries()]
      .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
      .slice(0, 5)
      .map(([blocker, count]) => ({ blocker, count })),
    s5Measured: measured.length,
    s5Confirmed: measured.filter(c => c.s5FlashConfirm === 'pass').length,
    s4ToS5Gaps: [...gapApps].sort(),
    baselineS4Ceiling: Number.isFinite(baselineS4) ? baselineS4 : null,
    ...liftSignal(s4Ceiling, baselineS4),
  }
}

/** Full ladder: `{ schema, cases, aggregate }` from an upper-bound scorecard (+ optional death-map/baseline). */
export function buildLadder(ub, { deathMap = null, baseline = null } = {}) {
  const raw = Array.isArray(ub?.cases) ? ub.cases : []
  const cases = raw.map(c => projectCase(c, deathMap))
  return {
    schema: LADDER_SCHEMA,
    s5Source: deathMap ? 'death-map' : 'unmeasured',
    cases,
    aggregate: aggregateLadder(cases, baselineS4Ceiling(baseline)),
  }
}

/** Regression gate: clean-twin FP or `$0` ceiling drop vs baseline. */
export function ladderRegression(aggregate) {
  const reasons = []
  if (aggregate.cleanTwinFp > 0) reasons.push(`clean_twin_fp=${aggregate.cleanTwinFp}`)
  if (aggregate.baselineS4Ceiling !== null && aggregate.s4Ceiling < aggregate.baselineS4Ceiling)
    reasons.push(`s4_ceiling_drop=${aggregate.baselineS4Ceiling}->${aggregate.s4Ceiling}`)
  return { regression: reasons.length > 0, regressionReasons: reasons }
}

/**
 * Sentinel `ladderSummary`: the lift baseline carries forward across commits and resets only when a
 * live wave triggers, so `milestoneLiftDelta` measures accumulated `$0` lift since the last Flash wave.
 */
export function sentinelLadderSummary(ub, deathMapReport, previousCard) {
  const baseline = baselineS4Ceiling(previousCard)
  const { aggregate } = buildLadder(ub, { deathMap: deathMapReport })
  const lift = liftSignal(aggregate.s4Ceiling, baseline)
  return {
    s4Ceiling: aggregate.s4Ceiling,
    stageBottlenecks: aggregate.stageBottlenecks,
    topBlockers: aggregate.topBlockers,
    s4ToS5Gaps: aggregate.s4ToS5Gaps,
    milestoneLiftDelta: lift.milestoneLiftDelta,
    triggerLiveWave: lift.triggerLiveWave,
    liftBaselineS4Ceiling:
      lift.triggerLiveWave || baseline === null ? aggregate.s4Ceiling : baseline,
  }
}

const cell = v => (v === 'pass' ? 'PASS' : v === 'fail' ? 'FAIL' : v)

/** Concise markdown (<= 45 lines). */
export function renderLadderMarkdown(ladder, maxRows = 28) {
  const a = ladder.aggregate
  const b = a.stageBottlenecks
  const lines = [
    `### Recall ladder (${a.vulnTotal} vuln + ${a.cleanTotal} clean, $0 LLM, S5=${ladder.s5Source})`,
    `S4 ceiling ${a.s4Ceiling}/${a.vulnTotal} | cleanFp ${a.cleanTwinFp} | skipped ${a.skipped} | ` +
      `bottlenecks S1=${b.S1} S2=${b.S2} S3=${b.S3} S4=${b.S4} | lift ${a.milestoneLiftDelta ?? 'n/a'}` +
      `${a.triggerLiveWave ? ' TRIGGER_LIVE_WAVE' : ''}`,
    '',
    '| case | S1 | S2 | S3 | S4 | cleanFp | S5 | top_blocker |',
    '|---|---|---|---|---|---|---|---|',
  ]
  for (const c of ladder.cases.slice(0, maxRows)) {
    const gap = c.s4Confirm === 'pass' && c.s5FlashConfirm === 'fail' && c.variant === 'vuln'
    lines.push(
      `| ${c.id} | ${cell(c.s1Discovered)} | ${cell(c.s2Premise)} | ${cell(c.s3FixtureMint)} | ` +
        `${cell(c.s4Confirm)} | ${c.variant === 'clean' ? (c.cleanFp ? 'FP' : '0') : '-'} | ` +
        `${cell(c.s5FlashConfirm)}${gap ? ' GAP' : ''} | ${c.topBlocker ?? '-'} |`,
    )
  }
  if (ladder.cases.length > maxRows)
    lines.push(`| ... ${ladder.cases.length - maxRows} more | | | | | | | |`)
  if (a.s4ToS5Gaps.length)
    lines.push(
      '',
      `S4=PASS && S5=FAIL Flash conversion gaps: ${a.s4ToS5Gaps.slice(0, 8).join(', ')}`,
    )
  if (a.topBlockers.length)
    lines.push(`Top blockers: ${a.topBlockers.map(t => `${t.blocker}x${t.count}`).join(', ')}`)
  return lines.slice(0, 45).join('\n')
}

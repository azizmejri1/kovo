/**
 * Benchmarks v2 Gates G3 / G4 / G5 — synthetic-vs-real calibration tripwire, generalization evaluator, and
 * auto-saturation demotion over the append-only results ledger (`benchmarks/results/ledger.jsonl`).
 *
 *   G3  SRCR = Tier3_heldout / max(0.01, Tier2_heldout) on the latest paired milestone, the Tier 2 − Tier 3 drift
 *       gap, and per-vuln-family delta sign agreement across consecutive paired milestones. Any breach raises
 *       `SYNTHETIC_DRIFT_ALARM`; sign agreement < 60% over ≥ 2 paired milestones trips the kill criterion.
 *   G4  zero-FP clean twin (fail-closed on unmeasured twins), ≥ 40% non-TS share, ≤ 15pp polyglot parity,
 *       ≤ 15pp dev → frozen held-out generalization gap, and dual reporting (`--no-llm` floor AND agentic).
 *   G5  a pack at ≥ 95% recall for ≥ 2 consecutive runs is flagged `demote_to_floor` (a drop resets the streak).
 *
 * Pure and deterministic: no clock, no network, no `src/server/*` imports (front-door law). Ledger schema and
 * SRCR come from the one canonical grader (`scripts/lib/kovo-bench-grader.ts`).
 *
 * Row extensions: the v1 ledger row is aggregate-only. Calibration accepts two optional keys on top of it —
 * `vulnFamily` (marks a per-family recall row; aggregate rows omit it) and `pack` (G5 grouping; defaults to
 * `suite`). Rows without extensions are exactly `kovo-bench-ledger/v1` rows and round-trip unchanged.
 *
 * Defensive QA framing: only recall fractions, counts, and family/pack labels are read; no probe strings.
 */
import { existsSync, readFileSync } from 'node:fs'

import {
  MIN_BENCH_NON_TS_SHARE,
  computeSrcr,
  validateLedgerRow,
  type BenchMode,
  type BenchSplit,
  type KovoBenchLedgerRow,
} from './kovo-bench-grader.ts'

export const SYNTHETIC_DRIFT_ALARM = 'SYNTHETIC_DRIFT_ALARM'
export const G3_KILL_CRITERION = 'G3_KILL_CRITERION'

/** Approved thresholds from `benchmarks-v2-architecture.md` (G3/G4/G5). Percent-point bounds are inclusive. */
export const CALIBRATION_THRESHOLDS = Object.freeze({
  minSrcr: 0.5,
  maxDriftGapPp: 25,
  minSignAgreement: 0.8,
  minPairedFamilies: 3,
  killSignAgreement: 0.6,
  killMinPairedMilestones: 2,
  minNonTsShare: MIN_BENCH_NON_TS_SHARE,
  maxPolyglotDeltaPp: 15,
  maxGeneralizationGapPp: 15,
  saturationRecall: 0.95,
  saturationMinConsecutive: 2,
})

export type CalibrationThresholds = typeof CALIBRATION_THRESHOLDS

// ── Ledger rows (v1 + calibration extensions) ──

export interface CalibrationRowExtensions {
  /** Per-vuln-family recall row (e.g. `idor`, `sqli`). Absent on aggregate rows. */
  vulnFamily?: string
  /** G5 pack label; defaults to the row's `suite`. */
  pack?: string
}

export type CalibrationLedgerRow = KovoBenchLedgerRow & CalibrationRowExtensions

export const CALIBRATION_ROW_EXTENSION_KEYS = ['vulnFamily', 'pack'] as const

const LABEL_RE = /^[a-z0-9][a-z0-9_.-]{0,63}$/

/** Schema problems for one row (empty = valid): v1 ledger validation plus the optional extension keys. */
export function validateCalibrationRow(raw: unknown): string[] {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return ['row must be an object']
  const base: Record<string, unknown> = { ...(raw as Record<string, unknown>) }
  const issues: string[] = []
  for (const k of CALIBRATION_ROW_EXTENSION_KEYS) {
    if (!Object.hasOwn(base, k)) continue
    const v = base[k]
    if (typeof v !== 'string' || !LABEL_RE.test(v)) issues.push(`${k} must be a lowercase label`)
    delete base[k]
  }
  return [...validateLedgerRow(base), ...issues]
}

/** Parses ledger JSONL (blank and `#` lines skipped). Throws `ledger line N: …` on the first invalid line. */
export function parseCalibrationLedger(text: string): CalibrationLedgerRow[] {
  const rows: CalibrationLedgerRow[] = []
  const lines = text.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim()
    if (!line || line.startsWith('#')) continue
    let parsed: unknown
    try {
      parsed = JSON.parse(line)
    } catch {
      throw new Error(`ledger line ${i + 1}: invalid JSON`)
    }
    const issues = validateCalibrationRow(parsed)
    if (issues.length) throw new Error(`ledger line ${i + 1}: ${issues.join('; ')}`)
    rows.push(parsed as CalibrationLedgerRow)
  }
  return rows
}

export function readCalibrationLedger(path: string): CalibrationLedgerRow[] {
  return existsSync(path) ? parseCalibrationLedger(readFileSync(path, 'utf8')) : []
}

export function serializeCalibrationLedger(rows: readonly CalibrationLedgerRow[]): string {
  return rows.map((r) => JSON.stringify(r)).join('\n') + (rows.length ? '\n' : '')
}

// ── Shared helpers ──

const round2 = (n: number): number => Math.round(n * 100) / 100
const round1 = (n: number): number => Math.round(n * 10) / 10
const isNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const pp = (a: number, b: number): number => round1((a - b) * 100)
const EPS = 1e-9
const sign = (n: number): -1 | 0 | 1 => (n > EPS ? 1 : n < -EPS ? -1 : 0)

interface MilestoneSnapshot {
  milestone: string
  tier2: number | null
  tier3: number | null
  /** family → recall, per tier. */
  families2: Map<string, number>
  families3: Map<string, number>
}

/** Held-out milestone snapshots for one mode, in ledger (append) order of each gitSha's first appearance. */
function heldoutSnapshots(rows: readonly CalibrationLedgerRow[], mode: BenchMode): MilestoneSnapshot[] {
  const byMilestone = new Map<string, MilestoneSnapshot>()
  for (const r of rows) {
    if (r.split !== 'frozen_heldout' || r.mode !== mode || r.recall === null) continue
    if (r.tier !== 2 && r.tier !== 3) continue
    let s = byMilestone.get(r.gitSha)
    if (!s) {
      s = { milestone: r.gitSha, tier2: null, tier3: null, families2: new Map(), families3: new Map() }
      byMilestone.set(r.gitSha, s)
    }
    if (r.vulnFamily !== undefined) (r.tier === 2 ? s.families2 : s.families3).set(r.vulnFamily, r.recall)
    else if (r.tier === 2) s.tier2 = r.recall
    else s.tier3 = r.recall
  }
  return [...byMilestone.values()]
}

const isPaired = (s: MilestoneSnapshot): s is MilestoneSnapshot & { tier2: number; tier3: number } => s.tier2 !== null && s.tier3 !== null

// ── G3 — synthetic-vs-real calibration tripwire ──

export interface G3Options {
  /** Mode to calibrate. Default: `agentic` when it has a paired milestone, else `no_llm`. */
  mode?: BenchMode
  thresholds?: Partial<CalibrationThresholds>
}

export interface G3CalibrationResult {
  rule: 'G3'
  status: 'pass' | 'alarm' | 'unmeasured'
  alarm: boolean
  alarmName: typeof SYNTHETIC_DRIFT_ALARM | null
  killCriterionTriggered: boolean
  mode: BenchMode
  pairedMilestones: number
  latestMilestone: string | null
  tier2HeldoutRecall: number | null
  tier3HeldoutRecall: number | null
  srcr: number | null
  driftGapPp: number | null
  /** Fraction (0..1, 2dp) of non-zero family deltas whose Tier 2 and Tier 3 signs agree; null when none. */
  signAgreement: number | null
  /** Distinct families with at least one non-zero delta between consecutive paired milestones. */
  pairedFamilies: number
  familyDeltaCount: number
  disagreeingFamilies: string[]
  reasons: string[]
}

export function evaluateG3Calibration(rows: readonly CalibrationLedgerRow[], opts: G3Options = {}): G3CalibrationResult {
  const t = { ...CALIBRATION_THRESHOLDS, ...opts.thresholds }
  const pairedFor = (m: BenchMode) => heldoutSnapshots(rows, m).filter(isPaired)
  const mode: BenchMode = opts.mode ?? (pairedFor('agentic').length > 0 ? 'agentic' : 'no_llm')
  const paired = pairedFor(mode)
  const latest = paired.at(-1)
  const base: G3CalibrationResult = {
    rule: 'G3',
    status: 'unmeasured',
    alarm: false,
    alarmName: null,
    killCriterionTriggered: false,
    mode,
    pairedMilestones: paired.length,
    latestMilestone: latest?.milestone ?? null,
    tier2HeldoutRecall: latest?.tier2 ?? null,
    tier3HeldoutRecall: latest?.tier3 ?? null,
    srcr: null,
    driftGapPp: null,
    signAgreement: null,
    pairedFamilies: 0,
    familyDeltaCount: 0,
    disagreeingFamilies: [],
    reasons: [],
  }
  if (!latest) return { ...base, reasons: [`g3_unmeasured:no_paired_tier2_tier3_heldout_milestone:${mode}`] }

  // Per-family delta sign agreement across consecutive paired milestones.
  let agree = 0
  let total = 0
  const families = new Set<string>()
  const disagreeing = new Set<string>()
  for (let i = 1; i < paired.length; i++) {
    const prev = paired[i - 1]
    const cur = paired[i]
    for (const [family, r2] of cur.families2) {
      const r3 = cur.families3.get(family)
      const p2 = prev.families2.get(family)
      const p3 = prev.families3.get(family)
      if (r3 === undefined || p2 === undefined || p3 === undefined) continue
      const s2 = sign(r2 - p2)
      const s3 = sign(r3 - p3)
      if (s2 === 0 && s3 === 0) continue
      total++
      families.add(family)
      if (s2 === s3) agree++
      else disagreeing.add(family)
    }
  }
  const rawAgreement = total > 0 ? agree / total : null

  const srcr = computeSrcr(latest.tier3, latest.tier2)
  const driftGapPp = pp(latest.tier2, latest.tier3)
  const reasons: string[] = []
  if (srcr < t.minSrcr) reasons.push(`srcr_below_floor:${srcr}<${t.minSrcr}`)
  if (driftGapPp > t.maxDriftGapPp) reasons.push(`synthetic_real_gap:${driftGapPp}pp>${t.maxDriftGapPp}pp`)
  const agreementPct = rawAgreement === null ? null : round2(rawAgreement)
  if (rawAgreement !== null && families.size >= t.minPairedFamilies && rawAgreement < t.minSignAgreement) {
    reasons.push(`sign_agreement_below_floor:${agreementPct}<${t.minSignAgreement}:families=${families.size}`)
  }
  const kill = rawAgreement !== null && rawAgreement < t.killSignAgreement && paired.length >= t.killMinPairedMilestones
  if (kill) reasons.push(`kill_criterion:sign_agreement=${agreementPct}<${t.killSignAgreement}:milestones=${paired.length}`)
  const alarm = reasons.length > 0
  return {
    ...base,
    status: alarm ? 'alarm' : 'pass',
    alarm,
    alarmName: alarm ? SYNTHETIC_DRIFT_ALARM : null,
    killCriterionTriggered: kill,
    srcr,
    driftGapPp,
    signAgreement: agreementPct,
    pairedFamilies: families.size,
    familyDeltaCount: total,
    disagreeingFamilies: [...disagreeing].sort(),
    reasons,
  }
}

// ── G4 — zero-FP clean twin + polyglot parity + generalization gap + dual reporting ──

export interface G4GeneralizationSummary {
  fpCount: number
  cleanTwinFpCount: number
  unmeasuredCleanTwinRuns: number
  nonTsShare: number | null
  tsRecall: number | null
  nonTsRecall: number | null
  devRecall: number | null
  frozenHeldoutRecall: number | null
  /** `Execution --no-llm` deterministic floor recall. */
  noLlmFloorRecall: number | null
  /** `Execution` agentic recall. */
  agenticRecall: number | null
}

export interface G4GeneralizationResult {
  rule: 'G4'
  status: 'pass' | 'fail'
  polyglotDeltaPp: number | null
  generalizationGapPp: number | null
  reasons: string[]
}

/** Fail-closed: every missing or non-finite measurement is a failure, never a skip. */
export function evaluateG4Generalization(
  summary: G4GeneralizationSummary,
  thresholds: Partial<CalibrationThresholds> = {},
): G4GeneralizationResult {
  const t = { ...CALIBRATION_THRESHOLDS, ...thresholds }
  const reasons: string[] = []
  const count = (v: unknown, key: string, code: string): void => {
    if (!(Number.isInteger(v) && (v as number) >= 0)) reasons.push(`${key}_invalid`)
    else if ((v as number) > 0) reasons.push(`${code}:${v}`)
  }
  count(summary.fpCount, 'fp_count', 'fp_count_nonzero')
  count(summary.cleanTwinFpCount, 'clean_twin_fp_count', 'clean_twin_fp_nonzero')
  count(summary.unmeasuredCleanTwinRuns, 'unmeasured_clean_twin_runs', 'clean_twin_unmeasured')

  if (!isNum(summary.nonTsShare)) reasons.push('polyglot_share_unmeasured')
  else if (summary.nonTsShare < t.minNonTsShare) reasons.push(`polyglot_share_low:${summary.nonTsShare}<${t.minNonTsShare}`)

  let polyglotDeltaPp: number | null = null
  if (!isNum(summary.tsRecall) || !isNum(summary.nonTsRecall)) reasons.push('polyglot_parity_unmeasured')
  else {
    polyglotDeltaPp = Math.abs(pp(summary.tsRecall, summary.nonTsRecall))
    if (polyglotDeltaPp > t.maxPolyglotDeltaPp) reasons.push(`polyglot_delta:${polyglotDeltaPp}pp>${t.maxPolyglotDeltaPp}pp`)
  }

  let generalizationGapPp: number | null = null
  if (!isNum(summary.devRecall) || !isNum(summary.frozenHeldoutRecall)) reasons.push('generalization_gap_unmeasured')
  else {
    generalizationGapPp = pp(summary.devRecall, summary.frozenHeldoutRecall)
    if (generalizationGapPp > t.maxGeneralizationGapPp) reasons.push(`generalization_gap:${generalizationGapPp}pp>${t.maxGeneralizationGapPp}pp`)
  }

  if (!isNum(summary.noLlmFloorRecall)) reasons.push('dual_mode_required:no_llm_floor_missing')
  if (!isNum(summary.agenticRecall)) reasons.push('dual_mode_required:agentic_missing')
  return { rule: 'G4', status: reasons.length ? 'fail' : 'pass', polyglotDeltaPp, generalizationGapPp, reasons }
}

// ── G5 — auto-saturation demotion ──

export interface SaturationOptions {
  threshold?: number
  minConsecutive?: number
}

export interface SaturatedPack {
  pack: string
  split: BenchSplit
  mode: BenchMode
  consecutiveRuns: number
  latestRecall: number
  latestMilestone: string
  action: 'demote_to_floor'
}

/**
 * Trailing-streak saturation over aggregate rows, per (pack, split, mode), in ledger order. A run below the
 * threshold (or an unmeasured `null` recall) resets the streak, so only currently-saturated packs are flagged.
 */
export function detectSaturatedPacks(rows: readonly CalibrationLedgerRow[], opts: SaturationOptions = {}): SaturatedPack[] {
  const threshold = opts.threshold ?? CALIBRATION_THRESHOLDS.saturationRecall
  const minConsecutive = opts.minConsecutive ?? CALIBRATION_THRESHOLDS.saturationMinConsecutive
  const streaks = new Map<string, { pack: string; split: BenchSplit; mode: BenchMode; n: number; recall: number; milestone: string }>()
  for (const r of rows) {
    if (r.vulnFamily !== undefined) continue
    const pack = r.pack ?? r.suite
    const key = `${pack}\u0000${r.split}\u0000${r.mode}`
    const prev = streaks.get(key)
    const saturated = r.recall !== null && r.recall >= threshold
    streaks.set(key, {
      pack,
      split: r.split,
      mode: r.mode,
      n: saturated ? (prev?.n ?? 0) + 1 : 0,
      recall: r.recall ?? 0,
      milestone: r.gitSha,
    })
  }
  return [...streaks.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .filter(([, s]) => s.n >= minConsecutive)
    .map(([, s]) => ({
      pack: s.pack,
      split: s.split,
      mode: s.mode,
      consecutiveRuns: s.n,
      latestRecall: s.recall,
      latestMilestone: s.milestone,
      action: 'demote_to_floor' as const,
    }))
}

// ── Combined verdict ──

export interface CalibrationReport {
  schema: 'kovo-bench-calibration/v1'
  /** FAIL on any G3 alarm or G4 failure; UNMEASURED when G3 or G4 lacks evidence; PASS otherwise. */
  verdict: 'PASS' | 'FAIL' | 'UNMEASURED'
  alarms: string[]
  g3: G3CalibrationResult
  g4: G4GeneralizationResult | null
  saturation: SaturatedPack[]
  summary: string
}

export interface CalibrationReportOptions extends G3Options {
  saturation?: SaturationOptions
}

export function evaluateCalibrationReport(
  rows: readonly CalibrationLedgerRow[],
  g4Summary?: G4GeneralizationSummary,
  opts: CalibrationReportOptions = {},
): CalibrationReport {
  const g3 = evaluateG3Calibration(rows, opts)
  const g4 = g4Summary ? evaluateG4Generalization(g4Summary, opts.thresholds) : null
  const saturation = detectSaturatedPacks(rows, opts.saturation)
  const alarms: string[] = []
  if (g3.alarm) alarms.push(SYNTHETIC_DRIFT_ALARM)
  if (g3.killCriterionTriggered) alarms.push(G3_KILL_CRITERION)
  const verdict = g3.alarm || g4?.status === 'fail' ? 'FAIL' : g3.status === 'unmeasured' || !g4 ? 'UNMEASURED' : 'PASS'
  const fmt = (v: number | null, suffix = ''): string => (v === null ? 'n/a' : `${v}${suffix}`)
  const summary = [
    `calibration verdict=${verdict}`,
    `g3=${g3.status}`,
    `mode=${g3.mode}`,
    `srcr=${fmt(g3.srcr)}`,
    `gap=${fmt(g3.driftGapPp, 'pp')}`,
    `sign=${fmt(g3.signAgreement)}(families=${g3.pairedFamilies},milestones=${g3.pairedMilestones})`,
    `g4=${g4?.status ?? 'unmeasured'}`,
    `polyglot=${fmt(g4?.polyglotDeltaPp ?? null, 'pp')}`,
    `genGap=${fmt(g4?.generalizationGapPp ?? null, 'pp')}`,
    `saturated=${saturation.length}`,
    ...(alarms.length ? [`alarms=${alarms.join(',')}`] : []),
  ].join(' ')
  return { schema: 'kovo-bench-calibration/v1', verdict, alarms, g3, g4, saturation, summary }
}

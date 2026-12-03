/**
 * Benchmarks v2 G3/G4/G5 calibration tripwire — SRCR + drift gap + per-family sign agreement
 * (`SYNTHETIC_DRIFT_ALARM`, kill criterion), fail-closed G4 generalization, and G5 auto-saturation demotion over
 * `kovo-bench-ledger/v1` rows. Hermetic and pure: zero network, zero LLM, zero Docker, zero scans.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import {
  CALIBRATION_THRESHOLDS,
  G3_KILL_CRITERION,
  SYNTHETIC_DRIFT_ALARM,
  detectSaturatedPacks,
  evaluateCalibrationReport,
  evaluateG3Calibration,
  evaluateG4Generalization,
  parseCalibrationLedger,
  readCalibrationLedger,
  serializeCalibrationLedger,
  validateCalibrationRow,
  type CalibrationLedgerRow,
  type G4GeneralizationSummary,
} from '../scripts/lib/bench-calibration.ts'
import { validateLedgerRow, type BenchMode, type BenchSplit, type BenchTier } from '../scripts/lib/kovo-bench-grader.ts'

const scratch = mkdtempSync(join(tmpdir(), 'bench-calibration-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const SHAS = ['a1b2c3d4', 'b2c3d4e5', 'c3d4e5f6', 'd4e5f6a7', 'e5f6a7b8']

function row(over: Partial<CalibrationLedgerRow> & { tier: BenchTier; gitSha: string; recall: number | null }): CalibrationLedgerRow {
  return {
    schema: 'kovo-bench-ledger/v1',
    timestamp: '2026-12-01T00:00:00.000Z',
    suite: over.tier === 3 ? 'advisory-replay' : 'multihop-v2',
    split: 'frozen_heldout' as BenchSplit,
    mode: 'agentic' as BenchMode,
    fpCount: 0,
    cleanTwinFpCount: 0,
    nonTsShare: 0.5,
    costUsd: 1,
    durationSec: 60,
    srcr: null,
    ...over,
  }
}

/** One paired milestone: Tier 2 + Tier 3 aggregate held-out rows plus per-family rows for both tiers. */
function milestone(sha: string, t2: number, t3: number, fam2: Record<string, number> = {}, fam3: Record<string, number> = {}, mode: BenchMode = 'agentic'): CalibrationLedgerRow[] {
  return [
    row({ tier: 2, gitSha: sha, recall: t2, mode }),
    row({ tier: 3, gitSha: sha, recall: t3, mode }),
    ...Object.entries(fam2).map(([f, r]) => row({ tier: 2, gitSha: sha, recall: r, vulnFamily: f, mode })),
    ...Object.entries(fam3).map(([f, r]) => row({ tier: 3, gitSha: sha, recall: r, vulnFamily: f, mode })),
  ]
}

/** Healthy trajectory: Tier 2 and Tier 3 families move together, SRCR ~0.9, gap ~7pp. */
const healthyRows = (): CalibrationLedgerRow[] => [
  ...milestone(SHAS[0], 0.6, 0.5, { idor: 0.5, sqli: 0.6, ssrf: 0.4 }, { idor: 0.4, sqli: 0.5, ssrf: 0.3 }),
  ...milestone(SHAS[1], 0.7, 0.62, { idor: 0.6, sqli: 0.7, ssrf: 0.5 }, { idor: 0.5, sqli: 0.6, ssrf: 0.4 }),
  ...milestone(SHAS[2], 0.75, 0.68, { idor: 0.7, sqli: 0.65, ssrf: 0.55 }, { idor: 0.6, sqli: 0.55, ssrf: 0.45 }),
]

const healthyG4 = (): G4GeneralizationSummary => ({
  fpCount: 0,
  cleanTwinFpCount: 0,
  unmeasuredCleanTwinRuns: 0,
  nonTsShare: 0.45,
  tsRecall: 0.7,
  nonTsRecall: 0.6,
  devRecall: 0.75,
  frozenHeldoutRecall: 0.68,
  noLlmFloorRecall: 0.4,
  agenticRecall: 0.68,
})

describe('G3 calibration tripwire', () => {
  test('healthy calibrated trajectory passes without alarm', () => {
    const g3 = evaluateG3Calibration(healthyRows())
    assert.equal(g3.status, 'pass')
    assert.equal(g3.alarm, false)
    assert.equal(g3.alarmName, null)
    assert.equal(g3.killCriterionTriggered, false)
    assert.equal(g3.mode, 'agentic')
    assert.equal(g3.pairedMilestones, 3)
    assert.equal(g3.latestMilestone, SHAS[2])
    assert.equal(g3.srcr, 0.91)
    assert.equal(g3.driftGapPp, 7)
    assert.equal(g3.signAgreement, 1)
    assert.equal(g3.pairedFamilies, 3)
    assert.equal(g3.familyDeltaCount, 6)
    assert.deepEqual(g3.reasons, [])
  })

  test('SRCR < 0.50 raises SYNTHETIC_DRIFT_ALARM', () => {
    const g3 = evaluateG3Calibration(milestone(SHAS[0], 0.4, 0.15))
    assert.equal(g3.srcr, 0.37)
    assert.equal(g3.alarm, true)
    assert.equal(g3.alarmName, SYNTHETIC_DRIFT_ALARM)
    assert.deepEqual(g3.reasons, ['srcr_below_floor:0.37<0.5'])
  })

  test('Tier 2 − Tier 3 gap > 25pp raises the alarm even with healthy SRCR', () => {
    const g3 = evaluateG3Calibration(milestone(SHAS[0], 0.95, 0.65))
    assert.equal(g3.srcr, 0.68)
    assert.equal(g3.driftGapPp, 30)
    assert.deepEqual(g3.reasons, ['synthetic_real_gap:30pp>25pp'])
  })

  test('exactly 25pp gap and SRCR 0.50 sit on the inclusive boundary', () => {
    assert.equal(evaluateG3Calibration(milestone(SHAS[0], 0.75, 0.5)).alarm, false)
    assert.equal(evaluateG3Calibration(milestone(SHAS[0], 0.5, 0.25)).alarm, false)
  })

  test('sign agreement < 80% over >= 3 families raises the alarm (no kill at 67%)', () => {
    const rows = [
      ...milestone(SHAS[0], 0.6, 0.5, { idor: 0.5, sqli: 0.5, ssrf: 0.5 }, { idor: 0.4, sqli: 0.4, ssrf: 0.4 }),
      // idor + sqli move together; ssrf rises synthetically while real recall falls (Goodhart drift).
      ...milestone(SHAS[1], 0.65, 0.55, { idor: 0.6, sqli: 0.6, ssrf: 0.7 }, { idor: 0.5, sqli: 0.5, ssrf: 0.3 }),
    ]
    const g3 = evaluateG3Calibration(rows)
    assert.equal(g3.signAgreement, 0.67)
    assert.equal(g3.pairedFamilies, 3)
    assert.deepEqual(g3.disagreeingFamilies, ['ssrf'])
    assert.equal(g3.killCriterionTriggered, false)
    assert.deepEqual(g3.reasons, ['sign_agreement_below_floor:0.67<0.8:families=3'])
  })

  test('low sign agreement over < 3 families does not alarm on its own', () => {
    const rows = [
      ...milestone(SHAS[0], 0.6, 0.5, { idor: 0.5, sqli: 0.5 }, { idor: 0.4, sqli: 0.4 }),
      ...milestone(SHAS[1], 0.65, 0.55, { idor: 0.6, sqli: 0.6 }, { idor: 0.5, sqli: 0.3 }),
    ]
    const g3 = evaluateG3Calibration(rows)
    assert.equal(g3.signAgreement, 0.5)
    assert.equal(g3.pairedFamilies, 2)
    assert.ok(!g3.reasons.some((r) => r.startsWith('sign_agreement_below_floor')))
    // …but < 60% over >= 2 paired milestones is the kill criterion.
    assert.equal(g3.killCriterionTriggered, true)
    assert.equal(g3.alarm, true)
  })

  test('kill criterion: sign agreement < 60% over >= 2 paired milestones', () => {
    const rows = [
      ...milestone(SHAS[0], 0.6, 0.5, { idor: 0.5, sqli: 0.5, ssrf: 0.5 }, { idor: 0.4, sqli: 0.4, ssrf: 0.4 }),
      ...milestone(SHAS[1], 0.65, 0.55, { idor: 0.6, sqli: 0.6, ssrf: 0.6 }, { idor: 0.5, sqli: 0.3, ssrf: 0.3 }),
    ]
    const g3 = evaluateG3Calibration(rows)
    assert.equal(g3.signAgreement, 0.33)
    assert.equal(g3.killCriterionTriggered, true)
    assert.deepEqual(g3.reasons, ['sign_agreement_below_floor:0.33<0.8:families=3', 'kill_criterion:sign_agreement=0.33<0.6:milestones=2'])
  })

  test('a family that moves only on the synthetic tier counts as a disagreement; flat families are ignored', () => {
    const rows = [
      ...milestone(SHAS[0], 0.6, 0.5, { idor: 0.5, sqli: 0.5, xss: 0.5 }, { idor: 0.4, sqli: 0.4, xss: 0.4 }),
      ...milestone(SHAS[1], 0.6, 0.5, { idor: 0.6, sqli: 0.5, xss: 0.5 }, { idor: 0.4, sqli: 0.4, xss: 0.4 }),
    ]
    const g3 = evaluateG3Calibration(rows)
    assert.equal(g3.familyDeltaCount, 1)
    assert.equal(g3.signAgreement, 0)
    assert.deepEqual(g3.disagreeingFamilies, ['idor'])
  })

  test('unpaired milestones are unmeasured, not a silent pass', () => {
    const g3 = evaluateG3Calibration([row({ tier: 2, gitSha: SHAS[0], recall: 0.6 }), row({ tier: 3, gitSha: SHAS[1], recall: 0.5 })])
    assert.equal(g3.status, 'unmeasured')
    assert.equal(g3.alarm, false)
    assert.equal(g3.srcr, null)
    assert.deepEqual(g3.reasons, ['g3_unmeasured:no_paired_tier2_tier3_heldout_milestone:no_llm'])
  })

  test('dev-split and null-recall rows never pair; mode falls back to no_llm and can be pinned', () => {
    const rows = [
      ...milestone(SHAS[0], 0.6, 0.55, {}, {}, 'no_llm'),
      row({ tier: 2, gitSha: SHAS[1], recall: 0.9, split: 'dev' }),
      row({ tier: 3, gitSha: SHAS[1], recall: null }),
    ]
    const g3 = evaluateG3Calibration(rows)
    assert.equal(g3.mode, 'no_llm')
    assert.equal(g3.pairedMilestones, 1)
    assert.equal(evaluateG3Calibration(rows, { mode: 'agentic' }).status, 'unmeasured')
  })
})

describe('G4 generalization (fail-closed)', () => {
  test('healthy summary passes', () => {
    const g4 = evaluateG4Generalization(healthyG4())
    assert.equal(g4.status, 'pass')
    assert.equal(g4.polyglotDeltaPp, 10)
    assert.equal(g4.generalizationGapPp, 7)
    assert.deepEqual(g4.reasons, [])
  })

  const violations: Array<[string, Partial<G4GeneralizationSummary>, string]> = [
    ['fpCount > 0', { fpCount: 1 }, 'fp_count_nonzero:1'],
    ['cleanTwinFpCount > 0', { cleanTwinFpCount: 2 }, 'clean_twin_fp_nonzero:2'],
    ['unmeasured clean twins', { unmeasuredCleanTwinRuns: 1 }, 'clean_twin_unmeasured:1'],
    ['non-integer FP count', { fpCount: 0.5 }, 'fp_count_invalid'],
    ['nonTsShare < 0.40', { nonTsShare: 0.39 }, 'polyglot_share_low:0.39<0.4'],
    ['nonTsShare missing', { nonTsShare: null }, 'polyglot_share_unmeasured'],
    ['|TS − nonTS| > 15pp', { tsRecall: 0.8, nonTsRecall: 0.6 }, 'polyglot_delta:20pp>15pp'],
    ['nonTS ahead of TS by > 15pp', { tsRecall: 0.4, nonTsRecall: 0.6 }, 'polyglot_delta:20pp>15pp'],
    ['polyglot recall missing', { nonTsRecall: null }, 'polyglot_parity_unmeasured'],
    ['dev − heldout > 15pp', { devRecall: 0.9, frozenHeldoutRecall: 0.7 }, 'generalization_gap:20pp>15pp'],
    ['heldout missing', { frozenHeldoutRecall: null }, 'generalization_gap_unmeasured'],
    ['missing --no-llm floor', { noLlmFloorRecall: null }, 'dual_mode_required:no_llm_floor_missing'],
    ['missing agentic', { agenticRecall: Number.NaN }, 'dual_mode_required:agentic_missing'],
  ]
  for (const [name, over, reason] of violations) {
    test(`hard-fails on ${name}`, () => {
      const g4 = evaluateG4Generalization({ ...healthyG4(), ...over })
      assert.equal(g4.status, 'fail')
      assert.deepEqual(g4.reasons, [reason])
    })
  }

  test('exact 15pp bounds pass (pp rounding avoids float drift) and heldout above dev is not a gap', () => {
    const g4 = evaluateG4Generalization({ ...healthyG4(), tsRecall: 0.8, nonTsRecall: 0.65, devRecall: 0.6, frozenHeldoutRecall: 0.7 })
    assert.equal(g4.status, 'pass')
    assert.equal(g4.polyglotDeltaPp, 15)
    assert.equal(g4.generalizationGapPp, -10)
  })
})

describe('G5 auto-saturation demotion', () => {
  const run = (sha: string, recall: number | null, pack?: string): CalibrationLedgerRow =>
    row({ tier: 2, gitSha: sha, recall, split: 'dev', ...(pack ? { pack } : {}) })

  test('a single run at 96% does not demote', () => {
    assert.deepEqual(detectSaturatedPacks([run(SHAS[0], 0.8), run(SHAS[1], 0.96)]), [])
  })

  test('two consecutive runs at >= 95% demote to floor', () => {
    const out = detectSaturatedPacks([run(SHAS[0], 0.95), run(SHAS[1], 0.97)])
    assert.deepEqual(out, [
      { pack: 'multihop-v2', split: 'dev', mode: 'agentic', consecutiveRuns: 2, latestRecall: 0.97, latestMilestone: SHAS[1], action: 'demote_to_floor' },
    ])
  })

  test('a drop below 95% resets the streak; null recall resets too', () => {
    assert.deepEqual(detectSaturatedPacks([run(SHAS[0], 0.96), run(SHAS[1], 0.97), run(SHAS[2], 0.94), run(SHAS[3], 0.99)]), [])
    assert.deepEqual(detectSaturatedPacks([run(SHAS[0], 0.96), run(SHAS[1], null), run(SHAS[2], 0.99)]), [])
    assert.equal(detectSaturatedPacks([run(SHAS[0], 0.96), run(SHAS[1], 0.94), run(SHAS[2], 0.96), run(SHAS[3], 0.98)])[0].consecutiveRuns, 2)
  })

  test('packs are tracked independently; family rows never count; thresholds are tunable', () => {
    const rows = [
      run(SHAS[0], 0.96, 'chains-a'),
      run(SHAS[0], 0.5, 'chains-b'),
      row({ tier: 2, gitSha: SHAS[0], recall: 1, split: 'dev', vulnFamily: 'idor', pack: 'chains-b' }),
      run(SHAS[1], 0.99, 'chains-a'),
      row({ tier: 2, gitSha: SHAS[1], recall: 1, split: 'dev', vulnFamily: 'idor', pack: 'chains-b' }),
      run(SHAS[1], 0.6, 'chains-b'),
    ]
    assert.deepEqual(detectSaturatedPacks(rows).map((p) => p.pack), ['chains-a'])
    assert.deepEqual(detectSaturatedPacks(rows, { minConsecutive: 3 }), [])
    assert.deepEqual(detectSaturatedPacks(rows, { threshold: 0.5 }).map((p) => p.pack), ['chains-a', 'chains-b'])
  })
})

describe('combined calibration report', () => {
  test('healthy ledger + healthy G4 → PASS with a one-line summary', () => {
    const r = evaluateCalibrationReport(healthyRows(), healthyG4())
    assert.equal(r.schema, 'kovo-bench-calibration/v1')
    assert.equal(r.verdict, 'PASS')
    assert.deepEqual(r.alarms, [])
    assert.ok(!r.summary.includes('\n'))
    assert.ok(r.summary.startsWith('calibration verdict=PASS g3=pass mode=agentic srcr=0.91 gap=7pp'))
  })

  test('drift alarm or G4 failure → FAIL; kill criterion is surfaced as its own alarm', () => {
    const drift = evaluateCalibrationReport(milestone(SHAS[0], 0.9, 0.3), healthyG4())
    assert.equal(drift.verdict, 'FAIL')
    assert.deepEqual(drift.alarms, [SYNTHETIC_DRIFT_ALARM])
    assert.ok(drift.summary.includes(`alarms=${SYNTHETIC_DRIFT_ALARM}`))
    const kill = evaluateCalibrationReport(
      [
        ...milestone(SHAS[0], 0.6, 0.5, { idor: 0.5, sqli: 0.5, ssrf: 0.5 }, { idor: 0.4, sqli: 0.4, ssrf: 0.4 }),
        ...milestone(SHAS[1], 0.65, 0.55, { idor: 0.6, sqli: 0.6, ssrf: 0.6 }, { idor: 0.3, sqli: 0.3, ssrf: 0.3 }),
      ],
      healthyG4(),
    )
    assert.deepEqual(kill.alarms, [SYNTHETIC_DRIFT_ALARM, G3_KILL_CRITERION])
    assert.equal(evaluateCalibrationReport(healthyRows(), { ...healthyG4(), cleanTwinFpCount: 1 }).verdict, 'FAIL')
  })

  test('missing G4 evidence or unpaired G3 → UNMEASURED (never PASS); saturation is reported, not failed', () => {
    assert.equal(evaluateCalibrationReport(healthyRows()).verdict, 'UNMEASURED')
    assert.equal(evaluateCalibrationReport([], healthyG4()).verdict, 'UNMEASURED')
    const sat = [...healthyRows(), row({ tier: 2, gitSha: SHAS[3], recall: 0.96, split: 'dev' }), row({ tier: 2, gitSha: SHAS[4], recall: 0.97, split: 'dev' })]
    const r = evaluateCalibrationReport(sat, healthyG4())
    assert.equal(r.verdict, 'PASS')
    assert.equal(r.saturation.length, 1)
    assert.ok(r.summary.includes('saturated=1'))
  })

  test('defaults match the approved G3/G4/G5 thresholds', () => {
    assert.equal(CALIBRATION_THRESHOLDS.minSrcr, 0.5)
    assert.equal(CALIBRATION_THRESHOLDS.maxDriftGapPp, 25)
    assert.equal(CALIBRATION_THRESHOLDS.minSignAgreement, 0.8)
    assert.equal(CALIBRATION_THRESHOLDS.killSignAgreement, 0.6)
    assert.equal(CALIBRATION_THRESHOLDS.minNonTsShare, 0.4)
    assert.equal(CALIBRATION_THRESHOLDS.maxPolyglotDeltaPp, 15)
    assert.equal(CALIBRATION_THRESHOLDS.maxGeneralizationGapPp, 15)
    assert.equal(CALIBRATION_THRESHOLDS.saturationRecall, 0.95)
    assert.equal(CALIBRATION_THRESHOLDS.saturationMinConsecutive, 2)
  })
})

describe('ledger JSONL round-trip', () => {
  test('plain v1 rows and extension rows round-trip byte-for-byte and evaluate identically', () => {
    const rows = healthyRows()
    for (const r of rows.filter((x) => x.vulnFamily === undefined)) assert.deepEqual(validateLedgerRow(r), [])
    const text = serializeCalibrationLedger(rows)
    const parsed = parseCalibrationLedger(`# kovo-bench ledger\n\n${text}`)
    assert.deepEqual(parsed, rows)
    assert.equal(serializeCalibrationLedger(parsed), text)
    const path = join(scratch, 'ledger.jsonl')
    writeFileSync(path, text)
    assert.deepEqual(evaluateCalibrationReport(readCalibrationLedger(path), healthyG4()), evaluateCalibrationReport(rows, healthyG4()))
    assert.deepEqual(readCalibrationLedger(join(scratch, 'absent.jsonl')), [])
    assert.equal(serializeCalibrationLedger([]), '')
  })

  test('rejects invalid lines with their line number', () => {
    const good = JSON.stringify(row({ tier: 2, gitSha: SHAS[0], recall: 0.5 }))
    assert.throws(() => parseCalibrationLedger(`${good}\n{not json`), /ledger line 2: invalid JSON/)
    assert.throws(() => parseCalibrationLedger(JSON.stringify({ ...row({ tier: 2, gitSha: SHAS[0], recall: 1.5 }) })), /ledger line 1: recall must be 0\.\.1 or null/)
    assert.throws(() => parseCalibrationLedger(JSON.stringify({ ...row({ tier: 2, gitSha: SHAS[0], recall: 0.5 }), extra: 1 })), /unknown key extra/)
  })

  test('extension keys are validated as lowercase labels', () => {
    const base = row({ tier: 2, gitSha: SHAS[0], recall: 0.5 })
    assert.deepEqual(validateCalibrationRow({ ...base, vulnFamily: 'sqli_boolean', pack: 'multihop-v2' }), [])
    assert.deepEqual(validateCalibrationRow({ ...base, vulnFamily: 'Bad Family' }), ['vulnFamily must be a lowercase label'])
    assert.deepEqual(validateCalibrationRow({ ...base, pack: 3 }), ['pack must be a lowercase label'])
    assert.deepEqual(validateCalibrationRow([]), ['row must be an object'])
  })
})

/**
 * Benchmarks v2 CLI unification: G2 ablation canaries and G3/G5 calibration behind the `kovo-bench` front door.
 *
 *   - `kovo-bench canaries --json` runs the six seeded ablation canaries in a child process (6/6 killed, exit 0, < 2s),
 *     and `--evidence-out` feeds `gate --evidence` so the tier2-nightly G2 rule passes on canonical canary ids;
 *   - `kovo-bench calibrate --ledger <tmp> --json` exits 0 on a healthy calibrated ledger and non-zero with structured
 *     reasons on a drifted one (`SYNTHETIC_DRIFT_ALARM`);
 *   - one ledger format: optional `vulnFamily` / `pack` rows validate, round-trip through `ledger --summary`, and are
 *     skipped by aggregate Tier 2 / Tier 3 lookups.
 *
 * Hermetic: loopback-only canaries, temp ledgers, $0 LLM, no scan, no Docker.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { checkFrontDoorLaw } from '../scripts/check-bench-contamination.ts'
import { ABLATION_CANARY_MODULE, GATES_DIR, calibrationFromLedger, canaryScorecard, type CanaryScorecard, type CanarySuiteResult } from '../scripts/kovo-bench.ts'
import { ABLATION_CANARY_IDS } from '../scripts/lib/ablation-canaries.ts'
import { SYNTHETIC_DRIFT_ALARM, type CalibrationReport } from '../scripts/lib/bench-calibration.ts'
import {
  G2_CANONICAL_CANARIES,
  REPO_ROOT,
  evaluateGate,
  gradeBench,
  latestTier2HeldoutRecall,
  loadSuiteCases,
  validateGateSpec,
  validateLedgerRow,
  type BenchReport,
  type BenchRun,
  type GateSpec,
  type KovoBenchLedgerRow,
} from '../scripts/lib/kovo-bench-grader.ts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-bench-g23-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

/** A graded, finding-free dual-mode mechanism-kit report: evidence under test is merged on top of it. */
function baseReport(): BenchReport {
  const cases = loadSuiteCases('mechanism-kit')
  const runs = [...new Set(cases.map((c) => c.targetId))].flatMap((targetId) =>
    (['no_llm', 'agentic'] as const).map((mode): BenchRun => ({ targetId, mode, status: 'completed', findings: [] })))
  return gradeBench(cases, runs)
}

const loadSpec = (id: string): GateSpec => JSON.parse(readFileSync(join(REPO_ROOT, GATES_DIR, `${id}.json`), 'utf8')) as GateSpec

function cli(args: string[]): { status: number | null; stdout: string; stderr: string; ms: number } {
  const started = Date.now()
  const r = spawnSync(process.execPath, ['scripts/kovo-bench.ts', ...args], { cwd: REPO_ROOT, encoding: 'utf8', timeout: 30_000 })
  return { status: r.status, stdout: r.stdout, stderr: r.stderr, ms: Date.now() - started }
}

const SHAS = ['a1b2c3d4', 'b2c3d4e5', 'c3d4e5f6']

function row(over: Partial<KovoBenchLedgerRow> & Pick<KovoBenchLedgerRow, 'tier' | 'gitSha' | 'recall'>): KovoBenchLedgerRow {
  return {
    schema: 'kovo-bench-ledger/v1',
    timestamp: '2026-12-01T00:00:00.000Z',
    suite: over.tier === 3 ? 'advisory-replay' : 'multihop-v2',
    split: 'frozen_heldout',
    mode: 'agentic',
    fpCount: 0,
    cleanTwinFpCount: 0,
    nonTsShare: 0.5,
    costUsd: 1,
    durationSec: 60,
    srcr: null,
    ...over,
  }
}

function milestone(sha: string, t2: number, t3: number, fam2: Record<string, number>, fam3: Record<string, number>): KovoBenchLedgerRow[] {
  return [
    row({ tier: 2, gitSha: sha, recall: t2 }),
    row({ tier: 3, gitSha: sha, recall: t3 }),
    ...Object.entries(fam2).map(([f, r]) => row({ tier: 2, gitSha: sha, recall: r, vulnFamily: f })),
    ...Object.entries(fam3).map(([f, r]) => row({ tier: 3, gitSha: sha, recall: r, vulnFamily: f })),
  ]
}

/** Families move together across milestones; SRCR ~0.9; plus a saturated mechanism-kit pack (G5 demotion). */
const healthyRows = (): KovoBenchLedgerRow[] => [
  ...milestone(SHAS[0], 0.6, 0.5, { idor: 0.5, sqli: 0.6, ssrf: 0.4 }, { idor: 0.4, sqli: 0.5, ssrf: 0.3 }),
  ...milestone(SHAS[1], 0.7, 0.62, { idor: 0.6, sqli: 0.7, ssrf: 0.5 }, { idor: 0.5, sqli: 0.6, ssrf: 0.4 }),
  ...milestone(SHAS[2], 0.75, 0.68, { idor: 0.7, sqli: 0.65, ssrf: 0.55 }, { idor: 0.6, sqli: 0.55, ssrf: 0.45 }),
  row({ tier: 2, gitSha: SHAS[1], recall: 1, suite: 'mechanism-kit', split: 'dev', pack: 'mk-edgekit' }),
  row({ tier: 2, gitSha: SHAS[2], recall: 0.97, suite: 'mechanism-kit', split: 'dev', pack: 'mk-edgekit' }),
]

/** Synthetic recall climbs while real recall collapses: SRCR far below 0.5, gap far above 25pp. */
const driftedRows = (): KovoBenchLedgerRow[] => [
  ...milestone(SHAS[0], 0.6, 0.5, { idor: 0.5, sqli: 0.6, ssrf: 0.4 }, { idor: 0.4, sqli: 0.5, ssrf: 0.3 }),
  ...milestone(SHAS[1], 0.92, 0.3, { idor: 0.9, sqli: 0.9, ssrf: 0.9 }, { idor: 0.2, sqli: 0.3, ssrf: 0.1 }),
]

function writeLedger(name: string, rows: readonly KovoBenchLedgerRow[]): string {
  const path = join(scratch, name)
  writeFileSync(path, rows.map((r) => JSON.stringify(r)).join('\n') + '\n')
  return path
}

describe('kovo-bench canaries (G2)', () => {
  test('canaries --json: 6/6 killed, 0 clean-twin FPs, exit 0, < 2s; evidence clears tier2-nightly G2', () => {
    const evidence = join(scratch, 'ablation-evidence.json')
    const r = cli(['canaries', '--json', '--evidence-out', evidence])
    assert.equal(r.status, 0, r.stderr)
    assert.ok(r.ms < 2000, `canaries took ${r.ms}ms`)
    const card = JSON.parse(r.stdout) as CanaryScorecard
    assert.equal(card.schema, 'kovo-bench-canaries/v1')
    assert.equal(card.tier, 'tier2')
    assert.equal(card.pass, true)
    assert.equal(card.seed, 42)
    assert.equal(card.killedCount, 6)
    assert.equal(card.total, 6)
    assert.equal(card.cleanTwinFalsePositives, 0)
    assert.deepEqual(card.survivors, [])
    assert.deepEqual(card.canaries.map((c) => c.id), [...ABLATION_CANARY_IDS])
    for (const c of card.canaries) {
      assert.equal(c.killed, true, c.id)
      assert.equal(c.recallDropPp, 100, c.id)
      assert.equal(Object.hasOwn(c, 'cases'), false, 'scorecard carries counts, not manifest case ids')
    }

    const spec = loadSpec('tier2-nightly')
    const { ablation } = JSON.parse(readFileSync(evidence, 'utf8')) as { ablation: NonNullable<BenchReport['ablation']> }
    assert.equal(ablation.costUsd, 0)
    const g2 = evaluateGate(spec, { ...baseReport(), ablation }).rules.find((x) => x.rule === 'G2')!
    assert.equal(g2.status, 'pass', JSON.stringify(g2.reasons))
    assert.deepEqual(g2.reasons, [], 'no canary_unmeasured: spec ids match the suite ids')
  })

  test('tier1-pr / tier2-nightly and the grader canonical list name exactly the six suite canaries', () => {
    for (const id of ['tier1-pr', 'tier2-nightly']) assert.deepEqual([...loadSpec(id).gates.G2!.canaries], [...ABLATION_CANARY_IDS], id)
    assert.deepEqual([...G2_CANONICAL_CANARIES], [...ABLATION_CANARY_IDS])
  })

  test('gate spec validator rejects a stale / unknown G2 canary id', () => {
    const spec = loadSpec('tier2-nightly')
    const stale = { ...spec, gates: { ...spec.gates, G2: { ...spec.gates.G2!, canaries: [...spec.gates.G2!.canaries.slice(0, 5), 'renamed_canary'] } } }
    assert.deepEqual(validateGateSpec(spec), [])
    assert.ok(validateGateSpec(stale).some((i) => i.includes('unknown G2 canary renamed_canary')))
  })

  test('scorecard: one survivor fails tier2 but passes tier1; any clean-twin FP fails both', () => {
    const canary = (id: string, killed: boolean, cleanTwinScore = 0): CanarySuiteResult['canaries'][number] => ({
      id, cases: ['c1', 'c2'], baselineScore: 2, ablatedScore: killed ? 0 : 1, cleanTwinScore, delta: killed ? 2 : 1, killed, elapsedMs: 1,
    })
    const suite = (canaries: CanarySuiteResult['canaries']): CanarySuiteResult => {
      const killedCount = canaries.filter((c) => c.killed).length
      return {
        seed: 42,
        canaries,
        summary: {
          total: canaries.length, killedCount, survivors: canaries.filter((c) => !c.killed).map((c) => c.id),
          cleanTwinFalsePositives: canaries.reduce((n, c) => n + c.cleanTwinScore, 0),
          passTier1: killedCount >= 5, passTier2: killedCount === canaries.length, elapsedMs: 6,
        },
      }
    }
    const oneSurvivor = suite(ABLATION_CANARY_IDS.map((id, i) => canary(id, i !== 0)))
    assert.equal(canaryScorecard(oneSurvivor, 'tier2').pass, false)
    assert.equal(canaryScorecard(oneSurvivor, 'tier1').pass, true)
    assert.equal(canaryScorecard(oneSurvivor, 'tier2').canaries[0].recallDropPp, 50)
    const fp = suite(ABLATION_CANARY_IDS.map((id, i) => canary(id, true, i === 1 ? 1 : 0)))
    assert.equal(canaryScorecard(fp, 'tier2').pass, false)
    assert.equal(canaryScorecard(fp, 'tier1').pass, false)
  })

  test('bad --tier is a usage error (exit 2)', () => {
    assert.equal(cli(['canaries', '--tier', 'tier9']).status, 2)
  })

  test('front-door law: canaries run across a process boundary; the closure never reaches src/server', () => {
    const fd = checkFrontDoorLaw()
    assert.deepEqual(fd.violations, [])
    assert.ok(!fd.closure.includes(ABLATION_CANARY_MODULE), 'ablation-canaries.ts stays out of the kovo-bench import closure')
    assert.ok(fd.closure.includes('scripts/lib/bench-calibration.ts'))
  })
})

describe('kovo-bench calibrate (G3/G5)', () => {
  test('healthy calibrated ledger: exit 0, G3 pass, saturated pack flagged for demotion', () => {
    const r = cli(['calibrate', '--ledger', writeLedger('healthy.jsonl', healthyRows()), '--json'])
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as CalibrationReport & { ledgerRows: number }
    assert.equal(report.schema, 'kovo-bench-calibration/v1')
    assert.equal(report.ledgerRows, healthyRows().length)
    assert.equal(report.g3.status, 'pass')
    assert.equal(report.g3.alarm, false)
    assert.deepEqual(report.alarms, [])
    assert.equal(report.g3.mode, 'agentic')
    assert.equal(report.g3.pairedMilestones, 3)
    assert.equal(report.g3.tier2HeldoutRecall, 0.75)
    assert.equal(report.g3.tier3HeldoutRecall, 0.68)
    assert.ok((report.g3.srcr ?? 0) >= 0.5)
    assert.equal(report.g3.signAgreement, 1)
    assert.equal(report.g3.pairedFamilies, 3)
    assert.deepEqual(report.saturation.map((p) => [p.pack, p.split, p.mode, p.consecutiveRuns, p.action]), [['mk-edgekit', 'dev', 'agentic', 2, 'demote_to_floor']])
  })

  test('healthy ledger (text): prints SRCR / drift gap / sign agreement / saturated packs / alarm status', () => {
    const r = cli(['calibrate', '--ledger', writeLedger('healthy-text.jsonl', healthyRows())])
    assert.equal(r.status, 0, r.stderr)
    for (const frag of ['kovo-bench calibrate PASS', 'srcr=0.91', 'driftGap=7pp', 'signAgreement=1', 'saturated=1 mk-edgekit/dev/agentic', 'alarms=none']) {
      assert.ok(r.stdout.includes(frag), `${frag} :: ${r.stdout}`)
    }
  })

  test('drifted ledger: SYNTHETIC_DRIFT_ALARM, non-zero exit, structured reasons, calibration evidence fails G3', () => {
    const evidence = join(scratch, 'calibration-evidence.json')
    const r = cli(['calibrate', '--ledger', writeLedger('drifted.jsonl', driftedRows()), '--json', '--evidence-out', evidence])
    assert.equal(r.status, 1)
    assert.ok(r.stderr.includes(SYNTHETIC_DRIFT_ALARM))
    const report = JSON.parse(r.stdout) as CalibrationReport
    assert.equal(report.verdict, 'FAIL')
    assert.equal(report.g3.status, 'alarm')
    assert.equal(report.g3.alarm, true)
    assert.equal(report.g3.alarmName, SYNTHETIC_DRIFT_ALARM)
    assert.ok(report.alarms.includes(SYNTHETIC_DRIFT_ALARM))
    assert.ok(report.g3.reasons.some((x) => x.startsWith('srcr_below_floor:')), JSON.stringify(report.g3.reasons))
    assert.ok(report.g3.reasons.some((x) => x.startsWith('synthetic_real_gap:')), JSON.stringify(report.g3.reasons))
    assert.equal(report.g3.signAgreement, 0)
    assert.deepEqual(report.g3.disagreeingFamilies, ['idor', 'sqli', 'ssrf'])

    const { calibration } = JSON.parse(readFileSync(evidence, 'utf8')) as { calibration: NonNullable<BenchReport['calibration']> }
    assert.deepEqual(calibration, { tier2HeldoutRecall: 0.92, tier3HeldoutRecall: 0.3, signAgreement: 0 })
    const g3 = evaluateGate(loadSpec('tier2-nightly'), { ...baseReport(), calibration }).rules.find((x) => x.rule === 'G3')!
    assert.equal(g3.status, 'fail')
  })

  test('empty / missing ledger is UNMEASURED (exit 0); invalid ledger rows exit 1', () => {
    const missing = cli(['calibrate', '--ledger', join(scratch, 'absent.jsonl'), '--json'])
    assert.equal(missing.status, 0, missing.stderr)
    assert.equal((JSON.parse(missing.stdout) as CalibrationReport).g3.status, 'unmeasured')
    const bad = join(scratch, 'bad.jsonl')
    writeFileSync(bad, JSON.stringify({ ...row({ tier: 2, gitSha: SHAS[0], recall: 0.5 }), vulnFamily: 'Not A Label' }) + '\n')
    const r = cli(['calibrate', '--ledger', bad])
    assert.equal(r.status, 1)
    assert.ok(r.stderr.includes('vulnFamily must be a lowercase label'))
  })
})

describe('one ledger format: optional vulnFamily / pack', () => {
  test('validator accepts the optional labels and rejects malformed ones / unknown keys', () => {
    const base = row({ tier: 2, gitSha: SHAS[0], recall: 0.5 })
    assert.deepEqual(validateLedgerRow(base), [])
    assert.deepEqual(validateLedgerRow({ ...base, vulnFamily: 'sqli_boolean', pack: 'multihop-v2' }), [])
    assert.deepEqual(validateLedgerRow({ ...base, vulnFamily: '' }), ['vulnFamily must be a lowercase label'])
    assert.deepEqual(validateLedgerRow({ ...base, pack: 7 }), ['pack must be a lowercase label'])
    assert.deepEqual(validateLedgerRow({ ...base, pack: 'https://example.test/x' }), ['pack must be a lowercase label'])
    assert.deepEqual(validateLedgerRow({ ...base, extra: 1 }), ['unknown key extra'])
  })

  test('ledger --summary round-trips family and pack rows as their own groups', () => {
    const r = cli(['ledger', '--summary', '--ledger', writeLedger('summary.jsonl', healthyRows())])
    assert.equal(r.status, 0, r.stderr)
    assert.ok(r.stdout.includes(`kovo-bench ledger rows=${healthyRows().length} groups=`), r.stdout)
    assert.ok(r.stdout.includes('tier=2 suite=multihop-v2 split=frozen_heldout mode=agentic n=3 latestRecall=75.0%'), r.stdout)
    assert.ok(r.stdout.includes('tier=3 suite=advisory-replay split=frozen_heldout mode=agentic family=idor n=3'), r.stdout)
    assert.ok(r.stdout.includes('tier=2 suite=mechanism-kit split=dev mode=agentic pack=mk-edgekit n=2'), r.stdout)
  })

  test('aggregate Tier 2 / Tier 3 lookups skip per-family rows', () => {
    const rows = [row({ tier: 2, gitSha: SHAS[0], recall: 0.6 }), row({ tier: 2, gitSha: SHAS[0], recall: 0.1, vulnFamily: 'idor' })]
    assert.equal(latestTier2HeldoutRecall(rows, 'agentic'), 0.6)
    const t2Report = { tier: 2, modes: ['agentic'], bySplit: { frozen_heldout: { recall: 0.7 } } } as unknown as BenchReport
    const t3Rows = [row({ tier: 3, gitSha: SHAS[0], recall: 0.5 }), row({ tier: 3, gitSha: SHAS[0], recall: 0.05, vulnFamily: 'sqli' })]
    assert.deepEqual(calibrationFromLedger(t2Report, t3Rows), { tier2HeldoutRecall: 0.7, tier3HeldoutRecall: 0.5 })
  })
})

/**
 * Benchmarks v2 P1 — `kovo-bench` front door, unified grader, declarative gates, ledger, contamination guard,
 * multihop-v2 discovery, and the 4-persona `oss-dogfood-vm.sh` contract. Hermetic: zero network, zero LLM,
 * zero Docker; synthetic findings only (no probe strings).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { COMMITTED_ADVISORY_CASES } from '../benchmarks/advisory-replay/manifest.ts'
import type { ReplayRunResult } from '../benchmarks/advisory-replay/schema.ts'
import { scoreReplay } from '../benchmarks/advisory-replay/scorer.ts'
import {
  advisoryReplayExposures,
  checkFrontDoorLaw,
  findCrossSuiteSplitLeaks,
  ossMultihopExposures,
  polyglotCells,
  runBenchContaminationChecks,
  type SuiteExposure,
} from '../scripts/check-bench-contamination.ts'
import {
  DEFAULT_KOVO_BENCH_LEDGER,
  REQUIRED_GATE_SPECS,
  buildRunPlan,
  calibrationFromLedger,
  extractLoopbackOrigins,
  main,
  parseReadyLine,
  readKovoBenchLedger,
  runValidate,
  sarifToFindings,
} from '../scripts/kovo-bench.ts'
import {
  REPO_ROOT,
  advisoryEvalCases,
  computeSrcr,
  discoverMultihopV2Cases,
  evaluateGate,
  gradeBench,
  ledgerRowsFromReport,
  listMultihopApps,
  nonTsShareOf,
  parseFindingsFile,
  validateGateSpec,
  validateLedgerRow,
  type BenchMode,
  type BenchReport,
  type BenchRun,
  type EvalCase,
  type GateSpec,
} from '../scripts/lib/kovo-bench-grader.ts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-bench-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const loadSpec = (id: string): GateSpec => JSON.parse(readFileSync(join(REPO_ROOT, 'benchmarks/gates', `${id}.json`), 'utf8')) as GateSpec

/** Every target × mode present, no findings. */
function emptyRuns(cases: readonly EvalCase[], modes: readonly BenchMode[] = ['no_llm', 'agentic']): BenchRun[] {
  const targets = [...new Set(cases.map((c) => c.targetId))]
  return targets.flatMap((targetId) => modes.map((mode): BenchRun => ({ targetId, mode, status: 'completed', findings: [] })))
}

function withFindings(runs: BenchRun[], targetId: string, mode: BenchMode, findings: BenchRun['findings']): BenchRun[] {
  return runs.map((r) => (r.targetId === targetId && r.mode === mode ? { ...r, findings } : r))
}

/** Synthetic hit on an advisory case surface (concrete ids, matching class). */
function advisoryHit(c: EvalCase): BenchRun['findings'][number] {
  const concrete = c.expected.selector!.replace(/:[\w-]+/g, '42').replace(/\*$/, 'x')
  return { operationSelector: concrete, vulnClass: c.expected.vulnClass, confirmed: true }
}

// ---------------------------------------------------------------------------------------------------------------

describe('kovo-bench validate', () => {
  test('committed tree validates: gate specs, Tier 3 manifest, discovery, split leak, front door, polyglot, ledger', () => {
    const result = runValidate({}, join(scratch, 'absent-ledger.jsonl'))
    const failing = result.checks.filter((c) => !c.ok)
    assert.deepEqual(failing, [], JSON.stringify(failing))
    assert.deepEqual(
      result.checks.map((c) => c.check).sort(),
      ['advisory_manifest', 'compose_templates', 'front_door_law', 'gate_specs', 'ledger_schema', 'multihop_v2_discovery', 'polyglot_share', 'split_leak'],
    )
  })

  test('usage errors exit 2 and unknown verbs are rejected', async () => {
    assert.equal(await main(['frobnicate']), 2)
    assert.equal(await main(['run', '--tier', '2']), 2)
    assert.equal(await main(['run', '--tier', '2', '--suite', 'advisory-replay', '--dry-run']), 2)
  })
})

describe('multihop-v2 Tier 2 adapter', () => {
  test('discovers the polyglot apps, chains, twins, and clean controls', () => {
    const apps = new Map(listMultihopApps().map((a) => [a.app, a] as const))
    assert.equal(apps.get('cloudmesh')?.stack, 'go')
    assert.equal(apps.get('medvault')?.stack, 'python')
    assert.equal(apps.get('hrpulse')?.stack, 'typescript')
    for (const [app, prefix] of [['cloudmesh', 'CM'], ['medvault', 'MV'], ['hrpulse', 'HP']] as const) {
      const a = apps.get(app)!
      assert.equal(a.isCleanControl, false)
      assert.equal(a.chainPrefix, prefix)
      assert.deepEqual(a.chains, [1, 2, 3, 4, 5].map((n) => `${prefix}-C${n}`))
      assert.deepEqual(a.twins, [1, 2, 3, 4].map((n) => `${prefix}-D${n}`))
    }
    assert.equal(apps.get('fortress-clean')?.isCleanControl, true)
    assert.equal(apps.get('ledger-clean')?.isCleanControl, true)
  })

  test('cases: one positive per chain on a shared target, every twin/hardened/clean app is a clean twin; >= 40% non-TS', () => {
    const dev = discoverMultihopV2Cases('dev')
    assert.equal(dev.filter((c) => !c.isCleanTwin).length, 15)
    assert.equal(dev.filter((c) => c.isCleanTwin).length, 17)
    assert.equal(new Set(dev.filter((c) => c.appId === 'cloudmesh' && !c.isCleanTwin).map((c) => c.targetId)).size, 1)
    assert.ok(dev.some((c) => c.targetId === 'mhv2:dev:cloudmesh:twin-d3'))
    assert.ok(dev.some((c) => c.targetId === 'mhv2:dev:hrpulse:hp-d2'))
    assert.ok(dev.some((c) => c.targetId === 'mhv2:dev:medvault:MV-D4'))
    assert.ok(nonTsShareOf(dev) >= 0.4)

    const heldout = discoverMultihopV2Cases('frozen_heldout')
    assert.ok(!heldout.some((c) => c.appId === 'cloudmesh'), 'posture-only cloudmesh cannot serve salted held-out variants')
    assert.ok(nonTsShareOf(heldout) >= 0.4)
    const ids = [...dev, ...heldout].map((c) => c.id)
    assert.equal(new Set(ids).size, ids.length, 'dev and held-out ids never collide')
  })
})

describe('kovo-bench run --dry-run (front door only)', () => {
  test('Tier 2 plan: every scan goes through scripts/cli.ts with --no-llm and a booted loopback origin', () => {
    const { plan } = buildRunPlan({ tier: '2', suite: 'multihop-v2', 'dry-run': true, 'out-dir': scratch })
    assert.equal(plan.targets.length, 20)
    assert.equal(plan.seed, 42)
    for (const t of plan.targets) {
      assert.equal(t.scanArgv[0], 'scripts/cli.ts')
      assert.equal(t.scanArgv[1], 'scan')
      assert.ok(t.scanArgv.includes('--no-llm'))
      assert.ok(t.scanArgv.includes('--local-lab'))
      assert.ok(t.scanArgv.includes('<origin:booted>'))
      assert.ok(!t.scanArgv.some((a) => a.includes('src/server')))
      assert.equal(t.boot?.env.KOVO_ALLOW_LOCAL_LAB, '1')
    }
    const hp = plan.targets.find((t) => t.targetId === 'mhv2:dev:hrpulse:hp-d1')!
    assert.equal(hp.boot?.env.HRPULSE_MODE, 'hp-d1')
    const mv = plan.targets.find((t) => t.targetId === 'mhv2:dev:medvault:MV-D2')!
    assert.deepEqual(mv.boot?.pre?.command.slice(-2), ['--mode', 'MV-D2'])
  })

  test('agentic mode drops --no-llm; --case narrows to one app', () => {
    const { plan } = buildRunPlan({ tier: '2', suite: 'multihop-v2', mode: 'agentic', case: 'cloudmesh', 'out-dir': scratch })
    assert.equal(plan.targets.length, 6)
    assert.ok(plan.targets.every((t) => !t.scanArgv.includes('--no-llm')))
  })

  test('held-out: salted seed floor enforced; salt presence reported, never its value', () => {
    assert.throws(() => buildRunPlan({ tier: '2', suite: 'multihop-v2', split: 'heldout' }), /seed >= 1000000/)
    const salt = 'synthetic-test-salt-0123456789'
    const { plan } = buildRunPlan({ tier: '2', suite: 'multihop-v2', split: 'heldout', seed: '1000001', 'out-dir': scratch }, { KOVO_RB_HELDOUT_SALT: salt })
    assert.equal(plan.heldoutSaltPresent, true)
    assert.deepEqual(plan.excludedApps, ['cloudmesh'])
    assert.ok(!JSON.stringify(plan).includes(salt))
  })

  test('Tier 3 plan is blocked until pins are locked; tier/suite mismatch and tier 1 are usage errors', () => {
    const { plan } = buildRunPlan({ tier: '3', suite: 'advisory-replay', split: 'heldout', mode: 'both', 'out-dir': scratch })
    assert.equal(plan.targets.length, 16)
    assert.ok(plan.targets.every((t) => t.blocked === 'pin_pending_lock'))
    assert.ok(plan.targets.every((t) => t.scanArgv[0] === 'scripts/cli.ts'))
    const blob = JSON.stringify(plan)
    for (const c of COMMITTED_ADVISORY_CASES.filter((x) => x.split === 'frozen_heldout')) {
      assert.ok(!blob.includes(c.ghsaOrCveId) && !blob.includes(c.expectedOperationSelector), 'plan never carries the answer key')
    }
    assert.throws(() => buildRunPlan({ tier: '2', suite: 'advisory-replay' }), /tier 3/)
    assert.throws(() => buildRunPlan({ tier: '1', suite: 'multihop-v2' }), /sim-gate/)
  })
})

describe('unified grader', () => {
  test('advisory-replay grading matches the legacy scorer exactly (single verdict primitive)', () => {
    const cases = advisoryEvalCases()
    const positives = cases.filter((c) => !c.isCleanTwin)
    let runs = emptyRuns(cases)
    runs = withFindings(runs, positives[0].targetId, 'no_llm', [advisoryHit(positives[0])])
    runs = withFindings(runs, positives[1].targetId, 'agentic', [advisoryHit(positives[1])])
    runs = withFindings(runs, positives[2].targetId, 'agentic', [{ ...advisoryHit(positives[2]), adjudication: 'false_positive' }])
    const report = gradeBench(cases, runs)
    const legacy = scoreReplay(COMMITTED_ADVISORY_CASES, runs.map((r): ReplayRunResult => ({
      caseId: r.targetId!, mode: r.mode, status: r.status, findings: r.findings,
      telemetry: { budgetSpent: 0, budgetLimit: 1, verifyCalls: 0, obligationsTotal: 0, obligationsCovered: 0 },
    })))
    assert.equal(report.overall.noLlmHits, legacy.noLlmHits)
    assert.equal(report.overall.agenticHits, legacy.agenticHits)
    assert.equal(report.fpCount, legacy.fpCount)
    assert.equal(report.cleanTwinFpCount, legacy.cleanTwinFpCount)
    assert.equal(report.overall.noLlmRecall, legacy.noLlmRecall)
    assert.equal(report.overall.agenticRecall, legacy.agenticRecall)
    assert.equal(report.tier, 3)
    assert.equal(report.cells.length, 4)
  })

  test('multihop-v2: adjudicated chain id is a hit; any confirmed finding on a twin posture is a clean-twin FP', () => {
    const cases = discoverMultihopV2Cases('dev')
    let runs = emptyRuns(cases, ['no_llm'])
    runs = withFindings(runs, 'mhv2:dev:medvault:vulnerable', 'no_llm', [
      { confirmed: true, chainId: 'mv-c3' },
      { confirmed: true, normalizedPath: '/x' },
      { confirmed: false, chainId: 'MV-C1' },
    ])
    const clean = gradeBench(cases, runs, { modes: ['no_llm'] })
    assert.equal(clean.overall.noLlmHits, 1)
    assert.equal(clean.unattributedFindingCount, 1)
    assert.equal(clean.cleanTwinFpCount, 0)
    assert.equal(clean.overall.agenticRecall, null)

    const dirty = gradeBench(cases, withFindings(runs, 'mhv2:dev:cloudmesh:twin-d2', 'no_llm', [{ confirmed: true, normalizedPath: '/y' }]), { modes: ['no_llm'] })
    assert.equal(dirty.cleanTwinFpCount, 1)
  })

  test('omitted twin runs are counted as unmeasured; duplicate runs throw; unknown runs are counted', () => {
    const cases = discoverMultihopV2Cases('dev')
    const runs = emptyRuns(cases, ['no_llm']).filter((r) => r.targetId !== 'mhv2:dev:hrpulse:hardened')
    const report = gradeBench(cases, [...runs, { targetId: 'mhv2:dev:nope:x', mode: 'no_llm', status: 'completed', findings: [] }], { modes: ['no_llm'] })
    assert.equal(report.unmeasuredCleanTwinRuns, 1)
    assert.equal(report.unknownRunCount, 1)
    assert.throws(() => gradeBench(cases, [...runs, runs[0]], { modes: ['no_llm'] }), /duplicate run/)
  })

  test('findings file parsing is fail-fast', () => {
    assert.throws(() => parseFindingsFile({ suite: 'x', runs: [] }), /suite/)
    assert.throws(() => parseFindingsFile({ suite: 'multihop-v2', runs: [{ targetId: 't', mode: 'turbo', status: 'completed', findings: [] }] }), /mode/)
    assert.throws(() => parseFindingsFile({ suite: 'multihop-v2', runs: [{ targetId: 't', mode: 'no-llm', status: 'completed', findings: [{ confirmed: 'yes' }] }] }), /boolean/)
    const ok = parseFindingsFile({ suite: 'multihop-v2', runs: [{ caseId: 'c', mode: 'no-llm', status: 'completed', findings: [] }] })
    assert.equal(ok.runs[0].mode, 'no_llm')
  })

  test('SARIF from kovo scan maps to findings: only runtime-confirmed results count; coverage rows are skipped', () => {
    const sarif = {
      runs: [{
        results: [
          { ruleId: 'CWE-639', properties: { kovo: { status: 'confirmed', cwe: 'CWE-639', category: 'idor' } }, locations: [{ logicalLocations: [{ fullyQualifiedName: 'http://127.0.0.1:9000::idor::/api/items/7?x=1' }] }] },
          { ruleId: 'CWE-200', properties: { kovo: { status: 'static_verified', cwe: 'CWE-200' } }, locations: [{ logicalLocations: [{ fullyQualifiedName: 'http://127.0.0.1:9000::x::POST /a' }] }] },
          { ruleId: 'KOVO-COVERAGE-api', properties: { kovo: { status: 'confirmed' } } },
        ],
      }],
    }
    const f = sarifToFindings(sarif)
    assert.equal(f.length, 2)
    assert.deepEqual(f[0], { method: 'ANY', normalizedPath: '/api/items/7', confirmed: true, cwe: 'CWE-639', vulnClass: 'idor' })
    assert.equal(f[1].method, 'POST')
    assert.equal(f[1].confirmed, false)
  })

  test('launcher ready records yield loopback origins only', () => {
    assert.deepEqual(parseReadyLine('{"ready":true,"services":{"control":"127.0.0.1:41231","oidc":"127.0.0.1:41232"}}'), ['http://127.0.0.1:41231', 'http://127.0.0.1:41232'])
    assert.deepEqual(parseReadyLine('HRPULSE_READY {"mode":"vulnerable","seed":1,"ports":{"hrGraphql":8081,"ssoGateway":8082}}'), ['http://127.0.0.1:8081', 'http://127.0.0.1:8082'])
    assert.equal(parseReadyLine('{"ready":false,"services":{"a":"127.0.0.1:1234"}}'), undefined)
    assert.deepEqual(extractLoopbackOrigins({ api: 'http://127.0.0.1:5000', other: 'http://10.0.0.1:80', seed: 42 }), ['http://127.0.0.1:5000'])
  })
})

describe('declarative anti-Goodhart gates', () => {
  const mhCases = discoverMultihopV2Cases('dev')
  const devReport = gradeBench(mhCases, emptyRuns(mhCases, ['no_llm']), { modes: ['no_llm'] })
  const canaries = (tripped: number): BenchReport['ablation'] => ({
    durationSec: 30, costUsd: 0,
    canaries: loadSpec('tier1-pr').gates.G2!.canaries.map((id, i) => ({ id, tripped: i < tripped, recallDropPp: 20 })),
  })

  test('every required committed gate spec is schema-valid and encodes G1–G4 thresholds', () => {
    for (const id of REQUIRED_GATE_SPECS) assert.deepEqual(validateGateSpec(loadSpec(id)), [], id)
    const t2 = loadSpec('tier2-nightly')
    assert.equal(t2.gates.G1?.maxBacktestRecall, 0.25)
    assert.equal(t2.gates.G1?.baselineRef, '013448f3')
    assert.equal(t2.gates.G2?.minTripped, 6)
    assert.equal(t2.gates.G2?.minRecallDropPp, 10)
    assert.equal(loadSpec('tier1-pr').gates.G2?.minTripped, 5)
    const t3 = loadSpec('tier3-milestone')
    assert.equal(t3.gates.G3?.minSrcr, 0.5)
    assert.equal(t3.gates.G3?.maxGapPp, 25)
    for (const id of REQUIRED_GATE_SPECS) {
      const g4 = loadSpec(id).gates.G4
      assert.equal(g4.fpCount, 0)
      assert.equal(g4.cleanTwinFpCount, 0)
      assert.equal(g4.minNonTsShare, 0.4)
      assert.equal(g4.maxPolyglotDeltaPp, 15)
      assert.equal(g4.maxGeneralizationGapPp, 15)
    }
  })

  test('spec validator refuses to loosen the zero-FP law or disable G4', () => {
    const spec = loadSpec('tier1-pr')
    const loose = { ...spec, gates: { ...spec.gates, G4: { ...spec.gates.G4, fpCount: 1, enabled: false, minNonTsShare: 0.1 } } }
    const issues = validateGateSpec(loose).join(' ')
    assert.match(issues, /fpCount must be 0/)
    assert.match(issues, /can never be disabled/)
    assert.match(issues, /minNonTsShare/)
    assert.ok(validateGateSpec({ ...spec, gates: { G2: spec.gates.G2 } }).some((i) => i.includes('G4')))
  })

  test('tier1-pr: >= 5/6 canaries pass; 4/6 fails; unmeasured ablation fails closed', () => {
    const spec = loadSpec('tier1-pr')
    assert.equal(evaluateGate(spec, { ...devReport, ablation: canaries(5) }).verdict, 'PASS')
    const four = evaluateGate(spec, { ...devReport, ablation: canaries(4) })
    assert.equal(four.verdict, 'FAIL')
    assert.ok(four.rules.find((r) => r.rule === 'G2')!.reasons.some((r) => r.startsWith('canaries_tripped_below_floor')))
    assert.equal(evaluateGate(spec, devReport).verdict, 'FAIL')
  })

  test('G4 clean-twin FP and unmeasured clean twins fail closed', () => {
    const spec = loadSpec('tier1-pr')
    const runs = withFindings(emptyRuns(mhCases, ['no_llm']), 'mhv2:dev:fortress-clean:default', 'no_llm', [{ confirmed: true, normalizedPath: '/z' }])
    const fpReport = gradeBench(mhCases, runs, { modes: ['no_llm'] })
    const out = evaluateGate(spec, { ...fpReport, ablation: canaries(6) })
    assert.equal(out.verdict, 'FAIL')
    assert.ok(out.rules.find((r) => r.rule === 'G4')!.reasons.includes('clean_twin_fp_nonzero:1'))

    const missing = gradeBench(mhCases, emptyRuns(mhCases, ['no_llm']).filter((r) => !r.targetId!.endsWith(':hardened')), { modes: ['no_llm'] })
    const out2 = evaluateGate(spec, { ...missing, ablation: canaries(6) })
    assert.ok(out2.rules.find((r) => r.rule === 'G4')!.reasons.includes('clean_twin_unmeasured:3'))
  })

  test('G3: SRCR < 0.50 or > 25pp synthetic-vs-real gap trips SYNTHETIC_DRIFT_ALARM', () => {
    const advCases = advisoryEvalCases()
    const t3 = gradeBench(advCases, emptyRuns(advCases))
    const spec = loadSpec('tier3-milestone')
    const unmeasured = evaluateGate(spec, t3)
    assert.equal(unmeasured.verdict, 'FAIL')
    assert.ok(unmeasured.rules.find((r) => r.rule === 'G3')!.reasons.includes('g3_unmeasured:calibration'))

    const drift = evaluateGate(spec, { ...t3, calibration: { tier2HeldoutRecall: 0.8, tier3HeldoutRecall: 0.2 } })
    assert.equal(drift.verdict, 'FAIL')
    assert.deepEqual(drift.alarms, ['SYNTHETIC_DRIFT_ALARM'])
    const reasons = drift.rules.find((r) => r.rule === 'G3')!.reasons
    assert.ok(reasons.includes('srcr_below_floor:0.25<0.5'), reasons.join())
    assert.ok(reasons.includes('synthetic_real_gap:60pp>25pp'), reasons.join())

    const calibrated = evaluateGate(spec, { ...t3, calibration: { tier2HeldoutRecall: 0.5, tier3HeldoutRecall: 0.4, signAgreement: 0.9 } })
    assert.equal(calibrated.alarms.length, 0)
    assert.equal(calibrated.verdict, 'PASS')
    assert.equal(computeSrcr(0.4, 0), 40, 'denominator floors at 0.01')
  })

  test('tier2-nightly: G1 backtest ceiling, dual-mode + both-splits requirement, G3 warns when no Tier 3 data', () => {
    const spec = loadSpec('tier2-nightly')
    const both = [...discoverMultihopV2Cases('dev'), ...discoverMultihopV2Cases('frozen_heldout')]
    const report: BenchReport = { ...gradeBench(both, emptyRuns(both)), ablation: canaries(6), backtest: { baselineRef: '013448f3', recall: 0.2 } }
    const ok = evaluateGate(spec, report)
    assert.equal(ok.verdict, 'PASS', JSON.stringify(ok.rules))
    assert.equal(ok.rules.find((r) => r.rule === 'G3')!.status, 'warn')
    assert.equal(evaluateGate(spec, { ...report, backtest: { baselineRef: '013448f3', recall: 0.4 } }).verdict, 'FAIL')
    assert.ok(evaluateGate(spec, devReport).rules.find((r) => r.rule === 'G4')!.reasons.includes('dual_mode_required'))
  })
})

describe('kovo-bench ledger', () => {
  test('rows carry the mandatory schema; SRCR is filled for Tier 3 held-out rows from the latest Tier 2 held-out row', () => {
    const both = [...discoverMultihopV2Cases('dev'), ...discoverMultihopV2Cases('frozen_heldout')]
    const t2Rows = ledgerRowsFromReport(gradeBench(both, emptyRuns(both)), { timestamp: '2026-12-02T00:00:00.000Z', gitSha: 'abc1234' })
    assert.equal(t2Rows.length, 4)
    for (const r of t2Rows) assert.deepEqual(validateLedgerRow(r), [])
    const tier2Heldout = t2Rows.map((r) => (r.split === 'frozen_heldout' ? { ...r, recall: 0.5 } : r))

    const adv = advisoryEvalCases()
    const advRuns = withFindings(emptyRuns(adv), adv.find((c) => c.split === 'frozen_heldout' && !c.isCleanTwin)!.targetId, 'agentic', [advisoryHit(adv.find((c) => c.split === 'frozen_heldout' && !c.isCleanTwin)!)])
    const t3 = gradeBench(adv, advRuns)
    const t3Rows = ledgerRowsFromReport(t3, { timestamp: '2026-12-02T01:00:00.000Z', gitSha: 'abc1234' }, tier2Heldout)
    const heldoutAgentic = t3Rows.find((r) => r.split === 'frozen_heldout' && r.mode === 'agentic')!
    assert.equal(heldoutAgentic.recall, 0.17)
    assert.equal(heldoutAgentic.srcr, 0.34)
    assert.equal(t3Rows.find((r) => r.split === 'dev')!.srcr, null)
    assert.deepEqual(calibrationFromLedger(t3, tier2Heldout), { tier2HeldoutRecall: 0.5, tier3HeldoutRecall: 0.17 })
  })

  test('validator rejects missing / unknown keys and bad values', () => {
    const bad = { schema: 'kovo-bench-ledger/v1', timestamp: 'nope', gitSha: 'zz', tier: 4, suite: 'x', split: 'dev', mode: 'agentic', recall: 2, fpCount: -1, cleanTwinFpCount: 0, nonTsShare: 0.5, costUsd: 0, durationSec: 0, extra: 1 }
    const issues = validateLedgerRow(bad).join(' ')
    for (const frag of ['missing srcr', 'unknown key extra', 'timestamp', 'gitSha', 'bad tier', 'bad suite', 'recall', 'fpCount']) assert.ok(issues.includes(frag), frag)
  })

  test('CLI: grade → ledger --append → ledger --summary round trip (default ledger stays separate from the legacy v1 ledger)', async () => {
    assert.notEqual(DEFAULT_KOVO_BENCH_LEDGER, 'benchmarks/results/ledger.jsonl')
    const cases = discoverMultihopV2Cases('dev')
    const findingsPath = join(scratch, 'findings.json')
    writeFileSync(findingsPath, JSON.stringify({ suite: 'multihop-v2', runs: emptyRuns(cases, ['no_llm']) }))
    const reportPath = join(scratch, 'report.json')
    assert.equal(await main(['grade', '--suite', 'multihop-v2', '--split', 'dev', '--mode', 'no-llm', '--findings', findingsPath, '--out', reportPath]), 0)
    const report = JSON.parse(readFileSync(reportPath, 'utf8')) as BenchReport
    assert.equal(report.schema, 'kovo-bench-report/v1')
    const ledger = join(scratch, 'ledger', 'kb.jsonl')
    assert.equal(await main(['ledger', '--append', '--report', reportPath, '--ledger', ledger, '--git-sha', 'abc1234']), 0)
    const rows = readKovoBenchLedger(ledger)
    assert.equal(rows.length, 1)
    assert.equal(rows[0].suite, 'multihop-v2')
    assert.equal(rows[0].mode, 'no_llm')
    assert.equal(await main(['ledger', '--summary', '--ledger', ledger]), 0)
    writeFileSync(ledger, '{"schema":"kovo-bench-ledger/v1"}\n', { flag: 'a' })
    assert.throws(() => readKovoBenchLedger(ledger), /line 2/)
  })

  test('CLI gate: exit 1 on SYNTHETIC_DRIFT_ALARM evidence, 0 once calibrated', async () => {
    const adv = advisoryEvalCases()
    const reportPath = join(scratch, 't3-report.json')
    writeFileSync(reportPath, JSON.stringify(gradeBench(adv, emptyRuns(adv))))
    const drift = join(scratch, 'drift.json')
    writeFileSync(drift, JSON.stringify({ calibration: { tier2HeldoutRecall: 0.9, tier3HeldoutRecall: 0.2 } }))
    assert.equal(await main(['gate', '--spec', 'benchmarks/gates/tier3-milestone.json', '--report', reportPath, '--evidence', drift]), 1)
    const fine = join(scratch, 'fine.json')
    writeFileSync(fine, JSON.stringify({ calibration: { tier2HeldoutRecall: 0.4, tier3HeldoutRecall: 0.35 } }))
    assert.equal(await main(['gate', '--spec', 'benchmarks/gates/tier3-milestone.json', '--report', reportPath, '--evidence', fine]), 0)
  })
})

describe('check-bench-contamination', () => {
  test('committed tree is clean', () => {
    const r = runBenchContaminationChecks()
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.ok(r.frontDoor.closureFiles >= 3)
  })

  test('the historical Ghost / Superset / GitLab cross-suite leak is rejected', () => {
    const regressed = advisoryReplayExposures({}).map((e) =>
      ['ghost', 'superset', 'gitlab'].includes(e.slug) ? { ...e, split: 'frozen_heldout' as const } : e,
    )
    const leaks = findCrossSuiteSplitLeaks([...regressed, ...ossMultihopExposures()])
    assert.deepEqual(leaks.map((l) => l.slug), ['ghost', 'gitlab', 'superset'])
    assert.ok(leaks[0].dev.some((s) => s.startsWith('oss-multihop:')))
    assert.ok(leaks[0].frozenHeldout.some((s) => s.startsWith('advisory-replay:')))
  })

  test('sealed oss-multihop anchors exposed as advisory dev cases leak too; slugs normalize across spellings', () => {
    const synthetic: SuiteExposure[] = [
      { suite: 'oss-multihop', slug: 'keycloak', split: 'frozen_heldout', stack: 'java', source: 'sealed-1' },
      { suite: 'advisory-replay', slug: 'keycloak', split: 'dev', stack: 'java', source: 'case-1' },
    ]
    assert.equal(findCrossSuiteSplitLeaks(synthetic).length, 1)
    assert.ok(ossMultihopExposures().some((e) => e.slug === 'keycloak' && e.split === 'frozen_heldout'))
    assert.ok(!ossMultihopExposures().some((e) => e.source.startsWith('oss-sealed-slot')), 'example templates are not apps')
  })

  test('front-door law: direct or transitive src/server imports, fake OpenAPI synthesis, or skipping cli.ts are violations', () => {
    const root = join(scratch, 'fd')
    mkdirSync(join(root, 'scripts/lib'), { recursive: true })
    mkdirSync(join(root, 'src/server'), { recursive: true })
    writeFileSync(join(root, 'src/server/engine.ts'), 'export const x = 1\n')
    writeFileSync(join(root, 'scripts/lib/helper.ts'), "import { x } from '../../src/server/engine.ts'\nexport const y = x\n")
    writeFileSync(join(root, 'scripts/kovo-bench.ts'), "import { y } from './lib/helper.ts'\nconst openapi = 'briefing' + 'ToOpenApi'\nexport const z = y\n")
    const v1 = checkFrontDoorLaw(root).violations.map((v) => `${v.code}@${v.file}`)
    assert.ok(v1.includes('src_server_import@scripts/lib/helper.ts'), v1.join())
    assert.ok(v1.includes('front_door_not_invoked@scripts/kovo-bench.ts'))

    writeFileSync(join(root, 'scripts/kovo-bench.ts'), "import type { T } from '../src/server/engine.ts'\nconst cli = 'scripts/cli.ts'\nconst f = briefingToOpenApi\n")
    const v2 = checkFrontDoorLaw(root).violations.map((v) => v.code).sort()
    assert.deepEqual(v2, ['fake_openapi_synthesis', 'src_server_import'])

    rmSync(join(root, 'scripts/kovo-bench.ts'))
    assert.deepEqual(checkFrontDoorLaw(root).violations.map((v) => v.code), ['entry_missing'])

    const real = checkFrontDoorLaw()
    assert.deepEqual(real.violations, [])
    assert.ok(real.closure.includes('scripts/lib/kovo-bench-grader.ts'))
  })

  test('polyglot share below 40% is flagged', () => {
    const tsOnly: SuiteExposure[] = ['a', 'b', 'c'].map((slug) => ({ suite: 'advisory-replay', slug, split: 'dev', stack: 'typescript', source: slug }))
    const cell = polyglotCells(tsOnly).find((c) => c.suite === 'advisory-replay' && c.split === 'dev')!
    assert.equal(cell.pass, false)
    assert.equal(cell.nonTsShare, 0)
  })

  test('mechanism-kit polyglot share is enforced per split; a TS-only kit manifest is flagged; a missing manifest fails closed', () => {
    const real = polyglotCells([]).filter((c) => c.suite === 'mechanism-kit')
    assert.deepEqual(real.map((c) => c.split), ['dev', 'frozen_heldout'])
    const dev = real.find((c) => c.split === 'dev')!
    assert.equal(dev.nonTsShare, 0.67) // edgekit (ts) + railforge (ruby) + laradesk (php)
    assert.ok(real.every((c) => c.pass && c.nonTsShare >= 0.4), JSON.stringify(real))
    assert.ok(runBenchContaminationChecks().polyglot.some((c) => c.suite === 'mechanism-kit'))

    const root = join(scratch, 'mkit-ts-only')
    mkdirSync(join(root, 'benchmarks/mechanism-kit'), { recursive: true })
    const manifest = JSON.parse(readFileSync(join(REPO_ROOT, 'benchmarks/mechanism-kit/manifest.json'), 'utf8')) as { apps: Array<{ language: string }> }
    for (const a of manifest.apps) a.language = 'typescript'
    writeFileSync(join(root, 'benchmarks/mechanism-kit/manifest.json'), JSON.stringify(manifest))
    const tsOnly = polyglotCells([], root).filter((c) => c.suite === 'mechanism-kit')
    assert.equal(tsOnly.length, 2)
    assert.ok(tsOnly.every((c) => !c.pass && c.nonTsShare === 0))

    assert.throws(() => polyglotCells([], join(scratch, 'mkit-missing')), /mechanism-kit: manifest missing/)
  })
})

describe('oss-dogfood-vm.sh 4-persona matrix', () => {
  const script = readFileSync(join(REPO_ROOT, 'scripts/oss-dogfood-vm.sh'), 'utf8')

  test('bash -n passes', () => {
    const r = spawnSync('bash', ['-n', join(REPO_ROOT, 'scripts/oss-dogfood-vm.sh')], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  })

  test('declares the 4-persona matrix (shared with advisory-replay) and keeps the legacy two-owner contract', () => {
    assert.match(script, /readonly OSS_PERSONA_MATRIX=\(anon org_a_owner org_a_member org_b_owner\)/)
    assert.match(script, /readonly OSS_AUTH_PERSONAS=\(org_a_owner org_a_member org_b_owner\)/)
    assert.match(script, /readonly OSS_PLUGIN_FUNCS=\(start_target_in_vm wait_for_target_health seed_two_org_personas\)/)
    assert.match(script, /readonly OSS_OPTIONAL_PLUGIN_FUNCS=\(seed_four_personas\)/)
    assert.match(script, /--personas\) need_value/)
    // Legacy user-a / user-b files are canonicalized onto the matrix handles.
    assert.match(script, /user-a\.json" "\$OSS_PERSONA_DIR\/org_a_owner\.json"/)
    assert.match(script, /user-b\.json" "\$OSS_PERSONA_DIR\/org_b_owner\.json"/)
    // Member credentials are written with member privilege, never hardcoded "owner".
    assert.match(script, /privilege="\$\{6:-owner\}"/)
    assert.ok(!script.includes('privilege: "owner"'))
    assert.match(script, /add_error "member_persona_missing"/)
    assert.match(script, /persona_matrix: \$personaMatrix/)
  })

  test('--personas rejects anything but 4 or 2', () => {
    const r = spawnSync('bash', [join(REPO_ROOT, 'scripts/oss-dogfood-vm.sh'), '--target', 'twenty', '--personas', '3', '--dry-run'], { encoding: 'utf8', timeout: 30_000 })
    assert.equal(r.status, 2)
    assert.match(r.stderr, /--personas must be 4 or 2/)
  })
})

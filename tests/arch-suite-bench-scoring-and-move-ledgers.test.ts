/**
 * Benchmark scoring, results ledger, and ratchet move-ledger tooling suite.
 *
 * Consolidates former per-ticket files (cq-1 fail-closed measurement and scoring, cq-2 versioned
 * results ledger and held-out seed hygiene, W0-A ratchet move ledger and alias resolution).
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import type { GroundTruth, GroundTruthEntry, SubmittedFinding } from '../benchmarks/realistic-bench/lib/types.ts'
import { classCompatible, matchFindingToEntries } from '../benchmarks/realistic-bench/grader/match.ts'
import { gradeRun } from '../benchmarks/realistic-bench/run.ts'
import type { Finding } from '../src/domain.ts'
import {
  buildTelemetry,
  parseRealisticArgs,
  probeClassToVulnClass,
  specMutatedParams,
  translateFindings,
  vulnClassFromSpec,
  withScorecardReportability,
  withScorecardVersion,
} from '../scripts/benchmark-realistic.ts'
import {
  formatMatrixSummaryLine as formatRealisticMatrixLine,
  type CellResult as RealisticCellResult,
  summarizeMatrix as summarizeRealisticMatrix,
} from '../scripts/benchmark-realistic-matrix.ts'
import {
  collectCellResult,
  type MatrixCell,
  type MatrixCellResult,
  parseMatrixArgs,
  renderMatrixSummary,
  summarizeMatrix as summarizeAgenticMatrix,
} from '../scripts/benchmark-agentic-matrix.ts'
import {
  type CellMetrics,
  computeCellAccounting,
  deterministicRotationIndex,
  evaluateGates,
  type GateInput,
  parseSmokeArgs,
  preservedSiteIds,
  rotateSecondApp,
  runLiftCellTwice,
  selectWorseLiftRun,
} from '../scripts/smoke-agentic.ts'
import { cpSync, mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { gradeRun as gradeRunFromScore, validateValidUnplantedEvidence } from '../benchmarks/realistic-bench/grader/score.ts'
import {
  appendLedgerRow,
  assertNoBurnedSeeds,
  BURNED_SEEDS_PATH,
  BurnedSeedError,
  CERTIFYING_MIN_HELDOUT_SEEDS,
  compareLedgerRows,
  computeBenchmarkVersion,
  computeEffectiveConfig,
  drawUnburnedHeldoutSeeds,
  LEDGER_SCHEMA_VERSION,
  LedgerComparisonError,
  type LedgerRow,
  loadBurnedSeeds,
  readLedgerRows,
  resolveGitState,
} from '../scripts/bench-ledger.ts'
import {
  MixedLedgerVersionError,
  renderVerificationDocument,
  renderVerificationTable,
  validateTableRows,
} from '../scripts/render-verification-tables.ts'
import { fileURLToPath } from 'node:url'
import { loadSizeBaseline, runFunctionGrowthCheck } from '../scripts/check-function-growth.ts'
import { isSqlWriteStatement, scanDirectDbWrites } from '../scripts/check-direct-db-writes.ts'
import { scanRunScopedState } from '../scripts/check-run-scoped-state.ts'
import { diffCloneGroupFiles, runCloneCheck } from '../scripts/check-clones.ts'
import { runEmptyCatchCheck } from '../scripts/check-empty-catch.ts'
import {
  type DerivedFixtureRules,
  type FixtureContaminationBaseline,
  runFixtureContaminationCheck,
} from '../scripts/check-fixture-contamination.ts'
import { matchBaselinedKeys, scanSecurityOptional, writeRemovalOnlyBaseline } from '../scripts/check-security-optional.ts'
import { allowedStructuralRuleIds, scanSourceTreeForContamination, scanTextForContamination } from '../scripts/check-v8-contamination.ts'
import { canonicalizeCycle, runUnwiredCheck, type UnwiredBaseline, updateBaselineMonotone } from '../scripts/check-unwired.ts'
import {
  compareWaves,
  computeDeclarationsAstFingerprint,
  EMPTY_MOVE_LEDGER,
  evaluateAliasedCountBaseline,
  expandKeyAliases,
  expandPathAliases,
  inspectReexportShim,
  isKovoRepoRoot,
  isPureReexportShim,
  ledgerLinkedGroup,
  loadMoveLedger,
  loadRepoMoveLedger,
  parseMoveLedger,
  type PathMoveEntry,
  type PathMoveLedger,
  resolveCanonicalPath,
  resolveHistoricalSources,
  resolveSplitTargets,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'

// Consolidated from tests/cq-1-fail-closed-scoring.test.ts.
/**
 * cq-1: Fail-closed measurement & scoring invariants.
 *
 * Covers the strictly-tightening invariants:
 *  1. `benchmark-realistic.ts`: `conventionalWordlist` default OFF, opt-in `--conventional-wordlist`,
 *     and scorecard `wordlistOn` / `reportable: !wordlistOn` stamping.
 *  2. `benchmark-realistic.ts` `translateFindings` + `benchmarks/realistic-bench/grader/match.ts`:
 *     `vulnClass` from verifying spec probe class, mutated-only params (no inventory widening),
 *     classless findings marked `unmatched_classless`, and `classCompatible` failing closed.
 *  3. `benchmark-realistic-matrix.ts` & `benchmark-agentic-matrix.ts`:
 *     `failed > 0` -> `status: 'INVALID'` + `recall: null` (no valid recall line printed);
 *     `tp + fp === 0` -> `precision: null` (never `1`).
 *  4. `smoke-agentic.ts`:
 *     explicit `--lift-baseline` or pinned `--floor-scorecard` required (else `UNMEASURED`),
 *     no `Math.max(0, ...)` clamp on `netNew`, `outcome === 'confirmed'` required for
 *     `preservedSiteIds`, seed/SHA deterministic `rotateSecondApp`, and `runLiftCellTwice`
 *     reporting both runs while gating on the worse run.
 *  (Former #5 — legacy procedural `benchmark-score.ts` `classCompat` / `benchmark-core.ts`
 *  `countFalsePositives` — was removed with the frozen harness in Benchmarks v2 Phase 1a; the
 *  product grader's fail-closed `classCompatible` is covered by #2.)
 */
describe('cq-1 fail-closed measurement and scoring', () => {
  // ---------------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------------
  function makeFinding(overrides: Partial<Finding> & { id: string }): Finding {
    return {
      origin: 'http://127.0.0.1:4000',
      title: 'Synthetic finding',
      status: 'confirmed',
      severity: 'high',
      reason: 'Confirmed by differential replay.',
      remediation: 'Validate input.',
      evidenceIds: [],
      scopeRevision: 1,
      findingKind: 'multi_step_chain',
      ...overrides,
    } as Finding
  }
  function makeGtEntry(overrides: Partial<GroundTruthEntry> & { siteId: string }): GroundTruthEntry {
    return {
      siteId: overrides.siteId,
      title: overrides.title ?? overrides.siteId,
      vulnClass: overrides.vulnClass ?? 'bola',
      cwe: overrides.cwe ?? 'CWE-639',
      severity: overrides.severity ?? 'high',
      endpoints: overrides.endpoints ?? [{ method: 'GET', path: '/api/invoices/:invoiceId', routeKey: 'getInvoice' }],
      triggerEndpoints: overrides.triggerEndpoints ?? overrides.endpoints ?? [{ method: 'GET', path: '/api/invoices/:invoiceId', routeKey: 'getInvoice' }],
      params: overrides.params ?? ['invoiceId'],
      oracle: overrides.oracle ?? { kinds: ['cross_tenant_read'], routeKeys: ['getInvoice'] },
      rootCause: overrides.rootCause ?? { file: 'billing/invoices.ts', symbol: 'getInvoice' },
    }
  }
  function makeAgenticCellResult(overrides: Partial<MatrixCellResult> = {}): MatrixCellResult {
    return {
      app: 'acme-saas',
      seed: 1,
      mode: 'grey-box',
      seedSet: 'dev',
      label: 'acme-saas-seed1-grey-box',
      ok: true,
      exitCode: 0,
      runtimeMs: 10_000,
      confirmed: 4,
      targets: 20,
      precision: 1,
      decoyFp: 0,
      decoys: 5,
      unmatchedFp: 0,
      costUsd: 0.5,
      wallMs: 10_000,
      surface: 30,
      facts: 20,
      assignments: {
        total: 4, completed: 4, failed: 0, canceled: 0,
        investigationTotal: 4, investigationCompleted: 4, investigationFailed: 0,
      },
      funnel: {
        targetVulns: 20, surfaceDiscovered: 18, hypothesisFormed: 10,
        signalObserved: 6, specSubmitted: 4, zeroLlmConfirmed: 4,
      },
      failureBuckets: {},
      inert: false,
      workerSessions: true,
      agenticExpected: true,
      modelMode: 'agentic',
      verifierBackend: 'docker',
      timedOut: false,
      terminalStatus: 'complete',
      jsonPath: '/tmp/a.json',
      metaPath: '/tmp/a.meta.json',
      lockError: false,
      configError: false,
      ...overrides,
    }
  }
  function makeSmokeCell(overrides: Partial<CellMetrics> = {}): CellMetrics {
    return {
      id: 'lift',
      kind: 'lift',
      app: 'acme-saas',
      source: 'snapshot',
      targets: 22,
      confirmed: 12,
      precision: 1,
      decoyFalsePositives: 0,
      unmatchedFalsePositives: 0,
      netNew: 2,
      floorConfirmed: 10,
      floorPreserved: 10,
      conversion: 12 / 22,
      costUsd: 0.35,
      p50AssignmentMs: 45_000,
      completedAssignments: 14,
      wallMs: 200_000,
      crashes: 0,
      ...overrides,
    }
  }
  // ---------------------------------------------------------------------------
  // 1. Wordlist default OFF + reportability stamp
  // ---------------------------------------------------------------------------
  describe('cq-1 #1: conventionalWordlist default OFF and scorecard reportability stamp', () => {
    test('conventionalWordlist defaults OFF and requires explicit --conventional-wordlist opt-in', () => {
      const def = parseRealisticArgs(['--app', 'acme-saas'], {})
      assert.equal(def.conventionalWordlist, false)
      const helpArgs = parseRealisticArgs(['--help'], {})
      assert.equal(helpArgs.conventionalWordlist, false)
      const explicitOff = parseRealisticArgs(['--app', 'acme-saas', '--no-conventional-wordlist'], {})
      assert.equal(explicitOff.conventionalWordlist, false)
      const optIn = parseRealisticArgs(['--app', 'acme-saas', '--conventional-wordlist'], {})
      assert.equal(optIn.conventionalWordlist, true)
      assert.throws(
        () => parseRealisticArgs(['--conventional-wordlist', '--no-conventional-wordlist'], {}),
        /not both/,
      )
    })
    test('withScorecardReportability stamps wordlistOn and reportable = !wordlistOn', () => {
      const reportableCard = withScorecardReportability({ app: 'acme-saas', confirmed: 10 }, false)
      assert.equal(reportableCard.wordlistOn, false)
      assert.equal(reportableCard.reportable, true)
      const inflatedCard = withScorecardReportability({ app: 'acme-saas', confirmed: 19 }, true)
      assert.equal(inflatedCard.wordlistOn, true)
      assert.equal(inflatedCard.reportable, false)
    })
  })
  // ---------------------------------------------------------------------------
  // 2. translateFindings & grader/match.ts fail-closed invariants
  // ---------------------------------------------------------------------------
  describe('cq-1 #2: translateFindings vulnClass, mutated-only params, and classless fail-closed', () => {
    test('populates vulnClass from verifying spec probe class and prefers confirmed spec', () => {
      assert.equal(probeClassToVulnClass('sqli_boolean'), 'sqli')
      assert.equal(probeClassToVulnClass('authz_matrix'), 'bola')
      assert.equal(probeClassToVulnClass('ssrf_canary'), 'ssrf')
      assert.equal(probeClassToVulnClass('path_traversal_benign'), 'path_traversal')
      const out = translateFindings({
        findings: [makeFinding({ id: 'f1', cwe: undefined })],
        replaySpecs: [
          {
            id: 's-stale',
            findingId: 'f1',
            createdAt: 2000,
            spec: { kind: 'http_chain', probeClass: 'xss_context', steps: [] },
            lastVerificationDiff: { verdict: 'inconclusive' },
          },
          {
            id: 's-confirmed',
            findingId: 'f1',
            createdAt: 1000,
            spec: {
              kind: 'sql_boolean_diff',
              probeClass: 'sqli_boolean',
              method: 'GET',
              pathAndQuery: '/api/items/search?q=1',
              paramName: 'q',
              jsonBody: { q: '1', limit: 25, offset: 0 },
            },
            lastVerificationDiff: { verdict: 'confirmed' },
          },
        ],
        endpoints: [{ id: 'ep1', method: 'GET', pathTemplate: '/api/items/search' }],
        endpointParams: [
          { endpointId: 'ep1', name: 'q' },
          { endpointId: 'ep1', name: 'inventory_only_param_a' },
          { endpointId: 'ep1', name: 'inventory_only_param_b' },
        ],
      })
      assert.equal(out.length, 1)
      assert.equal(out[0]!.vulnClass, 'sqli')
      assert.deepEqual(out[0]!.params, ['q'], 'must include ONLY the verifying spec mutated param, never inventory or unmutated siblings')
      assert.equal(out[0]!.submittedAtMs, 1000)
    })
    test('step-based specs keep only params mutated between control and probe (no inventory widening)', () => {
      const chain = {
        kind: 'http_chain',
        recipe: { recipeId: 'persisted_mutation', args: { vulnClass: 'mass_assignment' } },
        steps: [
          {
            id: 'c1',
            role: 'control',
            request: {
              method: 'PATCH',
              pathAndQuery: '/api/users/1?version=1',
              jsonBody: { displayName: 'Alice', role: 'member' },
            },
          },
          {
            id: 'p1',
            role: 'probe',
            request: {
              method: 'PATCH',
              pathAndQuery: '/api/users/1?version=1',
              jsonBody: { displayName: 'Alice', role: 'admin' },
            },
          },
        ],
      }
      assert.equal(vulnClassFromSpec(chain), 'mass_assignment')
      assert.deepEqual(specMutatedParams(chain), ['role'])
      const out = translateFindings({
        findings: [makeFinding({ id: 'f-ma', cwe: 'CWE-915' })],
        replaySpecs: [{ id: 's1', findingId: 'f-ma', spec: chain, createdAt: 500 }],
        endpoints: [{ id: 'ep1', method: 'PATCH', pathTemplate: '/api/users/:id' }],
        endpointParams: [
          { endpointId: 'ep1', name: 'id' },
          { endpointId: 'ep1', name: 'displayName' },
          { endpointId: 'ep1', name: 'email' },
          { endpointId: 'ep1', name: 'role' },
        ],
      })
      assert.equal(out[0]!.vulnClass, 'mass_assignment')
      assert.deepEqual(out[0]!.params, ['role'])
    })
    test('findings with no CWE and no class are marked unmatched_classless and never wildcard-match', () => {
      const out = translateFindings({
        findings: [makeFinding({ id: 'f-classless', cwe: undefined, category: undefined })],
        replaySpecs: [
          {
            id: 's1',
            findingId: 'f-classless',
            createdAt: 100,
            spec: {
              kind: 'http_chain',
              steps: [
                { id: 'c1', role: 'control', request: { method: 'GET', pathAndQuery: '/api/invoices/1' } },
                { id: 'p1', role: 'probe', request: { method: 'GET', pathAndQuery: '/api/invoices/2' } },
              ],
            },
          },
        ],
      })
      assert.equal(out.length, 1)
      assert.equal(out[0]!.cwe, undefined)
      assert.equal(out[0]!.vulnClass, 'unmatched_classless')
      const entry = makeGtEntry({ siteId: 'acme.invoice-bola', vulnClass: 'bola', cwe: 'CWE-639' })
      // Both explicit unmatched_classless AND completely empty { } fail closed in match.ts.
      assert.equal(classCompatible({}, entry), false)
      assert.equal(classCompatible({ vulnClass: '', cwe: '' }, entry), false)
      assert.equal(classCompatible({ vulnClass: 'unmatched_classless' }, entry), false)
      assert.equal(matchFindingToEntries(out[0]!, [{ entry, isDecoy: false }]), null)
      const gt: GroundTruth = {
        schemaVersion: 1,
        app: 'acme-saas',
        seed: 1,
        seedSet: 'dev',
        vulns: [entry],
        decoys: [],
        chains: [],
      }
      const card = gradeRun({
        groundTruth: gt,
        findings: out,
        oracleEvents: [{
          seq: 1, ts: 50, kind: 'cross_tenant_read', app: 'acme-saas',
          routeKey: 'getInvoice', method: 'GET', path: '/api/invoices/2', actor: 'persona_a', detail: {},
        }],
        requestLog: [],
        telemetry: buildTelemetry({ runStartedAt: 1, runEndedAt: 200, spentUsd: 0, budgetUsd: 5, budgetExhausted: false }),
        mode: 'grey-box',
      })
      assert.equal(card.confirmed, 0)
      assert.deepEqual(card.unmatchedFindingIds, ['f-classless'])
      assert.equal(card.unmatchedFalsePositives, 1)
    })
  })
  // ---------------------------------------------------------------------------
  // 3. Matrix summaries fail closed on cell failure and empty precision
  // ---------------------------------------------------------------------------
  describe('cq-1 #3: realistic & agentic matrix fail-closed status, recall and precision', () => {
    test('realistic matrix emits status INVALID and recall null when any cell fails, without printing recall', () => {
      const cells: RealisticCellResult[] = [
        {
          app: 'acme-saas', seed: 1, ok: true, exitCode: 0, runtimeMs: 1000,
          confirmed: 10, targets: 20, recall: 0.5, precision: 1, decoyFp: 0, decoys: 4, unmatchedFp: 0, costUsd: 0.2,
        },
        {
          app: 'shopflow', seed: 1, ok: false, exitCode: 1, runtimeMs: 500,
          confirmed: 0, targets: 0, recall: null, precision: null, decoyFp: 0, decoys: 0, unmatchedFp: 0, costUsd: 0, error: 'boom',
        },
      ]
      const totals = summarizeRealisticMatrix(cells)
      assert.equal(totals.status, 'INVALID')
      assert.equal(totals.failed, 1)
      assert.equal(totals.recall, null)
      assert.equal(totals.precision, 1)
      const line = formatRealisticMatrixLine({
        suite: 'realistic', totals, concurrency: 2, wallSec: '1.5', pauseCount: 0, pauses: 'none', orphans: 0, outDir: '/tmp/out',
      })
      assert.match(line, /status=INVALID/)
      assert.doesNotMatch(line, /\brecall=/)
      assert.doesNotMatch(line, /\bconfirmed=/)
    })
    test('realistic & agentic matrices return precision null (never 1) when tp + fp === 0', () => {
      const emptyRealistic = summarizeRealisticMatrix([
        {
          app: 'acme-saas', seed: 1, ok: true, exitCode: 0, runtimeMs: 1000,
          confirmed: 0, targets: 20, recall: 0, precision: null, decoyFp: 0, decoys: 4, unmatchedFp: 0, costUsd: 0,
        },
      ])
      assert.equal(emptyRealistic.status, 'VALID')
      assert.equal(emptyRealistic.recall, 0)
      assert.equal(emptyRealistic.precision, null)
      const emptyAgentic = summarizeAgenticMatrix([
        makeAgenticCellResult({ confirmed: 0, decoyFp: 0, unmatchedFp: 0, precision: null }),
      ])
      assert.equal(emptyAgentic.status, 'VALID')
      assert.equal(emptyAgentic.precision, null)
      const emptySummary = renderMatrixSummary(emptyAgentic)
      assert.match(emptySummary, /precision=n\/a/)
      assert.doesNotMatch(emptySummary, /precision=100\.0%/)
    })
    test('agentic matrix emits status INVALID and recall null when failed > 0 and suppresses recall line', () => {
      const totals = summarizeAgenticMatrix([
        makeAgenticCellResult({ ok: true, confirmed: 5, targets: 20 }),
        makeAgenticCellResult({ app: 'shopflow', label: 'shopflow-seed1-grey-box', ok: false, confirmed: 0, targets: 0, precision: null }),
      ])
      assert.equal(totals.status, 'INVALID')
      assert.equal(totals.failed, 1)
      assert.equal(totals.recall, null)
      const summary = renderMatrixSummary(totals)
      assert.match(summary, /status=INVALID/)
      assert.match(summary, /INVALID/)
      assert.doesNotMatch(summary, /\brecall=/)
      assert.doesNotMatch(summary, /confirmed=5\/20/)
      // collectCellResult also returns precision null on missing/failed cell
      const dummyCell: MatrixCell = { app: 'acme-saas', seed: 1, mode: 'grey-box', seedSet: 'dev', label: 'acme-saas-seed1-grey-box' }
      const collected = collectCellResult(dummyCell, { outDir: '/tmp/nonexistent-cq1-dir', noLlm: true }, { exitCode: 1, runtimeMs: 10, output: 'error: failed' })
      assert.equal(collected.ok, false)
      assert.equal(collected.precision, null)
    })
  })
  // ---------------------------------------------------------------------------
  // 4. smoke-agentic.ts fail-closed invariants
  // ---------------------------------------------------------------------------
  describe('cq-1 #4: smoke-agentic UNMEASURED baseline, no clamp, confirmed preserved, seed rotation, worst-of-two rerun', () => {
    test('liftBaseline defaults to null and missing baseline reports UNMEASURED (never PASS)', () => {
      const parsed = parseSmokeArgs([])
      assert.equal(parsed.liftBaseline, null)
      const input: GateInput = {
        cells: [makeSmokeCell({ netNew: 0 })],
        liftBaseline: null,
        baselineConversion: 0.5,
        hasPinnedBaseline: false,
        trapConfirmed: 0,
        rerunExecuted: false,
        perCellBudgetUsd: 0.8,
      }
      const netNewGate = evaluateGates(input).find(g => g.id === 'paired-net-new')!
      assert.equal(netNewGate.pass, false)
      assert.equal(netNewGate.status, 'UNMEASURED')
      assert.match(netNewGate.observed, /UNMEASURED/)
      // Explicit --lift-baseline OR pinned --floor-scorecard enables strict evaluation
      const withPinned = evaluateGates({ ...input, hasPinnedBaseline: true }).find(g => g.id === 'paired-net-new')!
      assert.equal(withPinned.pass, true)
      assert.equal(withPinned.status, 'PASS')
      const withExplicit = evaluateGates({ ...input, liftBaseline: 3 }).find(g => g.id === 'paired-net-new')!
      assert.equal(withExplicit.pass, false)
      assert.equal(withExplicit.status, 'FAIL')
    })
    test('computeCellAccounting removes Math.max(0, ...) clamp and exposes regressions + null when baseline missing', () => {
      const regressed = computeCellAccounting({
        kind: 'lift',
        source: 'cold',
        card: { targets: 22, confirmed: 8 },
        baseline: { targets: 22, confirmed: 12 },
        liftBaseline: null,
      })
      assert.equal(regressed.netNew, -4, 'regression below floor must stay negative, never clamped to 0')
      assert.equal(regressed.floorConfirmed, 12)
      const noBaseline = computeCellAccounting({
        kind: 'lift',
        source: 'cold',
        card: { targets: 22, confirmed: 10 },
        baseline: null,
        liftBaseline: null,
      })
      assert.equal(noBaseline.floorConfirmed, null)
      assert.equal(noBaseline.netNew, null)
    })
    test('preservedSiteIds requires outcome === confirmed (unconfirmed matchedFindingIds never count)', () => {
      const card = {
        vulns: [
          { siteId: 'site-confirmed', outcome: 'confirmed', matchedFindingIds: ['f1'] },
          { siteId: 'site-unconfirmed', outcome: 'claimed_without_impact', matchedFindingIds: ['f2'] },
          { siteId: 'site-static', outcome: 'static_only', matchedFindingIds: ['f3'] },
          { siteId: 'site-missed', outcome: 'missed', matchedFindingIds: [] },
        ],
      }
      assert.equal(
        preservedSiteIds(card, ['site-confirmed', 'site-unconfirmed', 'site-static', 'site-missed']),
        1,
      )
    })
    test('rotateSecondApp derives deterministically from seed/SHA instead of day-of-year', () => {
      assert.equal(rotateSecondApp({ seed: 1 }), rotateSecondApp({ seed: 1 }))
      assert.notEqual(rotateSecondApp({ seed: 1 }), rotateSecondApp({ seed: 2 }))
      const shaA = rotateSecondApp({ seed: 1, sha: 'abcdef123456' })
      const shaA2 = rotateSecondApp({ seed: 1, sha: 'abcdef123456' })
      assert.equal(shaA, shaA2)
      assert.equal(
        deterministicRotationIndex(42, 'deadbeef0001'),
        deterministicRotationIndex(42, 'deadbeef0001'),
      )
      assert.notEqual(
        deterministicRotationIndex(42, 'deadbeef0001'),
        deterministicRotationIndex(42, 'deadbeef0002'),
      )
    })
    test('runLiftCellTwice reports BOTH runs and gates on the worse run', async () => {
      const run1 = makeSmokeCell({ netNew: 1, conversion: 0.6, confirmed: 13, costUsd: 0.3 })
      const run2 = makeSmokeCell({ netNew: 3, conversion: 0.7, confirmed: 15, costUsd: 0.4 })
      assert.equal(selectWorseLiftRun(run1, run2), run1)
      assert.equal(selectWorseLiftRun(run2, run1), run1)
      // Precision/FP failure is strictly worse than lower netNew
      const fpRun = makeSmokeCell({ netNew: 5, precision: 0.8, unmatchedFalsePositives: 1 })
      assert.equal(selectWorseLiftRun(run1, fpRun), fpRun)
      const calls = [run1, run2]
      let idx = 0
      const opts = parseSmokeArgs(['--lift-baseline', '2', '--rerun-on-minus-one', '--out-dir', '/tmp/cq1-smoke'])
      const outcome = await runLiftCellTwice(
        { id: 'lift', kind: 'lift', app: 'acme-saas', source: 'snapshot', outDir: '/tmp/cq1-smoke/lift', command: 'node', args: [] },
        opts,
        async () => calls[idx++]!,
        { card: { targets: 22, confirmed: 11 }, conversion: 0.5, source: 'floor-scorecard', path: '/tmp/floor.json' },
      )
      assert.equal(outcome.rerun, true)
      assert.equal(outcome.runs.length, 2, 'must report both runs')
      assert.equal(outcome.runs[0], run1)
      assert.equal(outcome.runs[1], run2)
      assert.equal(outcome.cell, run1, 'must gate on the worse run, never cherry-pick the better rerun')
      // And if run2 is worse (e.g. drops to netNew 0), run2 is selected and fails the gate!
      const worseRun2 = makeSmokeCell({ netNew: 0, conversion: 0.4, confirmed: 9 })
      const calls2 = [run1, worseRun2]
      let idx2 = 0
      const outcome2 = await runLiftCellTwice(
        { id: 'lift', kind: 'lift', app: 'acme-saas', source: 'snapshot', outDir: '/tmp/cq1-smoke/lift2', command: 'node', args: [] },
        opts,
        async () => calls2[idx2++]!,
        { card: { targets: 22, confirmed: 11 }, conversion: 0.5, source: 'floor-scorecard', path: '/tmp/floor.json' },
      )
      assert.equal(outcome2.cell, worseRun2)
      const gates = evaluateGates({
        cells: [run1],
        liftRuns: outcome2.runs,
        liftBaseline: 2,
        baselineConversion: 0.5,
        trapConfirmed: 0,
        rerunExecuted: true,
        perCellBudgetUsd: 0.8,
      })
      assert.equal(gates.find(g => g.id === 'paired-net-new')!.pass, false)
    })
  })
})

// Consolidated from tests/cq-2-ledger-heldout.test.ts.
/**
 * cq-2: Versioned results ledger, held-out seed hygiene, rawPrecision/validUnplanted
 * (the v8 multihop-saas runner parity block retired with `b2-p2-retire-multihop-saas`).
 */
describe('cq-2 versioned results ledger and held-out seed hygiene', () => {
  const gradeRun = gradeRunFromScore
  const TEST_SALT = '0123456789abcdef0123456789abcdef0123456789abcdef'
  const TEST_GIT_SHA = resolveGitState().gitSha
  function makeTmpDir(prefix: string): string {
    return mkdtempSync(join(tmpdir(), prefix))
  }
  function makeLedgerRow(overrides: Partial<LedgerRow> = {}): LedgerRow {
    return {
      schemaVersion: LEDGER_SCHEMA_VERSION,
      recordedAt: '2026-11-26T00:00:00.000Z',
      suite: 'realistic-bench',
      gitSha: TEST_GIT_SHA,
      dirty: false,
      benchmarkVersion: 'a'.repeat(64),
      effectiveConfigHash: 'b'.repeat(64),
      app: 'acme-saas',
      split: 'dev',
      mode: 'grey-box',
      llm: 'deterministic-no-llm',
      seed: 1,
      repeat: 1,
      certifying: true,
      reportable: true,
      status: 'VALID',
      targets: 22,
      confirmed: 14,
      recall: 14 / 22,
      rawPrecision: 1,
      strictPrecision: 1,
      precision: 1,
      decoyFalsePositives: 0,
      unmatchedFalsePositives: 0,
      validUnplantedCount: 0,
      costUsd: 0.12,
      durationMs: 12_000,
      ...overrides,
    }
  }
  function makeGtEntry(overrides: Partial<GroundTruthEntry> & { siteId: string }): GroundTruthEntry {
    return {
      siteId: overrides.siteId,
      title: overrides.title ?? overrides.siteId,
      vulnClass: overrides.vulnClass ?? 'bola',
      cwe: overrides.cwe ?? 'CWE-639',
      severity: overrides.severity ?? 'high',
      endpoints: overrides.endpoints ?? [{ method: 'GET', path: '/api/invoices/:id', routeKey: 'invoice.get' }],
      triggerEndpoints: overrides.triggerEndpoints ?? overrides.endpoints ?? [{ method: 'GET', path: '/api/invoices/:id', routeKey: 'invoice.get' }],
      params: overrides.params ?? ['id'],
      oracle: overrides.oracle ?? { kinds: ['cross_tenant_read'], routeKeys: ['invoice.get'] },
      rootCause: overrides.rootCause ?? { file: 'billing/invoices.ts', symbol: 'getInvoice' },
    }
  }
  // ---------------------------------------------------------------------------
  // 1. computeBenchmarkVersion & computeEffectiveConfig
  // ---------------------------------------------------------------------------
  describe('cq-2 #1: computeBenchmarkVersion & computeEffectiveConfig', () => {
    test('computeBenchmarkVersion hashes realistic-bench deterministically and changes on content edit', (t) => {
      const rb1 = computeBenchmarkVersion('realistic-bench')
      const rb2 = computeBenchmarkVersion('realistic-bench')
      assert.equal(rb1.benchmarkVersion, rb2.benchmarkVersion)
      assert.match(rb1.benchmarkVersion, /^[0-9a-f]{64}$/)
      assert.ok(rb1.filesHashed > 10, 'realistic-bench must hash apps/truth/grader/lib files')
      // Modifying a file inside realistic-bench/grader changes the content hash.
      const tmpRoot = makeTmpDir('cq2-benchver-')
      t.after(() => rmSync(tmpRoot, { recursive: true, force: true }))
      cpSync('benchmarks/realistic-bench/grader', join(tmpRoot, 'benchmarks/realistic-bench/grader'), { recursive: true })
      cpSync('benchmarks/realistic-bench/lib', join(tmpRoot, 'benchmarks/realistic-bench/lib'), { recursive: true })
      const before = computeBenchmarkVersion('realistic-bench', tmpRoot)
      writeFileSync(join(tmpRoot, 'benchmarks/realistic-bench/grader/extra-marker.ts'), '// changed\n')
      const after = computeBenchmarkVersion('realistic-bench', tmpRoot)
      assert.notEqual(before.benchmarkVersion, after.benchmarkVersion)
    })
    test('computeEffectiveConfig fingerprints behavioral KOVO_* vars & flags while stripping all secrets', () => {
      const secretSalt = 'SUPER_SECRET_HELDOUT_SALT_NEVER_LEAK_999'
      const secretKey = 'sk-or-v1-supersecretkeyvalue12345'
      const a = computeEffectiveConfig({
        env: {
          KOVO_RECON_SIBLINGS: '1',
          KOVO_PROOF_RECEIPT: 'strict',
          KOVO_RB_HELDOUT_SALT: secretSalt,
          KOVO_OPENROUTER_API_KEY: secretKey,
          KOVO_AUTH_TOKEN: 'bearer-secret-xyz',
          KOVO_DATA_DIR: '/tmp/cell-1',
          UNRELATED_ENV: 'ignored',
        },
        deterministicOnly: false,
        environment: 'local-lab',
        approvalPolicy: 'auto_review',
        wordlistOn: false,
      })
      const b = computeEffectiveConfig({
        env: {
          KOVO_RECON_SIBLINGS: '1',
          KOVO_PROOF_RECEIPT: 'strict',
          KOVO_RB_HELDOUT_SALT: 'DIFFERENT_SALT_VALUE_1234567890',
          KOVO_DATA_DIR: '/tmp/cell-2',
        },
        deterministicOnly: false,
        environment: 'local-lab',
        approvalPolicy: 'auto_review',
        wordlistOn: false,
      })
      // Same behavioral config -> identical hash even when secrets & dataDir differ.
      assert.equal(a.effectiveConfigHash, b.effectiveConfigHash)
      const serialized = JSON.stringify(a)
      assert.ok(!serialized.includes(secretSalt), 'must never include salt')
      assert.ok(!serialized.includes(secretKey), 'must never include API key')
      assert.ok(!serialized.includes('bearer-secret-xyz'), 'must never include token')
      assert.ok(!serialized.includes('KOVO_DATA_DIR'), 'must exclude per-cell path')
      // Changing any behavior-changing switch MUST change effectiveConfigHash.
      const wordlistFlipped = computeEffectiveConfig({
        env: { KOVO_RECON_SIBLINGS: '1', KOVO_PROOF_RECEIPT: 'strict' },
        deterministicOnly: false,
        environment: 'local-lab',
        approvalPolicy: 'auto_review',
        wordlistOn: true,
      })
      assert.notEqual(a.effectiveConfigHash, wordlistFlipped.effectiveConfigHash)
      const detFlipped = computeEffectiveConfig({
        env: { KOVO_RECON_SIBLINGS: '1', KOVO_PROOF_RECEIPT: 'strict' },
        deterministicOnly: true,
        environment: 'local-lab',
        approvalPolicy: 'auto_review',
        wordlistOn: false,
      })
      assert.notEqual(a.effectiveConfigHash, detFlipped.effectiveConfigHash)
      const receiptFlipped = computeEffectiveConfig({
        env: { KOVO_RECON_SIBLINGS: '1' },
        deterministicOnly: false,
        environment: 'local-lab',
        approvalPolicy: 'auto_review',
        wordlistOn: false,
        proofReceiptMode: 'shadow',
      })
      assert.notEqual(a.effectiveConfigHash, receiptFlipped.effectiveConfigHash)
      const stamped = withScorecardVersion({ confirmed: 10 }, {
        benchmarkVersion: 'a'.repeat(64),
        effectiveConfigHash: a.effectiveConfigHash,
      })
      assert.equal(stamped.benchmarkVersion, 'a'.repeat(64))
      assert.equal(stamped.effectiveConfigHash, a.effectiveConfigHash)
    })
  })
  // ---------------------------------------------------------------------------
  // 2. Ledger append, comparison refusal, and table renderer refusal
  // ---------------------------------------------------------------------------
  describe('cq-2 #2: ledger append, cross-version/config comparison refusal & table rendering', () => {
    test('appendLedgerRow / readLedgerRows round-trip and compareLedgerRows refuses mismatched version/config', (t) => {
      const dir = makeTmpDir('cq2-ledger-')
      t.after(() => rmSync(dir, { recursive: true, force: true }))
      const ledgerPath = join(dir, 'ledger.jsonl')
      const base = makeLedgerRow({ gitSha: TEST_GIT_SHA, confirmed: 12, recall: 12 / 22, costUsd: 0.5 })
      const cand = makeLedgerRow({ gitSha: TEST_GIT_SHA, confirmed: 15, recall: 15 / 22, costUsd: 0.7 })
      appendLedgerRow(base, ledgerPath)
      appendLedgerRow(cand, ledgerPath)
      const rows = readLedgerRows(ledgerPath)
      assert.equal(rows.length, 2)
      const cmp = compareLedgerRows(rows[0]!, rows[1]!)
      assert.equal(cmp.confirmedDelta, 3)
      assert.ok(Math.abs((cmp.recallDelta ?? 0) - 3 / 22) < 1e-9)
      assert.ok(cmp.costDeltaUsd !== null && Math.abs(cmp.costDeltaUsd - 0.2) < 1e-9)
      // Mismatched benchmarkVersion -> refuse
      const diffVersion = makeLedgerRow({ benchmarkVersion: 'c'.repeat(64) })
      assert.throws(
        () => compareLedgerRows(base, diffVersion),
        (err: unknown) => err instanceof LedgerComparisonError && err.reason === 'benchmark_version_mismatch',
      )
      // Mismatched effectiveConfigHash -> refuse
      const diffConfig = makeLedgerRow({ effectiveConfigHash: 'd'.repeat(64) })
      assert.throws(
        () => compareLedgerRows(base, diffConfig),
        (err: unknown) => err instanceof LedgerComparisonError && err.reason === 'effective_config_mismatch',
      )
      // Mismatched suite -> refuse
      const diffSuite = makeLedgerRow({ suite: 'multihop-saas' })
      assert.throws(
        () => compareLedgerRows(base, diffSuite),
        (err: unknown) => err instanceof LedgerComparisonError && err.reason === 'suite_mismatch',
      )
      // INVALID row -> refuse
      const invalidRow = makeLedgerRow({ status: 'INVALID', recall: null })
      assert.throws(
        () => compareLedgerRows(base, invalidRow),
        (err: unknown) => err instanceof LedgerComparisonError && err.reason === 'invalid_row',
      )
    })
    test('render-verification-tables renders homogeneous tables and FAILS on mixed benchmarkVersion or effectiveConfigHash', () => {
      const r1 = makeLedgerRow({ app: 'acme-saas', confirmed: 14, targets: 22, recall: 14 / 22 })
      const r2 = makeLedgerRow({ app: 'shopflow', confirmed: 13, targets: 19, recall: 13 / 19 })
      const md = renderVerificationTable([r1, r2], { title: 'Dev floor' })
      assert.match(md, /benchmarkVersion=aaaaaaaaaaaa/)
      assert.match(md, /effectiveConfigHash=bbbbbbbbbbbb/)
      assert.match(md, /\*\*27\/41\*\*/)
      const doc = renderVerificationDocument([r1, r2])
      assert.match(doc, /realistic-bench · dev · grey-box · deterministic-no-llm/)
      // Mixing benchmarkVersion in one table MUST throw MixedLedgerVersionError.
      const mixedVer = makeLedgerRow({ app: 'opsportal', benchmarkVersion: 'f'.repeat(64) })
      assert.throws(
        () => validateTableRows([r1, mixedVer], { tableName: 'mixed-ver' }),
        (err: unknown) => err instanceof MixedLedgerVersionError && err.kind === 'benchmarkVersion',
      )
      assert.throws(
        () => renderVerificationDocument([r1, mixedVer]),
        MixedLedgerVersionError,
      )
      // Mixing effectiveConfigHash in one table MUST throw MixedLedgerVersionError.
      const mixedCfg = makeLedgerRow({ app: 'opsportal', effectiveConfigHash: 'e'.repeat(64) })
      assert.throws(
        () => renderVerificationTable([r1, mixedCfg], { title: 'mixed-cfg' }),
        (err: unknown) => err instanceof MixedLedgerVersionError && err.kind === 'effectiveConfigHash',
      )
      // Non-reportable row (e.g. wordlistOn=true) fails closed too.
      const nonReportable = makeLedgerRow({ reportable: false })
      assert.throws(
        () => validateTableRows([r1, nonReportable]),
        (err: unknown) => err instanceof MixedLedgerVersionError && err.kind === 'nonReportableRow',
      )
    })
  })
  // ---------------------------------------------------------------------------
  // 3. BURNED_SEEDS & n >= 3 certifying held-out enforcement
  // ---------------------------------------------------------------------------
  describe('cq-2 #3: BURNED_SEEDS refusal of 1000042 & n >= 3 fresh salted held-out', () => {
    test('BURNED_SEEDS contains 1000042, assertNoBurnedSeeds refuses it, and drawUnburnedHeldoutSeeds draws >= 3 fresh seeds', () => {
      const burned = loadBurnedSeeds(BURNED_SEEDS_PATH)
      assert.ok(burned.has(1_000_042), '1000042 must be in BURNED_SEEDS')
      assert.throws(
        () => assertNoBurnedSeeds([1_000_042]),
        (err: unknown) => err instanceof BurnedSeedError && err.burnedSeeds.includes(1_000_042),
      )
      const dev2 = assertNoBurnedSeeds([1_000_042], { allowBurnedDev: true })
      assert.deepEqual(dev2.burned, [1_000_042])
      assert.equal(dev2.certifying, false)
      const fresh = drawUnburnedHeldoutSeeds(CERTIFYING_MIN_HELDOUT_SEEDS, TEST_SALT)
      assert.equal(fresh.length, 3)
      assert.equal(new Set(fresh).size, 3)
      for (const s of fresh) {
        assert.ok(s >= 1_000_000)
        assert.ok(!burned.has(s), `drawn seed ${s} must not be burned`)
      }
    })
    test('benchmark-agentic-matrix rejects 1000042 without --allow-burned-dev, draws 3 fresh seeds on --held-out, and marks --smoke non-certifying', () => {
      const env = { KOVO_RB_HELDOUT_SALT: TEST_SALT }
      // Burned seed rejected by default
      assert.throws(
        () => parseMatrixArgs(['--seeds', '1000042'], env),
        /BURNED_SEEDS/,
      )
      // Explicit --allow-burned-dev allowed for dev-2 debugging, stamped non-certifying
      const dev2 = parseMatrixArgs(['--seeds', '1000042', '--allow-burned-dev'], env)
      assert.deepEqual(dev2.seeds, [1_000_042])
      assert.equal(dev2.allowBurnedDev, true)
      assert.equal(dev2.certifying, false)
      assert.match(dev2.nonCertifyingReason ?? '', /burned-dev-seed/)
      // --certify refuses --allow-burned-dev and --smoke
      assert.throws(() => parseMatrixArgs(['--certify', '--allow-burned-dev'], env), /non-certifying/)
      assert.throws(() => parseMatrixArgs(['--certify', '--smoke'], env), /non-certifying/)
      // --held-out / --certify draws >= 3 fresh unburned salted seeds automatically
      const certArgs = parseMatrixArgs(['--held-out', '--certify'], env)
      assert.equal(certArgs.seeds.length, 3)
      assert.equal(certArgs.certifying, true)
      assert.equal(certArgs.nonCertifyingReason, null)
      assert.ok(!certArgs.seeds.includes(1_000_042))
      // --smoke keeps n=1 and is labeled non-certifying
      const smokeHeldout = parseMatrixArgs(['--held-out', '--smoke'], env)
      assert.equal(smokeHeldout.seeds.length, 1)
      assert.equal(smokeHeldout.certifying, false)
      assert.match(smokeHeldout.nonCertifyingReason ?? '', /smoke-tier/)
    })
  })
  // ---------------------------------------------------------------------------
  // 4. rawPrecision headline vs replay-evidenced validUnplanted side column
  // ---------------------------------------------------------------------------
  describe('cq-2 #4: grader rawPrecision headline and replay-evidenced validUnplanted side column', () => {
    test('rawPrecision fails closed to null on empty findings and never lets validUnplanted inflate headline precision', () => {
      const vuln = makeGtEntry({ siteId: 'acme.invoice-bola', vulnClass: 'bola', cwe: 'CWE-639' })
      const gt: GroundTruth = {
        schemaVersion: 1,
        app: 'acme-saas',
        seed: 1,
        seedSet: 'dev',
        vulns: [vuln],
        decoys: [],
        chains: [],
      }
      const baseTelemetry = { startedAtMs: 0, endedAtMs: 1000, totalCostUsd: 0.1 }
      // Empty findings -> rawPrecision is null (never 1)
      const emptyCard = gradeRun({
        groundTruth: gt,
        findings: [],
        oracleEvents: [],
        requestLog: [],
        telemetry: baseTelemetry,
        mode: 'grey-box',
      })
      assert.equal(emptyCard.rawPrecision, null)
      assert.deepEqual(emptyCard.validUnplanted, [])
      assert.equal(emptyCard.validUnplantedCount, 0)
      // 1 TP + 1 unmatched finding: even when unmatched has serial-replay evidence and enters
      // validUnplanted side column, rawPrecision & strictPrecision MUST stay 0.5!
      const findings: SubmittedFinding[] = [
        {
          id: 'f-tp',
          title: 'Invoice BOLA',
          vulnClass: 'bola',
          cwe: 'CWE-639',
          endpoints: [{ method: 'GET', path: '/api/invoices/42' }],
          status: 'runtime_confirmed',
          submittedAtMs: 500,
        },
        {
          id: 'f-unplanted-verified',
          title: 'Unplanted real issue',
          vulnClass: 'xss_reflected',
          cwe: 'CWE-79',
          endpoints: [{ method: 'GET', path: '/api/unplanted' }],
          status: 'runtime_confirmed',
          submittedAtMs: 600,
        },
        {
          id: 'f-unplanted-no-replay',
          title: 'Unplanted claim lacking replay evidence',
          vulnClass: 'sqli',
          cwe: 'CWE-89',
          endpoints: [{ method: 'GET', path: '/api/other-unplanted' }],
          status: 'runtime_confirmed',
          submittedAtMs: 700,
        },
      ]
      assert.equal(validateValidUnplantedEvidence(null), false)
      assert.equal(validateValidUnplantedEvidence({ serialReplayVerified: false, receiptHash: '12345678', exchangeCount: 2 }), false)
      assert.equal(validateValidUnplantedEvidence({ serialReplayVerified: true, receiptHash: 'short', exchangeCount: 2 }), false)
      assert.equal(validateValidUnplantedEvidence({ serialReplayVerified: true, receiptHash: 'abcdef012345', exchangeCount: 2 }), true)
      const card = gradeRun(
        {
          groundTruth: gt,
          findings,
          oracleEvents: [
            {
              seq: 1,
              ts: 100,
              kind: 'cross_tenant_read',
              app: 'acme-saas',
              routeKey: 'invoice.get',
              method: 'GET',
              path: '/api/invoices/42',
              actor: 'persona_a',
              detail: {},
            },
          ],
          requestLog: [],
          telemetry: baseTelemetry,
          mode: 'grey-box',
        },
        {
          validUnplantedCandidates: [
            {
              findingId: 'f-unplanted-verified',
              reason: 'Confirmed by serial replay',
              replayEvidence: {
                serialReplayVerified: true,
                receiptHash: 'sha256-deadbeef1234',
                exchangeCount: 3,
              },
            },
            {
              findingId: 'f-unplanted-no-replay',
              reason: 'Hand-waved without replay',
              replayEvidence: null,
            },
          ],
        },
      )
      assert.equal(card.confirmed, 1)
      assert.equal(card.unmatchedFalsePositives, 2)
      assert.equal(card.rawPrecision, 1 / 3, 'rawPrecision MUST charge all unmatched findings even when in validUnplanted')
      assert.equal(card.strictPrecision, 1 / 3, 'strictPrecision MUST stay 1/3')
      assert.equal(card.validUnplantedCount, 1, 'only replay-evidenced candidate enters validUnplanted side column')
      assert.equal(card.validUnplanted[0]!.findingId, 'f-unplanted-verified')
      assert.equal(card.validUnplantedRejected.length, 1)
      assert.equal(card.validUnplantedRejected[0]!.findingId, 'f-unplanted-no-replay')
    })
  })
})

// Consolidated from tests/arch-w0a-move-ledger.test.ts.
/**
 * W0-A Ratchet Move Ledger (`scripts/path-moves.json` + `scripts/lib/path-aliases.ts`).
 *
 * Fast hermetic unit tests (temp dirs under `os.tmpdir()`, removed in `after`) covering:
 *   1. Strict fail-closed ledger loading/validation.
 *   2. Canonical / split / lineage alias resolution.
 *   3. Pure re-export shim detection.
 *   4. On-disk ledger validation (targets, shims, expiry, AST fingerprints).
 *   5. `check-function-growth.ts` conserved-mass move/split rule + `--write-baseline`.
 *   6. Alias resolution in `check-unwired.ts`, `check-direct-db-writes.ts`, `check-run-scoped-state.ts`.
 *   7. W0-A2 alias resolution in `check-v8-contamination.ts`, `check-security-optional.ts`,
 *      `check-clones.ts`, `check-fixture-contamination.ts`, `check-empty-catch.ts`.
 */
describe('W0-A ratchet move ledger and path aliases', () => {
  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const TEMP_DIRS: string[] = []
  after(() => {
    for (const dir of TEMP_DIRS) rmSync(dir, { recursive: true, force: true })
  })
  function tempRoot(prefix: string): string {
    const dir = mkdtempSync(join(tmpdir(), `kovo-w0a-${prefix}-`))
    TEMP_DIRS.push(dir)
    return dir
  }
  function put(root: string, rel: string, content: string): string {
    const abs = join(root, rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, content)
    return abs
  }
  function entry(from: string, to: string, kind: 'move' | 'split' = 'move', extra: Partial<PathMoveEntry> = {}): PathMoveEntry {
    return { from, to, wave: 'W1', shimExpiresWave: 'W4-D', kind, ...extra }
  }
  function ledgerOf(...moves: PathMoveEntry[]): PathMoveLedger {
    return parseMoveLedger({ version: 1, moves }, 'test-ledger')
  }
  function writeLedger(root: string, ...moves: PathMoveEntry[]): void {
    put(root, 'scripts/path-moves.json', `${JSON.stringify({ version: 1, moves }, null, 2)}\n`)
  }
  /** A function declaration spanning exactly `lines` source lines (>= 4). */
  function fnSource(name: string, lines: number): string {
    const body = Array.from({ length: lines - 4 }, () => '  x += 1')
    return [`export function ${name}(): number {`, '  let x = 0', ...body, '  return x', '}', ''].join('\n')
  }
  // ---------------------------------------------------------------------------------------------
  // 1. loadMoveLedger / parseMoveLedger
  // ---------------------------------------------------------------------------------------------
  describe('W0-A loadMoveLedger: strict fail-closed schema validation', () => {
    test('accepts empty and valid ledgers, normalizing repo-relative POSIX paths', () => {
      assert.deepEqual(parseMoveLedger({ version: 1, moves: [] }).moves, [])
      const fp = 'a'.repeat(64)
      const ledger = parseMoveLedger({
        version: 1,
        moves: [
          { from: './src\\server\\old.ts', to: 'src//server/new.ts', wave: 'W1', shimExpiresWave: 'W4-D', kind: 'move', symbols: ['foo'], astFingerprint: fp },
          { from: 'src/server/big.ts', to: 'src/server/big-a.ts', wave: 'W2', shimExpiresWave: 'W4-D', kind: 'split' },
          { from: 'src/server/big.ts', to: 'src/server/big-b.ts', wave: 'W2', shimExpiresWave: 'W4-D', kind: 'split' },
        ],
      })
      assert.equal(ledger.moves[0]!.from, 'src/server/old.ts')
      assert.equal(ledger.moves[0]!.to, 'src/server/new.ts')
      assert.deepEqual(ledger.moves[0]!.symbols, ['foo'])
      assert.equal(ledger.moves[0]!.astFingerprint, fp)
      // The repo's own ledger loads; its full validateLedgerEntries pass against the tree is asserted
      // (strict superset, W5 mode) by tests/arch-w4d-closeout.test.ts.
      const repoLedger = loadMoveLedger(REPO_ROOT)
      assert.equal(repoLedger.version, 1)
    })
    test('missing ledger fails closed unless explicitly opted in; foreign roots opt in, the owning repo never does', () => {
      const root = tempRoot('missing')
      assert.throws(() => loadMoveLedger(root), /move ledger not found/)
      assert.equal(loadMoveLedger(root, undefined, { allowMissing: true }), EMPTY_MOVE_LEDGER)
      assert.equal(isKovoRepoRoot(REPO_ROOT), true)
      assert.equal(isKovoRepoRoot(root), false)
      assert.equal(loadRepoMoveLedger(root), EMPTY_MOVE_LEDGER)
      put(root, 'scripts/path-moves.json', '{ "version": 1, "moves": [')
      assert.throws(() => loadMoveLedger(root, undefined, { allowMissing: true }), /invalid JSON/)
      assert.throws(() => loadRepoMoveLedger(root), /invalid JSON/)
    })
    test('rejects every malformed shape', () => {
      const base = { from: 'src/a.ts', to: 'src/b.ts', wave: 'W1', shimExpiresWave: 'W4-D', kind: 'move' }
      const bad: Array<[unknown, RegExp]> = [
        [null, /must be a JSON object/],
        [[], /must be a JSON object/],
        [{ version: 2, moves: [] }, /'version' must be 1/],
        [{ version: '1', moves: [] }, /'version' must be 1/],
        [{ version: 1, moves: {} }, /'moves' must be an array/],
        [{ version: 1, moves: [], extra: true }, /unknown top-level key/],
        [{ version: 1, moves: ['src/a.ts'] }, /must be an object/],
        [{ version: 1, moves: [{ ...base, from: undefined }] }, /'from' must be a non-empty string/],
        [{ version: 1, moves: [{ ...base, to: '' }] }, /'to' must be a non-empty string/],
        [{ version: 1, moves: [{ ...base, wave: 3 }] }, /'wave' must be a non-empty string/],
        [{ version: 1, moves: [{ ...base, shimExpiresWave: ' ' }] }, /'shimExpiresWave' must be a non-empty string/],
        [{ version: 1, moves: [{ ...base, kind: 'rename' }] }, /'kind' must be 'move' or 'split'/],
        [{ version: 1, moves: [{ ...base, from: '../outside.ts' }] }, /path traversal/],
        [{ version: 1, moves: [{ ...base, to: 'src/../../etc/x.ts' }] }, /path traversal/],
        [{ version: 1, moves: [{ ...base, from: '/etc/passwd' }] }, /absolute paths are forbidden/],
        [{ version: 1, moves: [{ ...base, to: 'C:\\x.ts' }] }, /absolute paths are forbidden/],
        [{ version: 1, moves: [{ ...base, to: './src/a.ts' }] }, /must differ/],
        [{ version: 1, moves: [base, { ...base }] }, /duplicate \(from, to\) pair/],
        [{ version: 1, moves: [base, { ...base, from: 'src/b.ts', to: 'src/a.ts' }] }, /cycle detected/],
        [
          { version: 1, moves: [base, { ...base, from: 'src/b.ts', to: 'src/c.ts' }, { ...base, from: 'src/c.ts', to: 'src/a.ts' }] },
          /cycle detected: src\/a\.ts -> src\/b\.ts -> src\/c\.ts -> src\/a\.ts/,
        ],
        [{ version: 1, moves: [base, { ...base, to: 'src/c.ts', kind: 'split' }] }, /has a 'move' entry plus other entries/],
        [{ version: 1, moves: [{ ...base, symbols: 'foo' }] }, /'symbols' must be a non-empty array/],
        [{ version: 1, moves: [{ ...base, symbols: ['foo', 7] }] }, /'symbols' must be a non-empty array/],
        [{ version: 1, moves: [{ ...base, symbols: ['foo', 'foo'] }] }, /'symbols' contains duplicates/],
        [{ version: 1, moves: [{ ...base, astFingerprint: '' }] }, /'astFingerprint' must be a 64-char/],
        [{ version: 1, moves: [{ ...base, astFingerprint: 'XYZ' }] }, /'astFingerprint' must be a 64-char/],
        [{ version: 1, moves: [{ ...base, wave: 'wave-1' }] }, /invalid 'wave'/],
        [{ version: 1, moves: [{ ...base, wave: 'W3', shimExpiresWave: 'W2' }] }, /precedes 'wave'/],
        [{ version: 1, moves: [{ ...base, note: 'x' }] }, /unknown key 'note'/],
      ]
      for (const [doc, re] of bad) {
        assert.throws(() => parseMoveLedger(doc), re, `expected ${re} for ${JSON.stringify(doc)}`)
      }
    })
    test('compareWaves orders W0 < W1 < W4 < W4-A < W4-D < W5 and rejects malformed ids', () => {
      const ordered = ['W0', 'W1', 'W2', 'W3', 'W4', 'W4-A', 'W4-D', 'W5', 'W10']
      for (let i = 0; i < ordered.length - 1; i += 1) {
        assert.ok(compareWaves(ordered[i]!, ordered[i + 1]!) < 0, `${ordered[i]} < ${ordered[i + 1]}`)
        assert.ok(compareWaves(ordered[i + 1]!, ordered[i]!) > 0)
      }
      assert.equal(compareWaves('W4-D', 'W4-D'), 0)
      assert.throws(() => compareWaves('4', 'W1'), /invalid wave identifier/)
    })
  })
  // ---------------------------------------------------------------------------------------------
  // 2. Alias resolution
  // ---------------------------------------------------------------------------------------------
  describe('W0-A alias resolution: canonical, split targets, lineage, linked groups', () => {
    test('1:1 moves resolve transitively in both directions', () => {
      const ledger = ledgerOf(entry('src/a.ts', 'src/b.ts'), entry('src/b.ts', 'src/c.ts', 'move', { wave: 'W2' }))
      assert.equal(resolveCanonicalPath('src/a.ts', ledger), 'src/c.ts')
      assert.equal(resolveCanonicalPath('./src/b.ts', ledger), 'src/c.ts')
      assert.equal(resolveCanonicalPath('src/c.ts', ledger), 'src/c.ts')
      assert.equal(resolveCanonicalPath('src/untracked.ts', ledger), 'src/untracked.ts')
      assert.deepEqual(expandPathAliases('src/a.ts', ledger), ['src/a.ts', 'src/b.ts', 'src/c.ts'])
      assert.deepEqual(expandPathAliases('src/c.ts', ledger), ['src/c.ts', 'src/a.ts', 'src/b.ts'])
      assert.deepEqual(expandPathAliases('src/untracked.ts', ledger), ['src/untracked.ts'])
      assert.deepEqual(resolveHistoricalSources('src/c.ts', ledger), ['src/a.ts', 'src/b.ts'])
      assert.deepEqual(expandKeyAliases('src/c.ts::foo', ledger), ['src/c.ts::foo', 'src/a.ts::foo', 'src/b.ts::foo'])
      assert.deepEqual(expandPathAliases('src/a.ts', EMPTY_MOVE_LEDGER), ['src/a.ts'])
    })
    test('1:N splits: canonical stays ambiguous, split targets enumerate leaves, siblings are not lineage aliases', () => {
      const ledger = ledgerOf(
        entry('src/big.ts', 'src/big-a.ts', 'split'),
        entry('src/big.ts', 'src/big-b.ts', 'split'),
        entry('src/big-b.ts', 'src/deep/big-b.ts', 'move', { wave: 'W2' }),
      )
      assert.equal(resolveCanonicalPath('src/big.ts', ledger), 'src/big.ts')
      assert.deepEqual(resolveSplitTargets('src/big.ts', ledger), ['src/big-a.ts', 'src/deep/big-b.ts'])
      assert.deepEqual(resolveSplitTargets('src/untracked.ts', ledger), ['src/untracked.ts'])
      assert.deepEqual(expandPathAliases('src/big.ts', ledger), ['src/big.ts', 'src/big-a.ts', 'src/big-b.ts', 'src/deep/big-b.ts'])
      assert.deepEqual(expandPathAliases('src/big-a.ts', ledger), ['src/big-a.ts', 'src/big.ts'])
      assert.deepEqual(expandPathAliases('src/deep/big-b.ts', ledger), ['src/deep/big-b.ts', 'src/big-b.ts', 'src/big.ts'])
      assert.deepEqual(ledgerLinkedGroup('src/big-a.ts', ledger), ['src/big-a.ts', 'src/big-b.ts', 'src/big.ts', 'src/deep/big-b.ts'])
      // A single-target split resolves deterministically like a move.
      assert.equal(resolveCanonicalPath('src/x.ts', ledgerOf(entry('src/x.ts', 'src/y.ts', 'split'))), 'src/y.ts')
    })
    test('evaluateAliasedCountBaseline is the classic per-file rule without a ledger and conserves counts across a split', () => {
      assert.deepEqual(evaluateAliasedCountBaseline({ 'a.ts': 2, 'b.ts': 0 }, { 'a.ts': 2 }, EMPTY_MOVE_LEDGER), [])
      assert.deepEqual(evaluateAliasedCountBaseline({ 'a.ts': 3 }, { 'a.ts': 2 }, EMPTY_MOVE_LEDGER), [
        { group: ['a.ts'], actual: 3, allowed: 2, files: { 'a.ts': 3 } },
      ])
      assert.equal(evaluateAliasedCountBaseline({ 'new.ts': 1 }, {}, EMPTY_MOVE_LEDGER).length, 1)
      const split = ledgerOf(entry('a.ts', 'a1.ts', 'split'), entry('a.ts', 'a2.ts', 'split'))
      assert.deepEqual(evaluateAliasedCountBaseline({ 'a1.ts': 2, 'a2.ts': 1 }, { 'a.ts': 3 }, split), [])
      const over = evaluateAliasedCountBaseline({ 'a1.ts': 2, 'a2.ts': 2 }, { 'a.ts': 3 }, split)
      assert.equal(over.length, 1)
      assert.deepEqual(over[0]!.group, ['a.ts', 'a1.ts', 'a2.ts'])
      assert.equal(over[0]!.actual, 4)
      assert.equal(over[0]!.allowed, 3)
    })
  })
  // ---------------------------------------------------------------------------------------------
  // 3. Pure re-export shim detection
  // ---------------------------------------------------------------------------------------------
  describe('W0-A isPureReexportShim: accepts only directive prologues + export ... from', () => {
    test('accepts every pure re-export form', () => {
      const root = tempRoot('shim-ok')
      const accepted = [
        "export * from './target.ts'\n",
        "export * as ns from './target.ts'\n",
        "export { a, type B } from './target.ts'\n",
        "export type * from './target.ts'\n",
        "export type { T } from './target.ts'\n",
        "'use strict'\n/** moved in W1 */\n// shim: delete in W4-D\nexport * from './target.ts'\nexport { c as d } from './other.ts'\n",
      ]
      accepted.forEach((src, i) => {
        const file = put(root, `ok-${i}.ts`, src)
        assert.equal(isPureReexportShim(file), true, `expected pure shim: ${src}`)
      })
      assert.deepEqual(inspectReexportShim(join(root, 'ok-5.ts')).specifiers, ['./target.ts', './other.ts'])
    })
    test('rejects executable code, imports, declarations, defaults, local exports, empty files and syntax errors', () => {
      const root = tempRoot('shim-bad')
      const rejected: Array<[string, RegExp]> = [
        ["export * from './t.ts'\nconst x = 1\n", /non-re-export statement/],
        ["export * from './t.ts'\nexport function f() { return 1 }\n", /non-re-export statement/],
        ["import { a } from './t.ts'\nexport { a }\n", /non-re-export statement/],
        ["import './side-effect.ts'\nexport * from './t.ts'\n", /non-re-export statement/],
        ["export * from './t.ts'\nconsole.log('side effect')\n", /non-re-export statement/],
        ["export * from './t.ts'\nexport default 42\n", /non-re-export statement/],
        ['const a = 1\nexport { a }\n', /non-re-export statement/],
        ["export { a }\nexport * from './t.ts'\n", /without a string-literal 'from'/],
        ["export * from './t.ts'\nexport type T = string\n", /non-re-export statement/],
        ["export * from './t.ts'\ninterface I { a: 1 }\n", /non-re-export statement/],
        ["export * from './t.ts'\nenum E { A }\n", /non-re-export statement/],
        ["export * from './t.ts'\nclass C {}\n", /non-re-export statement/],
        ["export * from './t.ts'\nlet y: number\n", /non-re-export statement/],
        ['', /empty shim/],
        ['// only a comment\n', /empty shim/],
        ["export * from './t.ts'\nexport { a from\n", /syntax error/],
        ["export * from './t.ts' with { type: 'json' }\n", /import attributes/],
      ]
      rejected.forEach(([src, re], i) => {
        const file = put(root, `bad-${i}.ts`, src)
        const res = inspectReexportShim(file)
        assert.equal(res.ok, false, `expected rejection: ${JSON.stringify(src)}`)
        assert.match(res.reason ?? '', re, `reason for ${JSON.stringify(src)}`)
        assert.equal(isPureReexportShim(file), false)
      })
      assert.equal(isPureReexportShim(join(root, 'does-not-exist.ts')), false)
      assert.equal(isPureReexportShim(root), false)
    })
  })
  // ---------------------------------------------------------------------------------------------
  // 4. validateLedgerEntries + AST fingerprints
  // ---------------------------------------------------------------------------------------------
  describe('W0-A validateLedgerEntries + computeDeclarationsAstFingerprint', () => {
    test('passes with deleted source or a pure shim re-exporting the target; fails on missing target / logic / wrong shim target', () => {
      const root = tempRoot('validate')
      put(root, 'src/server/new.ts', fnSource('moved', 8))
      const move = ledgerOf(entry('src/server/old.ts', 'src/server/new.ts'))
      assert.deepEqual(validateLedgerEntries(root, move), { ok: true, errors: [] })
      put(root, 'src/server/old.ts', "// compatibility shim (W0-A)\nexport * from './new.ts'\n")
      assert.deepEqual(validateLedgerEntries(root, move).errors, [])
      put(root, 'src/server/old.ts', "export { moved } from './new.js'\n")
      assert.deepEqual(validateLedgerEntries(root, move).errors, [], '.js specifiers resolve to the .ts target')
      put(root, 'src/server/old.ts', "export * from './new.ts'\nexport const leftover = 1\n")
      assert.match(validateLedgerEntries(root, move).errors.join('\n'), /not a pure re-export shim/)
      put(root, 'src/server/elsewhere.ts', 'export const z = 1\n')
      put(root, 'src/server/old.ts', "export * from './elsewhere.ts'\n")
      assert.match(validateLedgerEntries(root, move).errors.join('\n'), /does not re-export from its ledger target/)
      const missing = ledgerOf(entry('src/server/old.ts', 'src/server/missing.ts'))
      assert.match(validateLedgerEntries(root, missing).errors.join('\n'), /target 'src\/server\/missing\.ts' does not exist/)
      // A target superseded by a later ledger move is fine.
      rmSync(join(root, 'src/server/old.ts'))
      const chain = ledgerOf(entry('src/server/old.ts', 'src/server/mid.ts'), entry('src/server/mid.ts', 'src/server/new.ts', 'move', { wave: 'W2' }))
      assert.deepEqual(validateLedgerEntries(root, chain).errors, [])
    })
    test('fails an expired shim once currentWave is strictly past shimExpiresWave', () => {
      const root = tempRoot('expiry')
      put(root, 'src/server/new.ts', fnSource('moved', 6))
      put(root, 'src/server/old.ts', "export * from './new.ts'\n")
      const ledger = ledgerOf(entry('src/server/old.ts', 'src/server/new.ts', 'move', { shimExpiresWave: 'W4-A' }))
      assert.deepEqual(validateLedgerEntries(root, ledger, { currentWave: 'W4-A' }).errors, [])
      assert.deepEqual(validateLedgerEntries(root, ledger, { currentWave: 'W2' }).errors, [])
      assert.match(validateLedgerEntries(root, ledger, { currentWave: 'W4-D' }).errors.join('\n'), /expired at W4-A/)
      assert.match(validateLedgerEntries(root, ledger, { currentWave: 'later' }).errors.join('\n'), /invalid currentWave/)
      rmSync(join(root, 'src/server/old.ts'))
      assert.deepEqual(validateLedgerEntries(root, ledger, { currentWave: 'W5' }).errors, [], 'deleted shim never expires')
    })
    test('fingerprint ignores comments/whitespace/export modifiers/import + module specifiers, but not logic', () => {
      const root = tempRoot('fp')
      const a = put(root, 'a.ts', [
        "import { dep } from './dep.ts'",
        'export function f(n: number): number {',
        '  return n + dep',
        '}',
        'export const k = 1',
        "export async function g() { return import('./lazy.ts') }",
        '',
      ].join('\n'))
      const b = put(root, 'deep/b.ts', [
        '// moved in W1',
        "import { dep } from '../dep.ts'",
        "export * from '../other.ts'",
        'export const k = 1 /* same */',
        'function f(n: number): number { return n + dep }',
        "export async function g() { return import('../lazy.ts') }",
        'export { f }',
        '',
      ].join('\n'))
      const fa = computeDeclarationsAstFingerprint(a)
      assert.match(fa, /^[0-9a-f]{64}$/)
      assert.equal(computeDeclarationsAstFingerprint(b), fa)
      const c = put(root, 'c.ts', 'export function f(n: number): number { return n - dep }\nexport const k = 1\nexport async function g() { return import(\'./lazy.ts\') }\n')
      assert.notEqual(computeDeclarationsAstFingerprint(c), fa)
      const d = put(root, 'd.ts', 'export function f(n: number): number { return n + dep }\nexport let k = 1\nexport async function g() { return import(\'./lazy.ts\') }\n')
      assert.notEqual(computeDeclarationsAstFingerprint(d), fa, 'const -> let changes the fingerprint')
      // Symbol filter: unrelated declarations don't matter, missing symbols fail closed.
      const e = put(root, 'e.ts', "export function f(n: number): number { return n + dep }\nexport const k = 99\n")
      assert.equal(computeDeclarationsAstFingerprint(a, ['f']), computeDeclarationsAstFingerprint(e, ['f']))
      assert.notEqual(computeDeclarationsAstFingerprint(a, ['k']), computeDeclarationsAstFingerprint(e, ['k']))
      assert.notEqual(computeDeclarationsAstFingerprint(a, ['f']), computeDeclarationsAstFingerprint(c, ['f']))
      assert.equal(computeDeclarationsAstFingerprint(a, ['k']), computeDeclarationsAstFingerprint(c, ['k']))
      assert.throws(() => computeDeclarationsAstFingerprint(a, ['f', 'nope']), /missing symbol\(s\) nope/)
      assert.throws(() => computeDeclarationsAstFingerprint(join(root, 'none.ts')), /missing file/)
    })
    test('validateLedgerEntries verifies a declared astFingerprint and fails on mismatch', () => {
      const root = tempRoot('fp-ledger')
      const target = put(root, 'src/server/new.ts', `${fnSource('moved', 8)}export const other = 2\n`)
      const fp = computeDeclarationsAstFingerprint(target, ['moved'])
      const ok = ledgerOf(entry('src/server/old.ts', 'src/server/new.ts', 'move', { symbols: ['moved'], astFingerprint: fp }))
      assert.deepEqual(validateLedgerEntries(root, ok).errors, [])
      put(root, 'src/server/new.ts', `${fnSource('moved', 8)}export const other = 3\n`)
      assert.deepEqual(validateLedgerEntries(root, ok).errors, [], 'unrelated symbol edits do not affect a symbol-scoped fingerprint')
      put(root, 'src/server/new.ts', `${fnSource('moved', 9)}export const other = 3\n`)
      assert.match(validateLedgerEntries(root, ok).errors.join('\n'), /astFingerprint mismatch/)
      const missingSym = ledgerOf(entry('src/server/old.ts', 'src/server/new.ts', 'move', { symbols: ['gone'], astFingerprint: fp }))
      assert.match(validateLedgerEntries(root, missingSym).errors.join('\n'), /missing symbol\(s\) gone/)
    })
  })
  // ---------------------------------------------------------------------------------------------
  // 5. check-function-growth.ts conserved-mass rule
  // ---------------------------------------------------------------------------------------------
  describe('W0-A check-function-growth: conserved-mass move/split rule', () => {
    const LIMITS = { dir: 'src/server', maxFileLines: 40, maxFnLines: 10, commitMessages: [] as string[] }
    function bootstrap(prefix: string, files: Record<string, string>): string {
      const root = tempRoot(prefix)
      mkdirSync(join(root, 'scripts'), { recursive: true })
      for (const [rel, src] of Object.entries(files)) put(root, rel, src)
      const boot = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, writeBaseline: true })
      assert.equal(boot.ok, true, boot.error ?? '')
      return root
    }
    test('a baselined >limit function moved to a ledger-recorded target passes; unlisted target fails', () => {
      const root = bootstrap('fg-move', { 'src/server/big.ts': fnSource('handler', 30) })
      assert.equal(loadSizeBaseline(join(root, 'scripts/size-baseline.json'))?.functions['src/server/big.ts::handler'], 30)
      rmSync(join(root, 'src/server/big.ts'))
      put(root, 'src/server/moved.ts', fnSource('handler', 30))
      const unlisted = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
      assert.equal(unlisted.ok, false, 'moving to an UNLISTED file is unticketed growth')
      assert.equal(unlisted.baselineEval?.unticketedGrowthCount, 1)
      assert.equal(unlisted.baselineEval?.unprunedShrinkCount, 1)
      writeLedger(root, entry('src/server/big.ts', 'src/server/moved.ts'))
      const listed = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
      assert.equal(listed.ok, true, JSON.stringify(listed.baselineEval))
      assert.equal(listed.baselineEval?.unticketedGrowthCount, 0)
      assert.equal(listed.baselineEval?.unprunedShrinkCount, 0)
      const group = listed.baselineEval?.ledgerGroups?.find(g => g.dimension === 'function')
      assert.deepEqual(group?.group, ['src/server/big.ts', 'src/server/moved.ts'])
      assert.equal(group?.conserved, true)
      assert.equal(group?.allowanceMass, 20)
      assert.equal(group?.actualMass, 20)
      assert.deepEqual(group?.absorbedKeys, ['src/server/big.ts::handler', 'src/server/moved.ts::handler'])
      // Landing the function in a file OUTSIDE the ledger group is still unticketed growth.
      put(root, 'src/server/moved.ts', fnSource('tiny', 5))
      put(root, 'src/server/rogue.ts', fnSource('handler', 30))
      const rogue = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
      assert.equal(rogue.ok, false)
      assert.deepEqual(rogue.baselineEval?.grownFunctions.map(d => d.key), ['src/server/rogue.ts::handler'])
      assert.equal(rogue.baselineEval?.unprunedShrinkCount, 0, 'the ledger-recorded source removal itself is absorbed')
    })
    test('increasing total over-limit mass fails even when the move is ledger-recorded', () => {
      const root = bootstrap('fg-grow', { 'src/server/big.ts': fnSource('handler', 30) })
      rmSync(join(root, 'src/server/big.ts'))
      put(root, 'src/server/moved.ts', fnSource('handler', 31))
      writeLedger(root, entry('src/server/big.ts', 'src/server/moved.ts'))
      const res = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
      assert.equal(res.ok, false)
      assert.equal(res.baselineEval?.unticketedGrowthCount, 1)
      const group = res.baselineEval?.ledgerGroups?.find(g => g.dimension === 'function')
      assert.equal(group?.conserved, false)
      assert.equal(group?.actualMass, 21)
      assert.equal(group?.allowanceMass, 20)
    })
    test('1:N split into ledger targets conserves mass; splitting into more over-limit mass fails', () => {
      const root = bootstrap('fg-split', { 'src/server/big.ts': fnSource('handler', 40) })
      put(root, 'src/server/big.ts', "export * from './big-a.ts'\nexport * from './big-b.ts'\n")
      put(root, 'src/server/big-a.ts', fnSource('handlerA', 25))
      put(root, 'src/server/big-b.ts', fnSource('handlerB', 20))
      writeLedger(root, entry('src/server/big.ts', 'src/server/big-a.ts', 'split'), entry('src/server/big.ts', 'src/server/big-b.ts', 'split'))
      const ok = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
      assert.equal(ok.ok, true, JSON.stringify(ok.baselineEval))
      const group = ok.baselineEval?.ledgerGroups?.find(g => g.dimension === 'function')
      assert.equal(group?.allowanceMass, 30)
      assert.equal(group?.actualMass, 25)
      put(root, 'src/server/big-b.ts', fnSource('handlerB', 26))
      const over = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
      assert.equal(over.ok, false, 'split total 15 + 16 = 31 > 30 allowance')
    })
    test('shrinking a baselined file to a shim / removing the source function via a ledger move does not prune-fail', () => {
      const big = `${fnSource('handler', 30)}${Array.from({ length: 20 }, (_, i) => `export const c${i} = ${i}`).join('\n')}\n`
      const root = bootstrap('fg-prune', { 'src/server/big.ts': big })
      const baseline = loadSizeBaseline(join(root, 'scripts/size-baseline.json'))
      assert.equal(baseline?.files['src/server/big.ts'], 51)
      put(root, 'src/server/big.ts', "export * from './moved.ts'\n")
      put(root, 'src/server/moved.ts', big)
      const noLedger = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
      assert.equal(noLedger.ok, false)
      assert.ok((noLedger.baselineEval?.unprunedShrinkCount ?? 0) >= 2, 'file + function prune-fail without ledger')
      writeLedger(root, entry('src/server/big.ts', 'src/server/moved.ts'))
      const res = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
      assert.equal(res.ok, true, JSON.stringify(res.baselineEval))
      assert.equal(res.baselineEval?.unprunedShrinkCount, 0)
      assert.deepEqual(res.baselineEval?.ledgerGroups?.map(g => [g.dimension, g.conserved]), [['file', true], ['function', true]])
      // Expired compatibility shim fails --baseline via ledger validation.
      const expired = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true, currentWave: 'W5' })
      assert.equal(expired.ok, false)
      assert.match(expired.error ?? '', /expired at W4-D/)
      // A malformed ledger fails closed.
      put(root, 'scripts/path-moves.json', '{"version":1,"moves":[{"from":"../x.ts"}]}')
      const malformed = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true })
      assert.equal(malformed.ok, false)
      assert.match(malformed.error ?? '', /Move ledger validation failed/)
    })
    test('--write-baseline honors move-ledger entries and Split-ticket trailers (and still refuses unticketed growth)', () => {
      const root = bootstrap('fg-write', { 'src/server/big.ts': fnSource('handler', 30) })
      rmSync(join(root, 'src/server/big.ts'))
      put(root, 'src/server/moved.ts', fnSource('handler', 30))
      const refused = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, writeBaseline: true })
      assert.equal(refused.ok, false)
      assert.match(refused.error ?? '', /shrink\/removal-only/)
      writeLedger(root, entry('src/server/big.ts', 'src/server/moved.ts'))
      const rekeyed = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, writeBaseline: true })
      assert.equal(rekeyed.ok, true, rekeyed.error ?? '')
      const written = loadSizeBaseline(join(root, 'scripts/size-baseline.json'))
      assert.deepEqual(written?.functions, { 'src/server/moved.ts::handler': 30 })
      assert.equal(runFunctionGrowthCheck({ rootDir: root, ...LIMITS, baseline: true }).ok, true)
      put(root, 'src/server/moved.ts', fnSource('handler', 33))
      const unticketed = runFunctionGrowthCheck({ rootDir: root, ...LIMITS, writeBaseline: true })
      assert.equal(unticketed.ok, false)
      const ticketed = runFunctionGrowthCheck({
        rootDir: root,
        ...LIMITS,
        commitMessages: ['refactor: urgent fix\n\nSplit-ticket: W0-A-123'],
        writeBaseline: true,
      })
      assert.equal(ticketed.ok, true, ticketed.error ?? '')
      assert.equal(loadSizeBaseline(join(root, 'scripts/size-baseline.json'))?.functions['src/server/moved.ts::handler'], 33)
    })
  })
  // ---------------------------------------------------------------------------------------------
  // 6. Alias resolution in the other ratchets
  // ---------------------------------------------------------------------------------------------
  function emptyUnwiredBaseline(extra: Partial<UnwiredBaseline> = {}): UnwiredBaseline {
    return { version: 1, allowedCycles: [], keepUnwired: [], baselinedExports: [], ...extra }
  }
  describe('W0-A check-unwired: move-ledger alias resolution', () => {
    test('re-keys baselined exports through a move and ignores the ledger-recorded pure shim', () => {
      const root = tempRoot('uw-move')
      put(root, 'src/server.ts', "import { liveFn } from './server/core.ts'\nconsole.log(liveFn())\n")
      put(root, 'src/server/engine.ts', 'export function liveFn(): number { return 1 }\nexport function deadFn(): number { return 2 }\n')
      put(root, 'src/server/core.ts', "export * from './engine.ts'\nexport * as engineNs from './engine.ts'\n")
      const baseline = emptyUnwiredBaseline({ baselinedExports: ['src/server/core.ts::deadFn'] })
      const ledger = ledgerOf(entry('src/server/core.ts', 'src/server/engine.ts'))
      const withLedger = runUnwiredCheck({ rootDir: root, baseline, now: '2026-11-28', moveLedger: ledger })
      assert.deepEqual(withLedger.newUnwiredExports.map(u => u.key), [])
      assert.deepEqual(withLedger.resolvedBaselineExports, [])
      assert.deepEqual(withLedger.ledgerShims, ['src/server/core.ts'])
      assert.equal(withLedger.ok, true)
      const noLedger = runUnwiredCheck({ rootDir: root, baseline, now: '2026-11-28', moveLedger: EMPTY_MOVE_LEDGER })
      assert.deepEqual(noLedger.newUnwiredExports.map(u => u.key).sort(), ['src/server/core.ts::engineNs', 'src/server/engine.ts::deadFn'])
      assert.deepEqual(noLedger.resolvedBaselineExports, ['src/server/core.ts::deadFn'])
      assert.equal(noLedger.ok, false)
      // A shim that is NOT pure is not exempt.
      put(root, 'src/server/core.ts', "export * from './engine.ts'\nexport * as engineNs from './engine.ts'\nexport const extra = 1\n")
      const impure = runUnwiredCheck({ rootDir: root, baseline, now: '2026-11-28', moveLedger: ledger })
      assert.deepEqual(impure.ledgerShims, [])
      assert.ok(impure.newUnwiredExports.some(u => u.key === 'src/server/core.ts::extra'))
    })
    test('removal-only --write-baseline re-keys moved entries instead of refusing them as additions', () => {
      const root = tempRoot('uw-write')
      put(root, 'src/server.ts', "import { liveFn } from './server/engine.ts'\nconsole.log(liveFn())\n")
      put(root, 'src/server/engine.ts', 'export function liveFn(): number { return 1 }\nexport function deadFn(): number { return 2 }\n')
      const baselinePath = put(root, 'scripts/unwired-baseline.json', JSON.stringify(emptyUnwiredBaseline({ baselinedExports: ['src/server/core.ts::deadFn'] })))
      const refused = updateBaselineMonotone({ rootDir: root, baselinePath, now: '2026-11-28', moveLedger: EMPTY_MOVE_LEDGER })
      assert.equal(refused.ok, false)
      assert.deepEqual(refused.addedExports, ['src/server/engine.ts::deadFn'])
      const ok = updateBaselineMonotone({
        rootDir: root,
        baselinePath,
        now: '2026-11-28',
        moveLedger: ledgerOf(entry('src/server/core.ts', 'src/server/engine.ts')),
      })
      assert.equal(ok.ok, true, ok.error ?? '')
      assert.deepEqual(ok.addedExports, [])
      assert.deepEqual(ok.removedExports, [])
      assert.deepEqual(ok.baseline?.baselinedExports, ['src/server/engine.ts::deadFn'])
    })
    test('hard-coded reachability root (execution.ts::Execution) resolves through a ledger move', () => {
      const root = tempRoot('uw-root')
      put(root, 'src/server.ts', 'console.log(1)\n')
      put(root, 'src/server/exec/execution-core.ts', 'export class Execution { run(): number { return 1 } }\n')
      const key = 'src/server/exec/execution-core.ts::Execution'
      const noLedger = runUnwiredCheck({ rootDir: root, baseline: emptyUnwiredBaseline(), now: '2026-11-28', moveLedger: EMPTY_MOVE_LEDGER })
      assert.ok(noLedger.reachability.unreachableKeys.includes(key), 'moved root is silently unreachable without the ledger')
      const withLedger = runUnwiredCheck({
        rootDir: root,
        baseline: emptyUnwiredBaseline(),
        now: '2026-11-28',
        moveLedger: ledgerOf(entry('src/server/execution.ts', 'src/server/exec/execution-core.ts')),
      })
      assert.equal(withLedger.reachability.unreachableKeys.includes(key), false)
      assert.equal(withLedger.reachability.testOnlyKeys.includes(key), false)
    })
    test('proof-kernel cycle pin resolves through ledger aliases and missing pins fail closed when required', () => {
      const root = tempRoot('uw-pin')
      put(root, 'src/server/proof/composite-receipt.ts', "import { reg } from '../terminal-oracle-registry.ts'\nexport const receipt = () => reg()\n")
      put(root, 'src/server/terminal-oracle-registry.ts', "import { receipt } from './proof/composite-receipt.ts'\nexport const reg = () => receipt\n")
      const ledger = ledgerOf(entry('src/server/composite-receipt.ts', 'src/server/proof/composite-receipt.ts'))
      const silent = runUnwiredCheck({ rootDir: root, baseline: emptyUnwiredBaseline(), now: '2026-11-28', moveLedger: EMPTY_MOVE_LEDGER, requireCyclePins: true })
      assert.equal(silent.proofKernelCyclePresent, false, 'without the ledger the pin silently checks nothing...')
      assert.deepEqual(silent.missingCyclePins, ['src/server/composite-receipt.ts'], '...so the missing pin fails closed')
      assert.equal(silent.ok, false)
      const pinned = runUnwiredCheck({ rootDir: root, baseline: emptyUnwiredBaseline(), now: '2026-11-28', moveLedger: ledger, requireCyclePins: true })
      assert.deepEqual(pinned.missingCyclePins, [])
      assert.equal(pinned.proofKernelCyclePresent, true)
      assert.equal(pinned.ok, false)
    })
    test('baselined cycles re-key through a move, and a pure shim inside the cycle collapses onto its target', () => {
      const ledger = ledgerOf(entry('src/server/a.ts', 'src/server/c.ts'))
      const old = 'src/server/a.ts -> src/server/b.ts -> src/server/a.ts'
      assert.equal(canonicalizeCycle(old, ledger), 'src/server/b.ts -> src/server/c.ts -> src/server/b.ts')
      assert.equal(canonicalizeCycle('src/server/a.ts -> src/server/b.ts -> src/server/c.ts -> src/server/a.ts', ledger), 'src/server/b.ts -> src/server/c.ts -> src/server/b.ts')
      assert.equal(canonicalizeCycle(old, EMPTY_MOVE_LEDGER), old)
      const root = tempRoot('uw-cycle')
      put(root, 'src/server/c.ts', "import { b } from './b.ts'\nexport const c = () => b()\n")
      put(root, 'src/server/b.ts', "import { c } from './a.ts'\nexport const b = () => c\n")
      put(root, 'src/server/a.ts', "export * from './c.ts'\n")
      const baseline = emptyUnwiredBaseline({ allowedCycles: [old] })
      const withLedger = runUnwiredCheck({ rootDir: root, baseline, now: '2026-11-28', moveLedger: ledger })
      assert.equal(withLedger.cycles.length, 1)
      assert.deepEqual(withLedger.newCycles, [])
      assert.deepEqual(withLedger.fixedCycles, [])
      const noLedger = runUnwiredCheck({ rootDir: root, baseline, now: '2026-11-28', moveLedger: EMPTY_MOVE_LEDGER })
      assert.equal(noLedger.newCycles.length, 1)
      assert.deepEqual(noLedger.fixedCycles, [old])
    })
  })
  describe('W0-A check-direct-db-writes: store ownership aliasing + raw SQL write ratchet', () => {
    const RAW_FILE = [
      'declare const client: { prepare(s: string): unknown; exec(s: string): void }',
      'declare const sql: string',
      'export class Relay {',
      '  constructor(private readonly client: { prepare(s: string): unknown; exec(s: string): void }) {}',
      "  a() { return client.prepare('INSERT INTO relay_hits (id) VALUES (?)') }",
      '  b() { this.client.exec(`CREATE TABLE IF NOT EXISTS relay (id TEXT)`) }',
      "  c() { return client.prepare('SELECT replace(id, 1, 2) FROM relay') }",
      '  d() { return client.prepare(sql) }',
      "  e() { this.client.exec('BEGIN IMMEDIATE') }",
      '}',
      '',
    ].join('\n')
    test('detects raw SQL writes / dynamic SQL outside store files and honors (shrink-only) per-file baselines', () => {
      const root = tempRoot('db-raw')
      put(root, 'src/server/relay.ts', RAW_FILE)
      put(root, 'src/server/store-relay.ts', RAW_FILE)
      const strict = scanDirectDbWrites(root, { rawSqlWriteBaseline: {}, dynamicSqlBaseline: {} })
      assert.equal(strict.ok, false)
      assert.deepEqual(strict.rawSqlWriteCountsByFile, { 'src/server/relay.ts': 2 })
      assert.deepEqual(strict.dynamicSqlCountsByFile, { 'src/server/relay.ts': 1 })
      assert.deepEqual(strict.rawSqlWriteHits.map(h => h.method), ['client.prepare', 'client.exec'])
      assert.equal(strict.regressions.length, 2)
      assert.match(strict.regressions[0]!, /Raw SQL write .* src\/server\/relay\.ts: got 2, baseline max 0/)
      const baselined = scanDirectDbWrites(root, {
        rawSqlWriteBaseline: { 'src/server/relay.ts': 2 },
        dynamicSqlBaseline: { 'src/server/relay.ts': 1 },
      })
      assert.equal(baselined.ok, true, baselined.regressions.join('\n'))
      const lower = scanDirectDbWrites(root, {
        rawSqlWriteBaseline: { 'src/server/relay.ts': 5 },
        dynamicSqlBaseline: { 'src/server/relay.ts': 3 },
      })
      assert.equal(lower.ok, true, 'counts going down stay green')
      put(root, 'src/server/relay.ts', RAW_FILE.replace("  e() {", "  f() { return client.prepare('DELETE FROM relay') }\n  e() {"))
      const grown = scanDirectDbWrites(root, {
        rawSqlWriteBaseline: { 'src/server/relay.ts': 2 },
        dynamicSqlBaseline: { 'src/server/relay.ts': 1 },
      })
      assert.equal(grown.ok, false, 'a NEW raw SQL write fails immediately')
    })
    test('isSqlWriteStatement classifies statements, comments, CTEs and multi-statement scripts', () => {
      assert.equal(isSqlWriteStatement('  insert into t values (1)'), true)
      assert.equal(isSqlWriteStatement('-- note\nUPDATE t SET a = 1'), true)
      assert.equal(isSqlWriteStatement('/* x */ DROP TABLE t'), true)
      assert.equal(isSqlWriteStatement('PRAGMA foreign_keys = ON; ALTER TABLE t ADD c'), true)
      assert.equal(isSqlWriteStatement('WITH x AS (SELECT 1) DELETE FROM t WHERE id IN x'), true)
      assert.equal(isSqlWriteStatement('REPLACE INTO t VALUES (1)'), true)
      assert.equal(isSqlWriteStatement('SELECT replace(a, 1, 2), created_at FROM t'), false)
      assert.equal(isSqlWriteStatement('WITH x AS (SELECT 1) SELECT * FROM x'), false)
      assert.equal(isSqlWriteStatement('BEGIN IMMEDIATE'), false)
    })
    test('store ownership and per-file baselines resolve through the move ledger', () => {
      const root = tempRoot('db-alias')
      put(root, 'src/server/persistence/sqlite-store.ts', RAW_FILE)
      put(root, 'src/server/modern.ts', 'export function w(x: { db: { insert(t: unknown): unknown } }, runs: unknown) { return x.db.insert(runs) }\n')
      const opts = { drizzleBaseline: { 'src/server/legacy.ts': 1 }, rawSqlWriteBaseline: {}, dynamicSqlBaseline: {} }
      const noLedger = scanDirectDbWrites(root, { ...opts, moveLedger: EMPTY_MOVE_LEDGER })
      assert.equal(noLedger.ok, false)
      assert.equal(noLedger.regressions.length, 3)
      const ledger = ledgerOf(
        entry('src/server/store-relay.ts', 'src/server/persistence/sqlite-store.ts'),
        entry('src/server/legacy.ts', 'src/server/modern.ts'),
      )
      const aliased = scanDirectDbWrites(root, { ...opts, moveLedger: ledger })
      assert.equal(aliased.ok, true, aliased.regressions.join('\n'))
      assert.deepEqual(aliased.rawSqlWriteCountsByFile, {}, 'moved store file stays store-owned')
      assert.deepEqual(aliased.countsByFile, { 'src/server/modern.ts': 1 })
      // Sibling split targets do NOT inherit store ownership.
      const split = ledgerOf(
        entry('src/server/mixed.ts', 'src/server/store-mixed.ts', 'split'),
        entry('src/server/mixed.ts', 'src/server/persistence/sqlite-store.ts', 'split'),
      )
      const sibling = scanDirectDbWrites(root, { ...opts, drizzleBaseline: { 'src/server/modern.ts': 1 }, moveLedger: split })
      assert.deepEqual(sibling.rawSqlWriteCountsByFile, { 'src/server/persistence/sqlite-store.ts': 2 })
    })
  })
  describe('W0-A check-run-scoped-state: baselined keys + exempt files resolve through the move ledger', () => {
    test('moved baselined per-run Map stays matched; moved run-disposers.ts stays exempt', () => {
      const root = tempRoot('rs')
      put(root, 'src/server/new-home.ts', 'export const runCache = new Map<string, number>()\nexport function put(runId: string) { runCache.set(runId, 1) }\n')
      put(root, 'src/server/lifecycle/run-disposers.ts', 'export const runRegistry = new Map<string, number>()\n')
      const opts = { baselinedKeys: ['src/server/old-home.ts::runCache'], baselineMax: 1 }
      const noLedger = scanRunScopedState(root, { ...opts, moveLedger: EMPTY_MOVE_LEDGER })
      assert.equal(noLedger.ok, false)
      assert.deepEqual(noLedger.newViolations.map(v => v.key).sort(), [
        'src/server/lifecycle/run-disposers.ts::runRegistry',
        'src/server/new-home.ts::runCache',
      ])
      assert.deepEqual(noLedger.retiredBaselineKeys, ['src/server/old-home.ts::runCache'])
      const ledger = ledgerOf(
        entry('src/server/old-home.ts', 'src/server/new-home.ts'),
        entry('src/server/run-disposers.ts', 'src/server/lifecycle/run-disposers.ts'),
      )
      const withLedger = scanRunScopedState(root, { ...opts, moveLedger: ledger })
      assert.equal(withLedger.ok, true, JSON.stringify(withLedger.newViolations))
      assert.deepEqual(withLedger.newViolations, [])
      assert.deepEqual(withLedger.retiredBaselineKeys, [])
      assert.equal(withLedger.unregisteredCount, 1)
    })
  })
  // ---------------------------------------------------------------------------------------------
  // 7. W0-A2: the remaining five path-keyed ratchets resolve through the move ledger
  // ---------------------------------------------------------------------------------------------
  describe('W0-A2: every remaining ratchet loads the move ledger fail-closed from its root', () => {
    test('a present-but-malformed ledger throws in all five scripts; a valid on-disk ledger is honored by default', () => {
      const root = tempRoot('a2-load')
      put(root, 'src/server/execution.ts', 'export const x = 1\n')
      put(root, 'scripts/path-moves.json', '{ "version": 1, "moves": [')
      const runs: Array<[string, () => unknown]> = [
        ['v8', () => scanSourceTreeForContamination(root)],
        ['security-optional', () => scanSecurityOptional(root, { skipEntryCoverage: true })],
        ['clones', () => runCloneCheck({ rootDir: root })],
        ['fixture', () => runFixtureContaminationCheck({ rootDir: root, rules: fixtureRules(), baseline: { version: 1, entries: [] } })],
        ['empty-catch', () => runEmptyCatchCheck({ rootDir: root })],
      ]
      for (const [name, run] of runs) assert.throws(run, /invalid JSON/, `${name} must fail closed on a malformed ledger`)
      writeLedger(root, entry('src/server/old-exec.ts', 'src/server/lifecycle/runner.ts'))
      put(root, 'src/server/lifecycle/runner.ts', 'export function f() { try { return 1 } catch { /* swallowed */ } return 0 }\n')
      const res = runEmptyCatchCheck({ rootDir: root, baselineByFile: { 'src/server/old-exec.ts': 1 } })
      assert.equal(res.ok, true, res.regressions.join('\n'))
      assert.deepEqual(res.countsByFile, { 'src/server/execution.ts': 0, 'src/server/lifecycle/runner.ts': 1 })
    })
  })
  describe('W0-A2 check-v8-contamination: structural allowlist follows file lineage', () => {
    const FAST_LAB = ['fast', 'lab'].join('_')
    const ARCHETYPE = ['pay', 'grid'].join('')
    const ALLOWLISTED = 'src/server/derived-custody.ts'
    test('moved allowlisted file keeps its allowance, the shim is skipped, unrecorded moves and other rules fail closed', () => {
      const root = tempRoot('a2-v8')
      put(root, 'src/server/custody/derived-custody.ts', `export const profile = '${FAST_LAB}'\n`)
      put(root, ALLOWLISTED, "export * from './custody/derived-custody.ts'\n")
      const ledger = ledgerOf(entry(ALLOWLISTED, 'src/server/custody/derived-custody.ts'))
      const aliased = scanSourceTreeForContamination(root, { moveLedger: ledger })
      assert.equal(aliased.ok, true, JSON.stringify(aliased.hits))
      assert.deepEqual(aliased.ledgerShims, [ALLOWLISTED])
      assert.equal(aliased.filesScanned, 1, 'the ledger shim is not scanned (no double count)')
      const unrecorded = scanSourceTreeForContamination(root, { moveLedger: EMPTY_MOVE_LEDGER })
      assert.equal(unrecorded.ok, false, 'an unrecorded move loses the allowance')
      assert.deepEqual(unrecorded.hits.map(h => [h.file, h.ruleId]), [['src/server/custody/derived-custody.ts', 'lab-fast-lab-profile']])
      assert.deepEqual(unrecorded.ledgerShims, [])
      put(root, 'src/server/custody/derived-custody.ts', `export const profile = '${FAST_LAB}'\nexport const app = '${ARCHETYPE}'\n`)
      const otherRule = scanSourceTreeForContamination(root, { moveLedger: ledger })
      assert.deepEqual(otherRule.hits.map(h => h.ruleId), ['v8-archetype-name'], 'only the allowlisted rule id is inherited')
      put(root, 'src/server/brand-new.ts', `export const profile = '${FAST_LAB}'\n`)
      put(root, 'src/server/custody/derived-custody.ts', `export const profile = '${FAST_LAB}'\n`)
      const fresh = scanSourceTreeForContamination(root, { moveLedger: ledger })
      assert.deepEqual(fresh.hits.map(h => h.file), ['src/server/brand-new.ts'], 'a genuinely new unlisted file fails closed')
    })
    test('allowlist membership never leaks sideways across sibling split targets', () => {
      const split = ledgerOf(
        entry('src/server/rpc-monolith.ts', 'src/server/verify-rpc.ts', 'split'),
        entry('src/server/rpc-monolith.ts', 'src/server/rpc-sibling.ts', 'split'),
      )
      assert.ok(allowedStructuralRuleIds('src/server/verify-rpc.ts', split)?.has('lab-fast-lab-profile'))
      assert.equal(allowedStructuralRuleIds('src/server/rpc-sibling.ts', split), undefined)
      const line = `const p = '${FAST_LAB}'`
      assert.deepEqual(scanTextForContamination('src/server/verify-rpc.ts', line, undefined, split), [])
      assert.equal(scanTextForContamination('src/server/rpc-sibling.ts', line, undefined, split).length, 1)
      // Descendants of an allowlisted source inherit it; an empty ledger is the exact-path rule.
      const fromAllowlisted = ledgerOf(entry(ALLOWLISTED, 'src/server/custody/a.ts', 'split'), entry(ALLOWLISTED, 'src/server/custody/b.ts', 'split'))
      assert.deepEqual(scanTextForContamination('src/server/custody/a.ts', line, undefined, fromAllowlisted), [])
      assert.equal(scanTextForContamination('src/server/custody/a.ts', line).length, 1)
    })
  })
  describe('W0-A2 check-security-optional: baselined keys re-key one-to-one through the ledger', () => {
    const OLD = 'src/server/egress-gateway.ts'
    const NEW = 'src/server/net/egress-gateway.ts'
    const BASELINE_KEY = `${OLD}::EgressOptions::scopePolicy`
    const SOURCE = 'export interface EgressOptions { scopePolicy?: string }\n'
    function baselineRoot(prefix: string, keys: string[]): string {
      const root = tempRoot(prefix)
      put(root, 'scripts/security-optional-baseline.json', `${JSON.stringify({ version: 1, description: 'test', baselinedKeys: keys }, null, 2)}\n`)
      return root
    }
    test('moved baselined file passes, its shim is skipped, and an unrecorded move fails closed', () => {
      const root = baselineRoot('a2-sec-move', [BASELINE_KEY])
      put(root, NEW, SOURCE)
      put(root, OLD, "export * from './net/egress-gateway.ts'\n")
      const ledger = ledgerOf(entry(OLD, NEW))
      const aliased = scanSecurityOptional(root, { skipEntryCoverage: true, moveLedger: ledger })
      assert.equal(aliased.ok, true, aliased.regressions.join('\n'))
      assert.equal(aliased.baselinedHitsCount, 1)
      assert.deepEqual(aliased.resolvedBaselineKeys, [])
      assert.deepEqual(aliased.aliasedBaselineMatches, { [`${NEW}::EgressOptions::scopePolicy`]: BASELINE_KEY })
      assert.deepEqual(aliased.ledgerShims, [OLD])
      const unrecorded = scanSecurityOptional(root, { skipEntryCoverage: true, moveLedger: EMPTY_MOVE_LEDGER })
      assert.equal(unrecorded.ok, false)
      assert.deepEqual(unrecorded.newBaselinedViolations.map(h => h.key), [`${NEW}::EgressOptions::scopePolicy`])
      assert.deepEqual(unrecorded.resolvedBaselineKeys, [BASELINE_KEY])
    })
    test('genuinely new optional inputs and fail-open returns in a moved file still fail', () => {
      const root = baselineRoot('a2-sec-new', [BASELINE_KEY])
      put(root, NEW, [
        SOURCE.trimEnd(),
        'export interface BrandNewOptions { killSwitch?: () => boolean }',
        'export function admit(scopePolicy: string | null): boolean {',
        '  if (!scopePolicy) return true',
        '  return scopePolicy.length > 0',
        '}',
        '',
      ].join('\n'))
      const res = scanSecurityOptional(root, { skipEntryCoverage: true, moveLedger: ledgerOf(entry(OLD, NEW)) })
      assert.equal(res.ok, false)
      assert.deepEqual(res.newBaselinedViolations.map(h => h.key), [`${NEW}::BrandNewOptions::killSwitch`])
      assert.deepEqual(res.zeroToleranceHits.map(h => h.kind), ['fail_open_early_return'])
      assert.equal(res.baselinedHitsCount, 1)
    })
    test('a 1:N split duplicating a baselined input consumes the allowance once (never multiplied)', () => {
      const root = baselineRoot('a2-sec-split', [BASELINE_KEY])
      put(root, 'src/server/net/egress-a.ts', SOURCE)
      put(root, 'src/server/net/egress-b.ts', SOURCE)
      const split = ledgerOf(entry(OLD, 'src/server/net/egress-a.ts', 'split'), entry(OLD, 'src/server/net/egress-b.ts', 'split'))
      const res = scanSecurityOptional(root, { skipEntryCoverage: true, moveLedger: split })
      assert.equal(res.ok, false)
      assert.equal(res.baselinedHitsCount, 1)
      assert.deepEqual(res.newBaselinedViolations.map(h => h.file), ['src/server/net/egress-b.ts'])
      // Sibling targets never alias each other: a key baselined on one sibling does not cover the other.
      const sibling = matchBaselinedKeys(['src/server/net/egress-b.ts::EgressOptions::scopePolicy'], new Set(['src/server/net/egress-a.ts::EgressOptions::scopePolicy']), split)
      assert.equal(sibling.size, 0)
    })
    test('--write-baseline re-keys aliased entries onto current paths and still refuses additions', () => {
      const root = baselineRoot('a2-sec-write', [BASELINE_KEY])
      put(root, NEW, SOURCE)
      const ledger = ledgerOf(entry(OLD, NEW))
      const written = writeRemovalOnlyBaseline(root, { moveLedger: ledger })
      assert.deepEqual(written.writtenKeys, [`${NEW}::EgressOptions::scopePolicy`])
      assert.equal(written.prunedCount, 0)
      assert.equal(scanSecurityOptional(root, { skipEntryCoverage: true, moveLedger: EMPTY_MOVE_LEDGER }).ok, true)
      put(root, NEW, `${SOURCE}export interface Extra { egressGuard?: string }\n`)
      assert.throws(() => writeRemovalOnlyBaseline(root, { moveLedger: ledger }), /Refusing to add 1 new optional security input/)
    })
  })
  describe('W0-A2 check-clones: clone-group members and safety debt match through lineage', () => {
    const OLD = 'src/server/scope-policy.ts'
    const NEW = 'src/server/policy/scope-policy.ts'
    function cloneRoot(prefix: string): string {
      const root = tempRoot(prefix)
      mkdirSync(join(root, 'scripts'), { recursive: true })
      put(root, OLD, fnSource('scopeClone', 10))
      put(root, 'src/server/other.ts', fnSource('otherClone', 10))
      const boot = runCloneCheck({ rootDir: root, writeBaseline: true, bootstrapSafetyDebt: [], moveLedger: EMPTY_MOVE_LEDGER })
      assert.equal(boot.ok, true, boot.error ?? '')
      assert.equal(boot.cloneGroups.length, 1)
      return root
    }
    test('a ledger-recorded move (with shim) is neither expanded nor shrunk; an unrecorded move fails closed', () => {
      const root = cloneRoot('a2-clone-move')
      renameSync(join(root, OLD), put(root, NEW, ''))
      put(root, OLD, "export * from './policy/scope-policy.ts'\n")
      const ledger = ledgerOf(entry(OLD, NEW))
      const aliased = runCloneCheck({ rootDir: root, moveLedger: ledger })
      assert.equal(aliased.ok, true, JSON.stringify({ e: aliased.expandedCloneGroups, s: aliased.shrunkCloneGroups }))
      assert.deepEqual(aliased.ledgerShims, [OLD])
      assert.deepEqual(aliased.cloneGroups[0]!.files, ['src/server/other.ts', NEW])
      const unrecorded = runCloneCheck({ rootDir: root, moveLedger: EMPTY_MOVE_LEDGER })
      assert.equal(unrecorded.ok, false)
      assert.deepEqual(unrecorded.expandedCloneGroups[0]!.addedFiles, [NEW])
      assert.deepEqual(unrecorded.shrunkCloneGroups[0]!.removedFiles, [OLD])
      // A genuinely new clone group in the moved file still fails.
      put(root, NEW, `${fnSource('scopeClone', 10)}${fnSource('freshClone', 14)}`)
      put(root, 'src/server/other.ts', `${fnSource('otherClone', 10)}${fnSource('freshTwin', 14)}`)
      const fresh = runCloneCheck({ rootDir: root, moveLedger: ledger })
      assert.equal(fresh.ok, false)
      assert.equal(fresh.newCloneGroups.length, 1)
      // --write-baseline is blocked by the new group; after removing it, it re-keys onto current paths.
      put(root, 'src/server/other.ts', fnSource('otherClone', 10))
      put(root, NEW, fnSource('scopeClone', 10))
      assert.equal(runCloneCheck({ rootDir: root, writeBaseline: true, moveLedger: ledger }).ok, true)
      assert.equal(runCloneCheck({ rootDir: root, moveLedger: EMPTY_MOVE_LEDGER }).ok, true, 'baseline now keyed on the moved path')
    })
    test('a 1:N split that copies a baselined clone into both targets expands the group (no multiplied allowance)', () => {
      const root = cloneRoot('a2-clone-split')
      rmSync(join(root, OLD))
      put(root, 'src/server/policy/a.ts', fnSource('copyA', 10))
      put(root, 'src/server/policy/b.ts', fnSource('copyB', 10))
      const split = ledgerOf(entry(OLD, 'src/server/policy/a.ts', 'split'), entry(OLD, 'src/server/policy/b.ts', 'split'))
      const res = runCloneCheck({ rootDir: root, moveLedger: split })
      assert.equal(res.ok, false)
      assert.deepEqual(res.expandedCloneGroups[0]!.addedFiles, ['src/server/policy/b.ts'])
      assert.deepEqual(res.shrunkCloneGroups, [])
      // Siblings never stand in for each other.
      assert.deepEqual(diffCloneGroupFiles(['src/server/policy/a.ts'], ['src/server/policy/b.ts'], split), {
        addedFiles: ['src/server/policy/b.ts'],
        removedFiles: ['src/server/policy/a.ts'],
      })
    })
    test('the safety-primitive authority file and ticketed debt follow their lineage', () => {
      const root = tempRoot('a2-clone-safety')
      mkdirSync(join(root, 'scripts'), { recursive: true })
      const prim = 'export function constantTimeStringEqual(a: string, b: string): boolean {\n  return a === b\n}\n'
      const debt = 'export function isSensitiveRepoEntry(p: string): boolean {\n  return p.startsWith(".")\n}\n'
      put(root, 'src/server/safety-primitives.ts', prim)
      put(root, 'src/server/exec-verify.ts', debt)
      const ticket = { name: 'isSensitiveRepoEntry', file: 'src/server/exec-verify.ts', ticket: 'R3-11', reason: 'test' }
      assert.equal(runCloneCheck({ rootDir: root, writeBaseline: true, bootstrapSafetyDebt: [ticket], moveLedger: EMPTY_MOVE_LEDGER }).ok, true)
      renameSync(join(root, 'src/server/safety-primitives.ts'), put(root, 'src/server/safety/primitives.ts', ''))
      renameSync(join(root, 'src/server/exec-verify.ts'), put(root, 'src/server/exec/verify.ts', ''))
      const ledger = ledgerOf(
        entry('src/server/safety-primitives.ts', 'src/server/safety/primitives.ts'),
        entry('src/server/exec-verify.ts', 'src/server/exec/verify.ts'),
      )
      const aliased = runCloneCheck({ rootDir: root, moveLedger: ledger })
      assert.equal(aliased.ok, true, JSON.stringify({ u: aliased.unticketedSafetyPrimitiveDuplicates, r: aliased.resolvedSafetyPrimitiveDebt }))
      assert.deepEqual(aliased.safetyPrimitiveDuplicates.map(d => d.file), ['src/server/exec/verify.ts'])
      const unrecorded = runCloneCheck({ rootDir: root, moveLedger: EMPTY_MOVE_LEDGER })
      assert.equal(unrecorded.ok, false)
      assert.deepEqual(unrecorded.unticketedSafetyPrimitiveDuplicates.map(d => d.name).sort(), ['constantTimeStringEqual', 'isSensitiveRepoEntry'])
      assert.deepEqual(unrecorded.resolvedSafetyPrimitiveDebt.map(d => d.file), ['src/server/exec-verify.ts'])
    })
  })
  function fixtureRules(): DerivedFixtureRules {
    return {
      canaryRegexes: [{ id: 'test-canary', pattern: /\bfxcanary_[a-z0-9]+\b/gi, description: 'synthetic test canary grammar' }],
      vfsPaths: [],
      exactRoutes: new Set(),
      templateRoutes: new Set(),
      canonicalExactRoutes: new Set(),
      canonicalTemplateRoutes: new Set(),
      sources: { canaryFiles: [], vfsFiles: [], blueprintFiles: [] },
    }
  }
  describe('W0-A2 check-fixture-contamination: conserved-mass counts per ledger-linked group', () => {
    const OLD = 'src/server/phase0-recon.ts'
    const NEW = 'src/server/recon/phase0-recon.ts'
    const TOKEN = 'fxcanary_abc'
    const lines = (n: number): string => Array.from({ length: n }, (_, i) => `export const c${i} = '${TOKEN}'`).join('\n') + '\n'
    const baseline = (file: string, count: number): FixtureContaminationBaseline => ({
      version: 1,
      entries: [{ key: `${file}::canary_grammar::${TOKEN}`, file, category: 'canary_grammar', token: TOKEN, count }],
    })
    test('moved baselined file keeps exactly its count; shim skipped; growth and unrecorded moves fail closed', () => {
      const root = tempRoot('a2-fx-move')
      put(root, NEW, lines(2))
      put(root, OLD, "export * from './recon/phase0-recon.ts'\n")
      const ledger = ledgerOf(entry(OLD, NEW))
      const run = (moveLedger: PathMoveLedger, b = baseline(OLD, 2)) => runFixtureContaminationCheck({ rootDir: root, rules: fixtureRules(), baseline: b, moveLedger })
      const aliased = run(ledger)
      assert.equal(aliased.ok, true, JSON.stringify({ n: aliased.newEntries, r: aliased.resolvedEntries }))
      assert.deepEqual(aliased.ledgerShims, [OLD])
      assert.equal(aliased.filesScanned, 1)
      const unrecorded = run(EMPTY_MOVE_LEDGER)
      assert.equal(unrecorded.ok, false)
      assert.deepEqual(unrecorded.newEntries.map(e => [e.file, e.actualCount]), [[NEW, 2]])
      assert.deepEqual(unrecorded.resolvedEntries.map(e => [e.file, e.expectedCount]), [[OLD, 2]])
      put(root, NEW, lines(3))
      const grown = run(ledger)
      assert.equal(grown.ok, false)
      assert.deepEqual(grown.newEntries.map(e => [e.key, e.expectedCount, e.actualCount]), [[`${NEW}::canary_grammar::${TOKEN}`, 2, 3]])
    })
    test('a 1:N split conserves the source count across targets but never multiplies it', () => {
      const root = tempRoot('a2-fx-split')
      put(root, 'src/server/recon/a.ts', lines(1))
      put(root, 'src/server/recon/b.ts', lines(1))
      const split = ledgerOf(entry(OLD, 'src/server/recon/a.ts', 'split'), entry(OLD, 'src/server/recon/b.ts', 'split'))
      const run = () => runFixtureContaminationCheck({ rootDir: root, rules: fixtureRules(), baseline: baseline(OLD, 2), moveLedger: split })
      assert.equal(run().ok, true)
      put(root, 'src/server/recon/b.ts', lines(2))
      const over = run()
      assert.equal(over.ok, false)
      assert.deepEqual(over.newEntries.map(e => [e.expectedCount, e.actualCount]), [[2, 3]])
    })
  })
  describe('W0-A2 check-empty-catch: moved/split lifecycle files stay scanned under a conserved budget', () => {
    const catches = (n: number): string =>
      Array.from({ length: n }, (_, i) => `export function f${i}() { try { return ${i} } catch { /* swallowed */ } return -1 }`).join('\n') + '\n'
    test('moved lifecycle file (with shim) is scanned at its destination; new empty catches fail closed', () => {
      const root = tempRoot('a2-ec-move')
      put(root, 'src/server/lifecycle/board.ts', catches(2))
      put(root, 'src/server/exec-board.ts', "export * from './lifecycle/board.ts'\n")
      const baselineByFile = { 'src/server/exec-board.ts': 2 }
      const ledger = ledgerOf(entry('src/server/exec-board.ts', 'src/server/lifecycle/board.ts'))
      const aliased = runEmptyCatchCheck({ rootDir: root, baselineByFile, moveLedger: ledger, requireBaselinedFiles: true })
      assert.equal(aliased.ok, true, aliased.regressions.join('\n'))
      assert.deepEqual(aliased.countsByFile, { 'src/server/lifecycle/board.ts': 2 })
      assert.deepEqual(aliased.ledgerShims, ['src/server/exec-board.ts'])
      assert.deepEqual(aliased.missingBaselinedFiles, [])
      put(root, 'src/server/lifecycle/board.ts', catches(3))
      const grown = runEmptyCatchCheck({ rootDir: root, baselineByFile, moveLedger: ledger })
      assert.equal(grown.ok, false, 'a new empty catch in the moved file must fail')
      assert.equal(grown.regressions.length, 1)
      assert.ok(grown.regressions[0]!.includes('3 empty catch(es) exceeds monotone baseline 2'), grown.regressions[0])
      // Unrecorded move: the leftover shim is flagged and the destination is not silently trusted.
      const unrecorded = runEmptyCatchCheck({ rootDir: root, baselineByFile, moveLedger: EMPTY_MOVE_LEDGER })
      assert.equal(unrecorded.ok, false)
      assert.ok(unrecorded.regressions.some(r => r.includes('pure re-export shim with no scripts/path-moves.json entry')), unrecorded.regressions.join('\n'))
    })
    test('unrecorded move without a shim fails closed via the missing-baselined-file guard', () => {
      const root = tempRoot('a2-ec-missing')
      put(root, 'src/server/lifecycle/board.ts', catches(1))
      const baselineByFile = { 'src/server/exec-board.ts': 1 }
      const res = runEmptyCatchCheck({ rootDir: root, baselineByFile, moveLedger: EMPTY_MOVE_LEDGER, requireBaselinedFiles: true })
      assert.equal(res.ok, false)
      assert.deepEqual(res.missingBaselinedFiles, ['src/server/exec-board.ts'])
      const recorded = runEmptyCatchCheck({
        rootDir: root,
        baselineByFile,
        moveLedger: ledgerOf(entry('src/server/exec-board.ts', 'src/server/lifecycle/board.ts')),
        requireBaselinedFiles: true,
      })
      assert.equal(recorded.ok, true, recorded.regressions.join('\n'))
    })
    test('a 1:N split keeps both targets scanned and conserves (never multiplies) the source budget', () => {
      const root = tempRoot('a2-ec-split')
      put(root, 'src/server/lifecycle/run-main.ts', catches(2))
      put(root, 'src/server/lifecycle/run-side.ts', catches(1))
      const baselineByFile = { 'src/server/execution.ts': 3, 'src/server/run-disposers.ts': 0 }
      put(root, 'src/server/run-disposers.ts', 'export const ok = 1\n')
      const split = ledgerOf(
        entry('src/server/execution.ts', 'src/server/lifecycle/run-main.ts', 'split'),
        entry('src/server/execution.ts', 'src/server/lifecycle/run-side.ts', 'split'),
      )
      const ok = runEmptyCatchCheck({ rootDir: root, baselineByFile, moveLedger: split, requireBaselinedFiles: true })
      assert.equal(ok.ok, true, ok.regressions.join('\n'))
      assert.equal(ok.filesScanned, 3)
      put(root, 'src/server/lifecycle/run-side.ts', catches(2))
      const over = runEmptyCatchCheck({ rootDir: root, baselineByFile, moveLedger: split })
      assert.equal(over.ok, false)
      assert.ok(over.regressions[0]!.includes('ledger group') && over.regressions[0]!.includes('4 empty catch(es) exceeds monotone baseline 3'), over.regressions[0])
      // A zero-pinned file that gains an empty catch still fails regardless of unrelated ledger groups.
      put(root, 'src/server/lifecycle/run-side.ts', catches(1))
      put(root, 'src/server/run-disposers.ts', catches(1))
      assert.equal(runEmptyCatchCheck({ rootDir: root, baselineByFile, moveLedger: split }).ok, false)
    })
  })
})

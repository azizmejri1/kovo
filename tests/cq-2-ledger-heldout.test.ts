/**
 * cq-2: Versioned results ledger, held-out seed hygiene, rawPrecision/validUnplanted
 * (the v8 multihop-saas runner parity block retired with `b2-p2-retire-multihop-saas`).
 */
import assert from 'node:assert/strict'
import { cpSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import type { GroundTruth, GroundTruthEntry, SubmittedFinding } from '../benchmarks/realistic-bench/lib/types.ts'
import { gradeRun, validateValidUnplantedEvidence } from '../benchmarks/realistic-bench/grader/score.ts'
import {
  BURNED_SEEDS_PATH,
  BurnedSeedError,
  CERTIFYING_MIN_HELDOUT_SEEDS,
  LEDGER_SCHEMA_VERSION,
  LedgerComparisonError,
  appendLedgerRow,
  assertNoBurnedSeeds,
  compareLedgerRows,
  computeBenchmarkVersion,
  computeEffectiveConfig,
  drawUnburnedHeldoutSeeds,
  loadBurnedSeeds,
  readLedgerRows,
  resolveGitState,
  type LedgerRow,
} from '../scripts/bench-ledger.ts'
import {
  MixedLedgerVersionError,
  renderVerificationDocument,
  renderVerificationTable,
  validateTableRows,
} from '../scripts/render-verification-tables.ts'
import { parseMatrixArgs } from '../scripts/benchmark-agentic-matrix.ts'
import { withScorecardVersion } from '../scripts/benchmark-realistic.ts'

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

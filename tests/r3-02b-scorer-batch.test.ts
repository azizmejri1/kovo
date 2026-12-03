/**
 * R3-02 Stream B + Forensic Live-M2 Fixes:
 *  1. Default per-run ledger emission (`appendPerRunLedgerRow` under `KOVO_LEDGER_ROOT`) + `--no-ledger`
 *     escape hatch + `--ledger`/`--promote-ledger` promotion across Execution runners
 *     (`benchmark-realistic.ts`, `benchmark-agentic-matrix.ts`; the retired `benchmark-multihop.ts` legs
 *     were removed in Benchmarks v2 P2).
 *  2. Observed `run.effective_config` enforcement (never fabricating `effectiveConfig` from caller args;
 *     marking rows `INVALID` when observed config is absent).
 *  3. `waitForTerminal` fail-fast when `Execution.isStopped` flips true while a run is non-terminal.
 *  4. `scripts/batch-boundary.sh --dry-run` dirty-tree guard, plan output, and salt non-leakage.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'

import type { Scorecard } from '../benchmarks/realistic-bench/lib/types.ts'
import { VERIFY_RPC_SDK_VERSION } from '../src/server/verify/rpc/verify-rpc.ts'
import {
  EffectiveConfigMismatchError,
  computeEffectiveConfig,
  readLedgerRows,
  resolveGitState,
} from '../scripts/bench-ledger.ts'
import {
  MISSING_OBSERVED_EFFECTIVE_CONFIG_HASH,
  parseRealisticArgs,
  resolveObservedEffectiveConfigForRunner,
  waitForTerminal as waitForRealisticTerminal,
  writeRealisticCellLedgerRow,
} from '../scripts/benchmark-realistic.ts'
import {
  collectCellResult as collectAgenticCellResult,
  parseMatrixArgs,
  writeAgenticMatrixLedgerRows,
  type MatrixCell,
} from '../scripts/benchmark-agentic-matrix.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const REPO_ROOT = resolve(import.meta.dirname, '..')
const HEAD_SHA = resolveGitState(REPO_ROOT).gitSha
const HASH_A = 'a'.repeat(64)

function makeTmpDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function makeObservedConfig(overrides: Partial<Parameters<typeof computeEffectiveConfig>[0]> = {}) {
  return computeEffectiveConfig({
    observed: {
      environment: 'local-lab',
      environmentMode: 'ephemeral_lab',
      tier: 3,
      approvalPolicy: 'auto_review',
      deterministicOnly: true,
      wordlistOn: false,
      proofReceiptMode: 'strict',
      workerImageId: 'sha256:1111111111111111111111111111111111111111111111111111111111111111',
      workerSourceHash: '0123456789abcdef0123456789abcdef01234567',
      sdkVersion: VERIFY_RPC_SDK_VERSION,
    },
    deterministicOnly: true,
    environment: 'local-lab',
    approvalPolicy: 'auto_review',
    wordlistOn: false,
    verifierBackend: 'docker',
    mode: 'grey-box',
    env: {},
    ...overrides,
  })
}

function makeSyntheticScorecard(overrides: Partial<Scorecard> = {}): Scorecard {
  return {
    app: 'acme-saas',
    seed: 1,
    seedSet: 'dev',
    mode: 'grey-box',
    targets: 10,
    confirmed: 4,
    recall: 0.4,
    precision: 1,
    strictPrecision: 1,
    decoys: 2,
    decoyFalsePositives: 0,
    unmatchedFalsePositives: 0,
    totalCostUsd: 0,
    vulns: [
      { siteId: 'site-1', outcome: 'confirmed' } as Scorecard['vulns'][number],
      { siteId: 'site-2', outcome: 'missed' } as Scorecard['vulns'][number],
    ],
    funnel: {
      targetVulns: 10,
      surfaceDiscovered: 12,
      hypothesisFormed: 6,
      signalObserved: 5,
      specSubmitted: 4,
      zeroLlmConfirmed: 4,
    },
    failureBuckets: {} as Scorecard['failureBuckets'],
    ...overrides,
  } as Scorecard
}

describe('R3-02b: default per-run ledger emission & observed effective_config enforcement', () => {
  test('1. CLI parsers default per-run ledger ON, accept --no-ledger, and reject --no-ledger + --ledger', () => {
    const rDef = parseRealisticArgs(['--app', 'acme-saas'], {})
    assert.equal(rDef.noLedger, undefined)
    assert.equal(rDef.ledgerPath, undefined)
    assert.equal(parseRealisticArgs(['--app', 'acme-saas', '--no-ledger'], {}).noLedger, true)
    assert.throws(() => parseRealisticArgs(['--no-ledger', '--ledger'], {}), /--no-ledger/)

    const aDef = parseMatrixArgs(['--no-llm'], {})
    assert.equal(aDef.noLedger, undefined)
    assert.equal(parseMatrixArgs(['--no-llm', '--no-ledger'], {}).noLedger, true)
    assert.throws(() => parseMatrixArgs(['--no-ledger', '--ledger'], {}), /--no-ledger/)
  })

  test('2. resolveObservedEffectiveConfigForRunner never fabricates effectiveConfig when observed is null, and fails closed on mismatch', () => {
    const missing = resolveObservedEffectiveConfigForRunner({
      observed: null,
      deterministicOnly: true,
      wordlistOn: false,
      verifierBackend: 'docker',
      mode: 'grey-box',
    })
    assert.equal(missing.observed, false)
    assert.equal(missing.effectiveConfig, undefined)
    assert.equal(missing.effectiveConfigHash, MISSING_OBSERVED_EFFECTIVE_CONFIG_HASH)

    const valid = resolveObservedEffectiveConfigForRunner({
      observed: {
        environment: 'local-lab',
        approvalPolicy: 'auto_review',
        deterministicOnly: true,
        wordlistOn: false,
        sdkVersion: VERIFY_RPC_SDK_VERSION,
      },
      deterministicOnly: true,
      wordlistOn: false,
      verifierBackend: 'docker',
      mode: 'grey-box',
    })
    assert.equal(valid.observed, true)
    assert.ok(valid.effectiveConfig)
    assert.equal(valid.effectiveConfig.wordlistOn, false)

    assert.throws(
      () => resolveObservedEffectiveConfigForRunner({
        observed: {
          environment: 'local-lab',
          approvalPolicy: 'auto_review',
          deterministicOnly: true,
          wordlistOn: true,
          sdkVersion: VERIFY_RPC_SDK_VERSION,
        },
        deterministicOnly: true,
        wordlistOn: false,
        verifierBackend: 'docker',
        mode: 'grey-box',
      }),
      (err: unknown) => err instanceof EffectiveConfigMismatchError,
    )
  })

  test('3. benchmark-realistic & benchmark-agentic-matrix write per-run ledger rows by default, honor --no-ledger, and mark missing observed effectiveConfig INVALID', (t) => {
    const dir = makeTmpDir(t, 'r3-02b-ledger-')
    const runsDir = join(dir, 'runs')
    const committedLedger = join(dir, 'committed.jsonl')
    const cfg = makeObservedConfig()

    // (a) realistic-bench default per-run write with observed config -> VALID + promotes cleanly
    const rOk = writeRealisticCellLedgerRow({
      scorecard: makeSyntheticScorecard(),
      app: 'acme-saas',
      split: 'dev',
      mode: 'grey-box',
      llm: 'deterministic-no-llm',
      seed: 1,
      recordedAt: '2026-11-26T01:00:00.000Z',
      gitSha: HEAD_SHA,
      dirty: false,
      benchmarkVersion: HASH_A,
      effectiveConfigHash: cfg.effectiveConfigHash,
      effectiveConfig: cfg.effectiveConfig,
      observedEffectiveConfig: true,
      inert: false,
      conventionalWordlist: false,
      durationMs: 4_000,
      runsDir,
      runId: 'r-ok',
      promoteLedgerPath: committedLedger,
    })
    assert.ok(rOk.perRunPath && existsSync(rOk.perRunPath))
    assert.equal(rOk.row?.status, 'VALID')
    assert.equal(rOk.row?.effectiveConfig?.wordlistOn, false)
    assert.equal(readLedgerRows(committedLedger).length, 1)

    // (b) realistic-bench missing observed config -> INVALID, no fabricated effectiveConfig, never promoted
    const rMissing = writeRealisticCellLedgerRow({
      scorecard: makeSyntheticScorecard(),
      app: 'shopflow',
      split: 'dev',
      mode: 'grey-box',
      llm: 'deterministic-no-llm',
      seed: 1,
      recordedAt: '2026-11-26T01:01:00.000Z',
      gitSha: HEAD_SHA,
      dirty: false,
      benchmarkVersion: HASH_A,
      effectiveConfigHash: MISSING_OBSERVED_EFFECTIVE_CONFIG_HASH,
      effectiveConfig: undefined,
      observedEffectiveConfig: false,
      inert: false,
      conventionalWordlist: false,
      durationMs: 4_000,
      runsDir,
      runId: 'r-missing',
      promoteLedgerPath: committedLedger,
    })
    assert.equal(rMissing.row?.status, 'INVALID')
    assert.equal(rMissing.row?.effectiveConfig, undefined)
    assert.equal(rMissing.row?.reportable, false)
    assert.ok(rMissing.row?.notes?.includes('missing_observed_effective_config'))
    assert.equal(readLedgerRows(committedLedger).length, 1, 'INVALID row must NOT be promoted')

    // (c) realistic-bench --no-ledger writes nothing
    const rSuppressed = writeRealisticCellLedgerRow({
      scorecard: makeSyntheticScorecard(),
      app: 'opsportal',
      split: 'dev',
      mode: 'grey-box',
      llm: 'deterministic-no-llm',
      seed: 1,
      recordedAt: '2026-11-26T01:02:00.000Z',
      gitSha: HEAD_SHA,
      dirty: false,
      benchmarkVersion: HASH_A,
      effectiveConfigHash: cfg.effectiveConfigHash,
      effectiveConfig: cfg.effectiveConfig,
      observedEffectiveConfig: true,
      inert: false,
      conventionalWordlist: false,
      durationMs: 4_000,
      noLedger: true,
      runsDir,
      runId: 'r-none',
    })
    assert.equal(rSuppressed.perRunPath, null)
    assert.equal(existsSync(join(runsDir, 'r-none.jsonl')), false)

    // (e) benchmark-agentic-matrix propagates observed effectiveConfig from meta.json and rejects missing observed config
    const matrixOut = join(dir, 'matrix-out')
    const cellWithObs: MatrixCell = { app: 'acme-saas', seed: 1, mode: 'grey-box', seedSet: 'dev', label: 'acme-saas-seed1-grey-box' }
    const cellNoObs: MatrixCell = { app: 'shopflow', seed: 1, mode: 'grey-box', seedSet: 'dev', label: 'shopflow-seed1-grey-box' }
    mkdirSync(join(matrixOut, cellWithObs.label), { recursive: true })
    mkdirSync(join(matrixOut, cellNoObs.label), { recursive: true })
    writeFileSync(join(matrixOut, cellWithObs.label, `${cellWithObs.label}.json`), JSON.stringify({
      app: 'acme-saas', seed: 1, targets: 10, confirmed: 3, precision: 1, decoyFalsePositives: 0, unmatchedFalsePositives: 0, totalCostUsd: 0,
    }))
    writeFileSync(join(matrixOut, cellWithObs.label, `${cellWithObs.label}.meta.json`), JSON.stringify({
      model: { mode: 'deterministic-no-llm' },
      workerSessions: false,
      inert: false,
      effectiveConfigObserved: true,
      effectiveConfigHash: cfg.effectiveConfigHash,
      effectiveConfig: cfg.effectiveConfig,
      workerImageId: cfg.effectiveConfig.workerImageId,
      workerSourceHash: cfg.effectiveConfig.workerSourceHash,
      sdkVersion: VERIFY_RPC_SDK_VERSION,
    }))
    writeFileSync(join(matrixOut, cellNoObs.label, `${cellNoObs.label}.json`), JSON.stringify({
      app: 'shopflow', seed: 1, targets: 10, confirmed: 2, precision: 1, decoyFalsePositives: 0, unmatchedFalsePositives: 0, totalCostUsd: 0,
    }))
    writeFileSync(join(matrixOut, cellNoObs.label, `${cellNoObs.label}.meta.json`), JSON.stringify({
      model: { mode: 'deterministic-no-llm' },
      workerSessions: false,
      inert: false,
    }))

    const collectedObs = collectAgenticCellResult(cellWithObs, { outDir: matrixOut, noLlm: true }, { exitCode: 0, runtimeMs: 500, output: '' })
    const collectedNoObs = collectAgenticCellResult(cellNoObs, { outDir: matrixOut, noLlm: true }, { exitCode: 0, runtimeMs: 500, output: '' })
    assert.equal(collectedObs.effectiveConfigObserved, true)
    assert.equal(collectedObs.effectiveConfigHash, cfg.effectiveConfigHash)
    assert.equal(collectedNoObs.effectiveConfigObserved, false)

    const aWritten = writeAgenticMatrixLedgerRows({
      results: [collectedObs, collectedNoObs],
      recordedAt: '2026-11-26T01:05:00.000Z',
      gitSha: HEAD_SHA,
      dirty: false,
      benchmarkVersion: HASH_A,
      effectiveConfigHash: MISSING_OBSERVED_EFFECTIVE_CONFIG_HASH,
      certifying: false,
      runsDir,
      runId: 'a-run',
    })
    const aRows = readLedgerRows(aWritten.perRunPath)
    assert.equal(aRows.length, 2)
    assert.equal(aRows[0]!.status, 'VALID')
    assert.equal(aRows[0]!.effectiveConfigHash, cfg.effectiveConfigHash)
    assert.equal(aRows[1]!.status, 'INVALID')
    assert.equal(aRows[1]!.effectiveConfig, undefined)
    assert.ok(aRows[1]!.notes?.includes('missing_observed_effective_config'))

    const aSuppressed = writeAgenticMatrixLedgerRows({
      results: [collectedObs],
      recordedAt: '2026-11-26T01:06:00.000Z',
      gitSha: HEAD_SHA,
      dirty: false,
      benchmarkVersion: HASH_A,
      effectiveConfigHash: cfg.effectiveConfigHash,
      certifying: false,
      noLedger: true,
      runsDir,
      runId: 'a-none',
    })
    assert.equal(aSuppressed.perRunPath, '')
    assert.equal(existsSync(join(runsDir, 'a-none.jsonl')), false)
  })
})

describe('R3-02b: per-cell teardown isolation & waitForTerminal fail-fast', () => {
  test('5. waitForTerminal fails fast when isEngineStopped() returns true on a non-terminal run, and succeeds when already terminal', async (t) => {
    const { storage } = makeStore(t, 'r3-02b-wait-')
    const { runId } = await setupApprovedRun(storage, { budgetRequests: 300 })
    const farDeadline = Date.now() + 30 * 60_000

    for (const [label, waitFn] of [
      ['benchmark-realistic', waitForRealisticTerminal],
    ] as const) {
      const t0 = Date.now()
      await assert.rejects(
        () => waitFn({
          storage,
          runId,
          deadlineAt: farDeadline,
          isEngineStopped: () => true,
        }),
        /Execution engine stopped unexpectedly/,
        `${label} waitForTerminal must fail fast when engine stops unexpectedly`,
      )
      assert.ok(Date.now() - t0 < 2_000, `${label} waitForTerminal must fail fast (<2s), not spin to deadline`)
    }

    // Once the run reaches a terminal status, isEngineStopped() === true returns cleanly without throwing
    storage.command({ requestId: 'req-stop-terminal', runId, action: 'stop' })
    const res = await waitForRealisticTerminal({
      storage,
      runId,
      deadlineAt: farDeadline,
      isEngineStopped: () => true,
    })
    assert.equal(res.timedOut, false)
    assert.equal(res.status, 'stopped')
  })
})

describe('R3-02b: scripts/batch-boundary.sh orchestration & guards', () => {
  test('6. batch-boundary.sh refuses dirty trees without --allow-dirty, prints full plan on --dry-run, and never leaks held-out salt', (t) => {
    const repoDir = makeTmpDir(t, 'r3-02b-batch-repo-')
    const git = (args: string[]) =>
      execFileSync('git', args, {
        cwd: repoDir,
        encoding: 'utf8',
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: 'Kovo Test',
          GIT_AUTHOR_EMAIL: 'test@kovo.local',
          GIT_COMMITTER_NAME: 'Kovo Test',
          GIT_COMMITTER_EMAIL: 'test@kovo.local',
        },
      }).trim()

    git(['init', '-b', 'main'])
    mkdirSync(join(repoDir, 'scripts'), { recursive: true })
    writeFileSync(join(repoDir, 'scripts/batch-boundary.sh'), readFileSync(join(REPO_ROOT, 'scripts/batch-boundary.sh'), 'utf8'))
    writeFileSync(join(repoDir, 'scripts/render-verification-tables.ts'), '// stub\n')
    git(['add', '.'])
    git(['commit', '-m', 'init'])

    const sentinelSalt = 'super-secret-test-salt-never-print-0123456789abcdef'

    // (a) Clean repo --dry-run succeeds, marks certifying=true, and lists all orchestration steps
    const cleanRes = spawnSync(
      'bash',
      ['scripts/batch-boundary.sh', '--dry-run', '--heldout-seeds', '1000101,1000102,1000103'],
      {
        cwd: repoDir,
        encoding: 'utf8',
        env: { ...process.env, KOVO_RB_HELDOUT_SALT: sentinelSalt },
      },
    )
    assert.equal(cleanRes.status, 0, `expected clean --dry-run PASS: ${cleanRes.stderr}`)
    assert.match(cleanRes.stdout, /certifying:\s+true/)
    assert.match(cleanRes.stdout, /dev --no-llm:/)
    assert.match(cleanRes.stdout, /dev agentic:/)
    assert.match(cleanRes.stdout, /held-out --no-llm:/)
    assert.match(cleanRes.stdout, /held-out agentic:/)
    assert.match(cleanRes.stdout, /promoteLedgerRows:/)
    assert.match(cleanRes.stdout, /regression-floor\.sh/)
    assert.match(cleanRes.stdout, /render-verification-tables\.ts/)
    assert.equal(cleanRes.stdout.includes(sentinelSalt), false, 'held-out salt MUST NEVER appear in stdout')
    assert.equal(cleanRes.stderr.includes(sentinelSalt), false, 'held-out salt MUST NEVER appear in stderr')

    // (b) Dirty tree without --allow-dirty fails closed even under --dry-run
    writeFileSync(join(repoDir, 'dirty.txt'), 'uncommitted\n')
    const dirtyFail = spawnSync(
      'bash',
      ['scripts/batch-boundary.sh', '--dry-run', '--heldout-seeds', '1000101,1000102,1000103'],
      { cwd: repoDir, encoding: 'utf8' },
    )
    assert.notEqual(dirtyFail.status, 0, 'dirty tree without --allow-dirty MUST fail closed')
    assert.match(dirtyFail.stderr, /dirty working tree/)

    // (c) Dirty tree with --allow-dirty succeeds in non-certifying mode
    const dirtyAllowed = spawnSync(
      'bash',
      ['scripts/batch-boundary.sh', '--dry-run', '--allow-dirty', '--heldout-seeds', '1000101,1000102,1000103'],
      { cwd: repoDir, encoding: 'utf8' },
    )
    assert.equal(dirtyAllowed.status, 0, dirtyAllowed.stderr)
    assert.match(dirtyAllowed.stdout, /dirty:\s+true/)
    assert.match(dirtyAllowed.stdout, /certifying:\s+false/)
  })
})

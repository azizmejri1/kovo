/**
 * M7 orchestration: the realistic-bench matrix runner (`scripts/benchmark-realistic-matrix.ts`).
 *
 * Core gate invariant (`scripts/test-tiers.ts`). Every matrix cell is the real product
 * deterministic floor — `scripts/benchmark-realistic.ts --no-llm` (`Execution`, Zero-LLM). The
 * frozen procedural harness (`benchmark-core` scheduler/budget knobs, `benchmark-recall` CLI,
 * `benchmark-live` patch verification) and its `xben-25` / `held-out-saas` recall suites were
 * deleted in Benchmarks v2 Phase 1a, so these cases pin the matrix contract instead: realistic-only
 * suite selection, rejection of the retired procedural knobs, per-cell isolation, and a child argv
 * that the product CLI parses into a `--no-llm`, ledger-free run.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { describe, test } from 'node:test'
import { cellCommand, orchestrationEnv, parseArgs as parseMatrixArgs } from '../scripts/benchmark-realistic-matrix.ts'
import { parseRealisticArgs } from '../scripts/benchmark-realistic.ts'
import { withEnv } from './v4-tier-helpers.ts'

// Placeholder, not a real held-out salt: only satisfies the >= 16-char presence check.
const PLACEHOLDER_SALT = 'placeholder-salt-for-parser-tests'

describe('M7 orchestration: matrix runner CLI', () => {
  test('defaults to the realistic suite over all three apps', () => {
    const opts = parseMatrixArgs([])
    assert.equal(opts.suite, 'realistic')
    assert.deepEqual(opts.apps, ['acme-saas', 'shopflow', 'opsportal'])
    assert.equal(opts.split, 'dev')
    assert.equal(opts.mode, 'grey-box')
    const narrowed = parseMatrixArgs(['--suite', 'realistic', '--apps', 'acme-saas', '--seeds', '42'])
    assert.deepEqual(narrowed.apps, ['acme-saas'])
    assert.deepEqual(narrowed.seeds, [42])
  })

  test('the deleted procedural suites and unknown suites are rejected', () => {
    for (const suite of ['xben-25', 'held-out-saas', 'bogus']) {
      assert.throws(() => parseMatrixArgs(['--suite', suite]), /--suite must be realistic/)
    }
  })

  test('retired procedural orchestration knobs are unknown options, not silently ignored', () => {
    for (const flag of ['--profile-mode', '--max-requests', '--probe-concurrency', '--verify-concurrency', '--slow-probes']) {
      assert.throws(() => parseMatrixArgs([flag, '1']), /Unknown option/, flag)
    }
  })

  test('empty app/seed selections and held-out without a salt fail closed', async () => {
    assert.throws(() => parseMatrixArgs(['--apps', ',']), /No apps selected/)
    assert.throws(() => parseMatrixArgs(['--seeds', 'x']), /No seeds selected/)
    await withEnv({ KOVO_RB_HELDOUT_SALT: undefined }, () => {
      assert.throws(() => parseMatrixArgs(['--split', 'heldout']), /KOVO_RB_HELDOUT_SALT/)
    })
  })
})

describe('M7 orchestration: matrix cells run Execution --no-llm', () => {
  test('cell argv targets the product runner with --no-llm and no ledger double-write', () => {
    const opts = parseMatrixArgs(['--apps', 'shopflow', '--seeds', '7', '--out-dir', '/tmp/m7-orch-matrix', '--timeout-ms', '90000'])
    const { args, scorecardPath } = cellCommand(opts, { app: 'shopflow', seed: 7 })
    assert.equal(args[0], 'scripts/benchmark-realistic.ts')
    for (const flag of ['--no-llm', '--no-ledger']) assert.ok(args.includes(flag), `${flag} missing`)
    assert.ok(!args.includes('--held-out'))
    const flagValue = (flag: string) => args[args.indexOf(flag) + 1]
    assert.equal(flagValue('--app'), 'shopflow')
    assert.equal(flagValue('--seed'), '7')
    assert.equal(flagValue('--mode'), 'grey-box')
    assert.equal(flagValue('--concurrency'), '1')
    assert.equal(flagValue('--max-duration-ms'), '90000')
    const cellOut = resolve('/tmp/m7-orch-matrix', 'cells', 'realistic-shopflow-seed7', 'out')
    assert.equal(flagValue('--out-dir'), cellOut)
    assert.equal(scorecardPath, resolve(cellOut, 'shopflow-seed7-grey-box.json'))
    for (const retired of ['benchmarks/realistic-bench/benchmark-realistic.ts', 'scripts/benchmark-recall.ts', '--profile-mode']) {
      assert.ok(!args.includes(retired), `${retired} must never be spawned`)
    }
  })

  test('the product CLI parses the cell argv into a deterministic, ledger-free single cell', () => {
    const opts = parseMatrixArgs(['--apps', 'acme-saas', '--seeds', '42', '--out-dir', '/tmp/m7-orch-matrix'])
    const { args } = cellCommand(opts, { app: 'acme-saas', seed: 42 })
    const parsed = parseRealisticArgs(args.slice(1), {})
    assert.equal(parsed.noLlm, true)
    assert.equal(parsed.noLedger, true)
    assert.deepEqual(parsed.apps, ['acme-saas'])
    assert.deepEqual(parsed.seeds, [42])
    assert.equal(parsed.concurrency, 1)
  })

  test('held-out cells forward --held-out', async () => {
    await withEnv({ KOVO_RB_HELDOUT_SALT: PLACEHOLDER_SALT }, () => {
      const opts = parseMatrixArgs(['--apps', 'opsportal', '--seeds', '1000042', '--split', 'heldout'])
      assert.ok(cellCommand(opts, { app: 'opsportal', seed: 1000042 }).args.includes('--held-out'))
    })
  })

  test('each cell gets an isolated label and data dir and no procedural knob env', () => {
    const opts = parseMatrixArgs(['--apps', 'acme-saas,shopflow', '--seeds', '1', '--out-dir', '/tmp/m7-orch-matrix'])
    const a = orchestrationEnv(opts, { app: 'acme-saas', seed: 1 })
    const b = orchestrationEnv(opts, { app: 'shopflow', seed: 1 })
    assert.equal(a.KOVO_ALLOW_LOCAL_LAB, '1')
    assert.equal(a.KOVO_CELL_ID, 'realistic-acme-saas-seed1')
    assert.equal(a.KOVO_RUN_LABEL, a.KOVO_CELL_ID)
    assert.notEqual(a.KOVO_DATA_DIR, b.KOVO_DATA_DIR)
    assert.equal(a.KOVO_DATA_DIR, resolve('/tmp/m7-orch-matrix', 'cells', 'realistic-acme-saas-seed1', 'data'))
    assert.deepEqual(Object.keys(a).filter(k => k.startsWith('KOVO_BENCH_')), [])
  })
})

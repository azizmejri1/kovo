/**
 * Benchmark-runner wiring for the `KOVO_EXPLOITER_PTC` cell flag (`scripts/benchmark-multihop.ts`,
 * `scripts/benchmark-realistic.ts`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { buildMultihopCellEnv } from '../scripts/benchmark-multihop.ts'
import { resolveObservedEffectiveConfigForRunner } from '../scripts/benchmark-realistic.ts'

test('benchmark-multihop forwards KOVO_EXPLOITER_PTC and tracks it in effectiveConfigHash', () => {
  const envBase = buildMultihopCellEnv({})
  const envPtc = buildMultihopCellEnv({ KOVO_DECOUPLED_PROOF_PIPELINE: '1', KOVO_EXPLOITER_PTC: '1' })
  assert.equal(envBase.KOVO_BENCH_MODE, '1')
  assert.equal(envBase.KOVO_EXPLOITER_PTC, undefined)
  assert.equal(envPtc.KOVO_BENCH_MODE, '1')
  assert.equal(envPtc.KOVO_DECOUPLED_PROOF_PIPELINE, '1')
  assert.equal(envPtc.KOVO_EXPLOITER_PTC, '1')

  const common = {
    observed: {
      environment: 'local-lab',
      environmentMode: 'ephemeral_lab',
      tier: 3,
      approvalPolicy: 'auto_review',
      deterministicOnly: false,
      wordlistOn: false,
      proofReceiptMode: 'strict',
    },
    deterministicOnly: false,
    environment: 'local-lab',
    approvalPolicy: 'auto_review',
    verifierBackend: 'docker',
    mode: 'grey-box',
  }
  const cfgBase = resolveObservedEffectiveConfigForRunner({ ...common, env: envBase, extra: { allowWebSearch: false } })
  const cfgPtc = resolveObservedEffectiveConfigForRunner({
    ...common,
    env: envPtc,
    extra: { allowWebSearch: false, decoupledProofPipeline: '1', exploiterPtc: '1' },
  })
  assert.equal(cfgPtc.effectiveConfig?.kovoEnv.KOVO_EXPLOITER_PTC, '1')
  assert.notEqual(cfgBase.effectiveConfigHash, cfgPtc.effectiveConfigHash)
})

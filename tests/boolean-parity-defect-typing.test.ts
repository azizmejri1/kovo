/**
 * Typed boolean parity defects for `ctx.prove.booleanDiff`: `checkBooleanArmBaseParity` keeps the kernel verdict and
 * derives `parityDefect` structurally (never from rejection prose); malformed object `booleanBase` is its own defect.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { mintHostBooleanPair } from '../src/server/kernel/support/boolean-pair.ts'
import { defaultHostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  booleanParityDefectHint,
  checkBooleanArmBaseParity,
  normalizeBooleanDiffArgs,
} from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'

const ORIGIN = 'http://127.0.0.1:4299'
const qRef = (ref: string) => `/api/records?ref=${ref}`
const normOf = (args: Record<string, unknown>) => normalizeBooleanDiffArgs(ORIGIN, args, 's1')

describe('typed boolean parity defects (structural, never reason prose)', () => {
  test('malformed object booleanBase is a typed invalid_boolean_base_object rejection, not missing_boolean_base', () => {
    const res = normOf({
      booleanBase: { method: 'POST' },
      baseline: qRef('{{boolBase}}'),
      control: qRef('{{boolTrue}}'),
      variant: qRef('{{boolFalse}}'),
    })
    assert.equal(res.ok, false)
    if (res.ok) return
    assert.equal(res.parityDefect, 'invalid_boolean_base_object')
    assert.equal(res.rejectedBy, 'boolean_base_mismatch')
    assert.equal(res.hint, booleanParityDefectHint('invalid_boolean_base_object', 'ref'))
    assert.ok(res.reason.startsWith('Object booleanBase is not a request target'), res.reason)
  })

  test('checkBooleanArmBaseParity returns the kernel verdict with a structural parityDefect', () => {
    const oracle = {
      mintBooleanPair: (
        base: string,
        o: Parameters<typeof defaultHostMintedOracle.mintBooleanPair>[1],
      ) =>
        defaultHostMintedOracle.mintBooleanPair(base, {
          ...o,
          binding: { runId: 'run-parity-typed' },
        }),
    }
    const pair = mintHostBooleanPair('42', { style: 'numeric', oracle })
    assert.equal(
      checkBooleanArmBaseParity({
        controlValue: pair.trueValue,
        variantValue: pair.falseValue,
        hostPair: pair,
      }).ok,
      true,
    )
    const cases: Array<[string, Parameters<typeof checkBooleanArmBaseParity>[0], string]> = [
      [
        'host pair arm swap',
        { controlValue: 'x', variantValue: pair.falseValue, hostPair: pair },
        'arm_base_value_mismatch',
      ],
      [
        'host pair baseline drift',
        {
          controlValue: pair.trueValue,
          variantValue: pair.falseValue,
          baselineValue: '7',
          hostPair: pair,
        },
        'baseline_base_value_mismatch',
      ],
      [
        'host pair empty base',
        { controlValue: 'a', variantValue: 'b', hostPair: { ...pair, baseValue: ' ' } },
        'empty_boolean_base',
      ],
      [
        'predicate baseline',
        { controlValue: '1', variantValue: '1', baselineValue: '1 AND 1=1' },
        'baseline_contains_predicate',
      ],
      [
        'standalone predicate',
        { controlValue: '1=1', variantValue: '1=2' },
        'standalone_predicate_forbidden',
      ],
      [
        'same truth',
        { controlValue: '1 AND 1=1', variantValue: '1 AND 2=2' },
        'same_truth_predicates',
      ],
      [
        'arm base drift',
        { controlValue: '1 AND 1=1', variantValue: '9 AND 1=2' },
        'arm_base_value_mismatch',
      ],
      [
        'baseline vs shared arm base',
        { controlValue: '1 AND 1=1', variantValue: '1 AND 1=2', baselineValue: '5' },
        'baseline_base_value_mismatch',
      ],
    ]
    for (const [label, input, expected] of cases) {
      const res = checkBooleanArmBaseParity(input)
      assert.equal(res.ok, false, label)
      if (!res.ok) assert.equal(res.parityDefect, expected, label)
    }
  })
})

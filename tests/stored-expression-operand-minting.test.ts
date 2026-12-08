/**
 * Stored compute-expression minting never picks an operand that the control requests already carry digit-bounded
 * (e.g. inside a random hex bearer token), which the kernel would reject as `operand_outside_expr` on a true positive.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { mintStoredChallengePair } from '../src/server/verify/rpc/stored-challenge-mint.ts'

const bounded = (lo: number, hi: number): string =>
  Array.from({ length: hi - lo + 1 }, (_, i) => `f${lo + i}`).join('')

test('stored expression minting skips operands already present in control request material', () => {
  // Every operand in 113..250 appears digit-bounded in a credential header; only 251..996 stay clear.
  const controls = [
    {
      pathAndQuery: '/p/render',
      requestBody: null,
      requestHeaders: { authorization: `Bearer ${bounded(113, 250)}` },
    },
  ]
  for (let round = 0; round < 50; round++) {
    const [a, b] = mintStoredChallengePair('ssti', `run-mint-${round}`, controls)
    const ops = [a.operandA, a.operandB, b.operandA, b.operandB]
    assert.equal(new Set(ops).size, 4, 'four distinct factors')
    for (const o of ops) assert.ok(o > 250, `operand ${o} collides with control request material`)
  }
})

test('stored expression minting fails closed when every operand collides with control material', () => {
  const controls = [{ pathAndQuery: `/p?q=${bounded(100, 999)}`, requestHeaders: null }]
  assert.throws(() => mintStoredChallengePair('ssti', 'run-mint-full', controls), /Could not mint/)
})

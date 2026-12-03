/**
 * v7 M5 (live subset): FP evidence capture for the realistic benchmark harness.
 *
 * An unmatched (false-positive) finding must produce a durable, redacted proof block in both
 * cell artifacts so precision regressions can be triaged without leaking values or secrets.
 * A 0-FP cell leaves the artifact unchanged.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  buildFalsePositiveEvidence,
  withFalsePositiveEvidence,
} from '../scripts/benchmark-realistic.ts'

test('an unmatched finding yields a redacted proof block in both cell artifacts', () => {
  const evidence = buildFalsePositiveEvidence({
    findingIds: ['fp-1'],
    findings: [{
      id: 'fp-1',
      category: 'sqli',
      cwe: 'CWE-89',
      title: 'Order lookup injectable',
      reason: 'observed delta SECRET-CANARY',
      exchangeIds: ['ex-1'],
      verificationStatus: 'runtime_confirmed',
      provenance: 'agent_only',
    }],
    replaySpecs: [{
      findingId: 'fp-1',
      spec: {
        category: 'injection',
        steps: [
          { id: 'control', request: { method: 'GET', pathAndQuery: '/api/orders/1?user=SECRET-CANARY' } },
          { id: 'probe', request: { method: 'GET', pathAndQuery: '/api/orders/2' } },
        ],
      },
      lastVerificationDiff: {
        verdict: 'dismissed',
        failedStepId: 'probe',
        jqError: 'similarity_below_gate',
        stepStatuses: [{ id: 'control', status: 200 }, { id: 'probe', status: 200 }],
        assertionSummary: { observed: '200', expected: '403', reason: 'owner gate absent on the probe' },
      },
    }],
    exchanges: [{ id: 'ex-1', method: 'GET', pathAndQuery: '/api/orders/1?user=SECRET-CANARY', status: 200 }],
  }, [{ value: 'SECRET-CANARY', placeholder: '[redacted]' }])

  assert.equal(evidence.length, 1)
  const block = evidence[0]!
  assert.equal(block.findingId, 'fp-1')
  assert.equal(block.vulnClass, 'sqli')
  assert.equal(block.cwe, 'CWE-89')
  assert.equal(block.category, 'injection')
  assert.deepEqual(block.route, { method: 'GET', pathTemplate: '/api/orders/:id' })
  assert.equal(block.verificationClass, 'runtime_confirmed')
  assert.equal(block.provenance, 'agent_only')
  assert.equal(block.oracleRulePassed, false, 'a dismissed oracle is not a passed rule')
  assert.ok(block.exchangeSummaries.some(step => step.stepId === 'probe' && step.rejectedBy === 'similarity_below_gate'))
  assert.doesNotMatch(JSON.stringify(block), /SECRET-CANARY/, 'no values or secrets survive')

  const card = { app: 'shopflow', unmatchedFindingIds: ['fp-1'], unmatchedFalsePositives: 1 }
  const cellJson = withFalsePositiveEvidence(card, evidence) as typeof card & { falsePositiveEvidence: unknown[] }
  assert.equal(cellJson.falsePositiveEvidence.length, 1, 'the --out JSON artifact carries the block')
  const meta = { app: 'shopflow', seed: 1, runId: 'run-1' }
  const metaJson = withFalsePositiveEvidence(meta, evidence) as typeof meta & { falsePositiveEvidence: unknown[] }
  assert.equal(metaJson.falsePositiveEvidence.length, 1, 'the per-cell .meta.json carries the block')
})

test('a 0-FP cell writes no evidence block (artifact unchanged)', () => {
  assert.deepEqual(buildFalsePositiveEvidence({
    findingIds: [],
    findings: [],
    replaySpecs: [],
    exchanges: [],
  }), [])
  const card = { app: 'shopflow', unmatchedFalsePositives: 0 }
  assert.equal(withFalsePositiveEvidence(card, []), card, 'the same object is returned, with no added key')
  assert.equal('falsePositiveEvidence' in withFalsePositiveEvidence(card, []), false)
})

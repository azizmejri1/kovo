import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import { buildAgentScriptProofOutcome } from '../src/server/verify/script/agent-script-proof-outcome.ts'
import type { AgentScriptProofOutcomeInput } from '../src/server/verify/script/agent-script-proof-outcome.ts'
import type { AgentScriptAttemptCapture } from '../src/server/verify/script/agent-script-proof-types.ts'
import type { VerifyVerdict } from '../src/server/verify/rpc/verify-rpc.ts'

function capture(claims: Record<string, unknown>[]): AgentScriptAttemptCapture {
  return {
    claims,
    transcript: { size: 0, list: () => [] },
    factLog: new HostFactLog({}),
    hostTranscript: null,
    composites: [],
    evaluateSingleHop: () => {
      throw new Error('fallback receipt must not be evaluated for an unbuildable proof claim')
    },
    title: null,
    severity: null,
    description: null,
  } as unknown as AgentScriptAttemptCapture
}

function failedVerdict(missingEvidence: string[], rejectedBy = 'structural_diff'): VerifyVerdict {
  return {
    confirmed: false,
    reason: 'oracle_failed',
    detail: 'Verification oracle rejected the claims.',
    attempts: [
      {
        attempt: 1,
        nonce: 'n',
        exitCode: 0,
        durationMs: 1,
        oraclePassed: false,
        failures: [],
        claimCount: 1,
        exchangeCount: 0,
        transcriptDigest: 'd',
        signaturesValid: true,
        causal: [],
        title: null,
        nonceMismatch: false,
        rejectedBy,
        missingEvidence,
        transcriptSummary: [],
      },
    ],
    disagreements: [],
    claimTitle: null,
    rejectedBy,
    missingEvidence,
    transcriptSummary: [],
  }
}

function outcome(verdict: VerifyVerdict, claims: Record<string, unknown>[]) {
  const cap = capture(claims)
  const input: AgentScriptProofOutcomeInput = {
    params: {
      targetOrigins: ['http://app.test'],
    } as unknown as AgentScriptProofOutcomeInput['params'],
    verdict,
    attempts: new Map([[1, cap]]),
    a1: cap,
    a2: undefined,
    latestCapture: cap,
    workerSanitizer: {} as AgentScriptProofOutcomeInput['workerSanitizer'],
    transcriptDigests: [],
    sealedCapabilities: [],
    transcriptRecords: [],
    hostTranscript: null,
  }
  return buildAgentScriptProofOutcome(input)
}

const structuralDiffClaim = {
  kind: 'structural_diff',
  controlExchangeIds: ['c1'],
  variantExchangeIds: ['v1'],
}

describe('agent-script failed ctx.prove claims keep their real missing evidence', () => {
  test('booleanDiff stable_variant_delta is preserved, never relabeled receipt_unbuildable', () => {
    const res = outcome(failedVerdict(['stable_variant_delta']), [structuralDiffClaim])
    assert.equal(res.verdict.confirmed, false)
    assert.equal(res.verdict.reason, 'oracle_failed')
    assert.notEqual(res.verdict.reason, 'receipt_unbuildable')
    assert.equal(res.verdict.rejectedBy, 'structural_diff')
    assert.deepEqual(res.verdict.missingEvidence, ['stable_variant_delta'])
    assert.match(res.verdict.detail, /missing-evidence: stable_variant_delta/)
    assert.equal(res.receipt, null)
    assert.equal(res.vulnClass, null)
  })

  test('oob oob_callback_hit is preserved', () => {
    const res = outcome(failedVerdict(['oob_callback_hit'], 'oob'), [
      { kind: 'oob', expectHit: true },
    ])
    assert.equal(res.verdict.confirmed, false)
    assert.equal(res.verdict.reason, 'oracle_failed')
    assert.deepEqual(res.verdict.missingEvidence, ['oob_callback_hit'])
  })

  test('injection impact claim keeps concrete tokens and drops generic / free-text ones', () => {
    const res = outcome(
      failedVerdict([
        'boolean_round_differential',
        'claim_evidence',
        'status_claim',
        'Script threw: x',
      ]),
      [{ kind: 'impact', impactClass: 'injection', probeExchangeId: 'p1' }],
    )
    assert.equal(res.verdict.reason, 'oracle_failed')
    assert.deepEqual(res.verdict.missingEvidence, ['boolean_round_differential'])
  })

  test('generic-only missing evidence still fails closed to receipt_unbuildable', () => {
    const res = outcome(failedVerdict(['claim_evidence']), [structuralDiffClaim])
    assert.equal(res.verdict.confirmed, false)
    assert.equal(res.verdict.reason, 'receipt_unbuildable')
  })

  test('AuthZ boundary claims keep the receipt_unbuildable classification', () => {
    const res = outcome(failedVerdict(['control_denied'], 'boundary'), [
      { kind: 'boundary', boundaryClass: 'tenant', controlExchangeId: 'c1', probeExchangeId: 'p1' },
    ])
    assert.equal(res.verdict.confirmed, false)
    assert.equal(res.verdict.reason, 'receipt_unbuildable')
  })

  test('mixed AuthZ + proof claims never take the preservation path', () => {
    const res = outcome(failedVerdict(['stable_variant_delta']), [
      structuralDiffClaim,
      { kind: 'boundary', boundaryClass: 'tenant', controlExchangeId: 'c1', probeExchangeId: 'p1' },
    ])
    assert.equal(res.verdict.reason, 'receipt_unbuildable')
  })

  test('session drift still wins over preserved proof evidence', () => {
    const verdict = failedVerdict(['stable_variant_delta'])
    verdict.attempts[0]!.signaturesValid = false
    const res = outcome(verdict, [structuralDiffClaim])
    assert.equal(res.verdict.reason, 'session_drifted')
  })
})

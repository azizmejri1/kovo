/**
 * The Tier-3 approval judge is a facade over cohesive `approval-judge-*.ts` sub-modules. These
 * tests pin the backward-compatible public surface (same runtime keys, identical bindings) and
 * walk each `evaluateTier3Approval` stage once through the facade so the stage wiring cannot drift.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as approvalPattern from '../src/server/approval-pattern.ts'
import * as facade from '../src/server/boundary/transport/approval-judge.ts'
import * as llm from '../src/server/boundary/transport/approval-judge-llm.ts'
import * as requestShape from '../src/server/boundary/transport/approval-judge-request-shape.ts'
import * as stages from '../src/server/boundary/transport/approval-judge-stages.ts'
import * as stateChange from '../src/server/boundary/transport/approval-judge-state-change.ts'
import type { Tier3ApprovalInput } from '../src/server/boundary/transport/approval-judge.ts'

const ORIGIN = 'https://app.example.com'

function judge(verdict: Record<string, unknown>): Tier3ApprovalInput['llmCall'] {
  return async () => JSON.stringify(verdict)
}

function base(overrides: Partial<Tier3ApprovalInput> = {}): Tier3ApprovalInput {
  return {
    policy: 'auto_review',
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/projects/probe-0001',
    personaHandle: null,
    bodyPreview: '{"name":"kovo-probe"}',
    offline: false,
    ...overrides,
  }
}

describe('approval-judge facade surface', () => {
  test('exports exactly the pre-split runtime symbols', () => {
    assert.deepEqual(Object.keys(facade).sort(), [
      'MAX_KEYWORD_SCAN_CHARS',
      'STATE_CHANGE_APPROVAL_TTL_MS',
      'StateChangeApprovalLedger',
      'authorizeStateChange',
      'buildApprovalRequestFacts',
      'buildStateChangeFingerprint',
      'computeApprovalHeadersDigest',
      'computeHostApprovalRiskFloor',
      'computeStateChangeBodyHash',
      'createSafetyJudgeLlmCall',
      'detectMultipartRequest',
      'evaluateTier3Approval',
      'hasDeclaredMultipartContentType',
      'isLocalLabAutoApprovalOrigin',
      'matchesApprovedEndpointPattern',
      'normalizeApprovalPathPattern',
    ])
  })

  test('re-exported bindings are the sub-module originals', () => {
    assert.strictEqual(facade.MAX_KEYWORD_SCAN_CHARS, requestShape.MAX_KEYWORD_SCAN_CHARS)
    assert.strictEqual(facade.detectMultipartRequest, requestShape.detectMultipartRequest)
    assert.strictEqual(
      facade.hasDeclaredMultipartContentType,
      requestShape.hasDeclaredMultipartContentType,
    )
    assert.strictEqual(
      facade.STATE_CHANGE_APPROVAL_TTL_MS,
      stateChange.STATE_CHANGE_APPROVAL_TTL_MS,
    )
    assert.strictEqual(facade.StateChangeApprovalLedger, stateChange.StateChangeApprovalLedger)
    assert.strictEqual(facade.buildStateChangeFingerprint, stateChange.buildStateChangeFingerprint)
    assert.strictEqual(facade.computeStateChangeBodyHash, stateChange.computeStateChangeBodyHash)
    assert.strictEqual(facade.isLocalLabAutoApprovalOrigin, stages.isLocalLabAutoApprovalOrigin)
    assert.strictEqual(facade.createSafetyJudgeLlmCall, llm.createSafetyJudgeLlmCall)
    assert.strictEqual(
      facade.matchesApprovedEndpointPattern,
      approvalPattern.matchesApprovedEndpointPattern,
    )
    assert.strictEqual(
      facade.normalizeApprovalPathPattern,
      approvalPattern.normalizeApprovalPathPattern,
    )
    assert.strictEqual(
      facade.computeApprovalHeadersDigest,
      approvalPattern.computeApprovalHeadersDigest,
    )
    assert.equal(facade.MAX_KEYWORD_SCAN_CHARS, 64 * 1024)
    assert.equal(facade.STATE_CHANGE_APPROVAL_TTL_MS, 60_000)
  })

  test('one-shot ledger grants through the facade are consumed exactly once', () => {
    const ledger = new facade.StateChangeApprovalLedger()
    const req = {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items',
      body: '{"a":1}',
      headers: {},
    }
    ledger.grant(req, { expiresAt: Date.now() + facade.STATE_CHANGE_APPROVAL_TTL_MS })
    const context = { body: req.body, headers: req.headers }
    const auth = (): ReturnType<typeof facade.authorizeStateChange> =>
      facade.authorizeStateChange({
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/items',
        context,
        ledger,
      })
    assert.deepEqual(auth(), { approved: true, via: 'one_shot' })
    assert.deepEqual(auth(), { approved: false, via: 'none' })
  })
})

describe('evaluateTier3Approval stage wiring through the facade', () => {
  test('environment contract and policy short-circuits never call the judge', async () => {
    const llmCall: Tier3ApprovalInput['llmCall'] = async () => assert.fail('judge must not run')
    const prod = await facade.evaluateTier3Approval(base({ mode: 'prod_readonly', llmCall }))
    assert.equal(prod.stage, 'environment_contract')
    assert.equal(prod.decision, 'deny')
    assert.equal(
      (await facade.evaluateTier3Approval(base({ policy: 'strict', llmCall }))).stage,
      'strict',
    )
    assert.equal(
      (await facade.evaluateTier3Approval(base({ policy: 'yolo', llmCall }))).stage,
      'yolo',
    )
    const lab = await facade.evaluateTier3Approval(
      base({ environment: 'local-lab', origin: 'http://127.0.0.1:3000', llmCall }),
    )
    assert.equal(lab.decidedBy, 'auto-review:local-lab')
  })

  test('hard escalations, operator leases and benign fast paths stay deterministic', async () => {
    const llmCall: Tier3ApprovalInput['llmCall'] = async () => assert.fail('judge must not run')
    const race = await facade.evaluateTier3Approval(base({ isRaceBurst: true, llmCall }))
    assert.equal(race.stage, 'hard_escalation')
    assert.equal(race.hostFloor, 'high')
    const leased = await facade.evaluateTier3Approval(
      base({ leaseAuthorizes: () => true, llmCall }),
    )
    assert.equal(leased.stage, 'approved_pattern')
    const del = await facade.evaluateTier3Approval(
      base({ method: 'DELETE', bodyPreview: null, llmCall }),
    )
    assert.equal(del.stage, 'hard_escalation')
    const signIn = await facade.evaluateTier3Approval(
      base({ method: 'POST', pathAndQuery: '/auth/login', bodyPreview: '{"u":"kovo"}', llmCall }),
    )
    assert.equal(signIn.stage, 'benign_fast_path')
  })

  test('Safety Judge verdict policy: normalized approve, high-impact safeguard, and fail-safe', async () => {
    const normalized = await facade.evaluateTier3Approval(
      base({
        llmCall: judge({ decision: 'escalate_human', riskLevel: 'medium', reason: 'grey area' }),
      }),
    )
    assert.equal(normalized.decidedBy, 'auto-review:policy')
    assert.equal(normalized.originalJudgeDecision, 'escalate_human')
    assert.equal(normalized.judgeAttempts, 1)

    const billing = await facade.evaluateTier3Approval(
      base({
        pathAndQuery: '/billing/refunds',
        llmCall: judge({ decision: 'escalate_human', riskLevel: 'low', reason: 'money' }),
      }),
    )
    assert.equal(billing.decision, 'escalate_human')
    assert.equal(billing.riskLevel, 'high')

    const invalid = await facade.evaluateTier3Approval(base({ llmCall: async () => 'not json' }))
    assert.equal(invalid.failSafeReason, 'judge_invalid_response')
    assert.equal(invalid.usedLlm, true)

    const offline = await facade.evaluateTier3Approval(base({ offline: true }))
    assert.equal(offline.failSafeReason, 'judge_offline')
    const unconfigured = await facade.evaluateTier3Approval(base())
    assert.equal(unconfigured.failSafeReason, 'judge_unconfigured')
  })
})

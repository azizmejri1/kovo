/**
 * Non-AuthZ rejection hints steer a looping agent to the host-stamped proof the kernel needs in one turn.
 *
 * Live failure class (Wave #3 forensics): 18 `sqli_error` rejections (`oracle_disagreement`, `claims_missing`,
 * `host_boolean_pair_custody_missing`) whose hints never said that error text alone cannot confirm, and SSRF Mode A
 * rejections whose hint pointed vaguely at `ctx.prove.oob` without the object form, `{{canaryUrl}}`, or the owning
 * `persona`. Every path below must also stay fail-closed: an error-only transcript is never confirmed (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  adjudicateScriptProofTranscript,
  type ScriptProofTranscriptView,
} from '../src/server/verify/adjudicator/script-proof-adjudication.ts'
import {
  nonAuthzScriptUsageHint,
  verifyNonAuthzFinding,
} from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import { BOOLEAN_DIFF_SCRIPT_EXAMPLE } from '../src/server/verify/inline/differential-arg-shaping.ts'

const ORIGIN = 'http://127.0.0.1:4731'
const AUTHZ_HELPERS = ['prove_access_boundary', 'ctx.prove.isolation', 'controlPersona']

function assertSqliErrorSteer(hint: string, where: string): void {
  assert.ok(hint.includes(BOOLEAN_DIFF_SCRIPT_EXAMPLE), `${where}: exact booleanDiff example`)
  for (const h of ['"sqli_boolean"', 'blind_time_sqli', 'ctx.prove.timingDiff', 'error-only'])
    assert.ok(hint.includes(h), `${where}: names ${h} in ${hint}`)
  for (const authz of AUTHZ_HELPERS)
    assert.equal(hint.includes(authz), false, `${where}: never ${authz}`)
}

/** Unstamped control/probe pair where only the probe returns a database error page (error-only evidence). */
function errorOnlyLog(runId: string): HostFactLog {
  const log = new HostFactLog({ runId })
  for (const [exchangeId, value, status, body] of [
    ['ex-err-ctrl', 'alpha', 200, '{"items":[{"name":"alpha"}]}'],
    ['ex-err-probe', 'alpha-variant', 500, '{"error":"database syntax error near input"}'],
  ] as const) {
    log.recordExchange({
      exchangeId,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: `/api/items?name=${value}`,
      status,
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body,
      actor: 'org_a_member',
    })
  }
  return log
}

describe('non-AuthZ class hints (pure)', () => {
  test('sqli_error relabels to sqli_boolean booleanDiff (or blind_time_sqli timingDiff) within 320 chars', () => {
    const hint = nonAuthzScriptUsageHint('sqli_error')
    assert.ok(hint)
    assertSqliErrorSteer(hint, 'sqli_error')
    assert.ok(hint.length <= 320, `${hint.length} chars`)
    assert.equal(
      nonAuthzScriptUsageHint('sqli_boolean')!.includes('error-only'),
      false,
      'sqli_boolean keeps its own hint',
    )
  })

  test('ssrf / xxe / blind_oob teach the object-form ctx.prove.oob with {{canaryUrl}}, vulnClass and a non-owner persona', () => {
    for (const oracle of ['ssrf', 'xxe', 'blind_oob']) {
      const hint = nonAuthzScriptUsageHint(oracle)
      assert.ok(hint, oracle)
      for (const h of [
        `oracle: "${oracle}"`,
        'ctx.prove.oob(',
        `vulnClass: '${oracle}'`,
        'inject:',
        'target:',
        '{{canaryUrl}}',
        "persona: '<non-owner>'",
        'non-owner member persona',
        'oob_privileged_persona_forbidden',
      ])
        assert.ok(hint.includes(h), `${oracle}: names ${h}`)
      for (const h of ["'<owner>'", 'owning persona'])
        assert.equal(hint.includes(h), false, `${oracle}: never teaches ${h}`)
      assert.ok(hint.length <= 320, `${oracle}: ${hint.length} chars`)
    }
    assert.ok(nonAuthzScriptUsageHint('ssrf')!.includes("body: { url: '{{canaryUrl}}' }"))
  })
})

describe('verify_finding direct path rejections', () => {
  test('sqli_error over error-only exchanges rejects (never confirms) and steers to the boolean / timing proof', async () => {
    const verdict = await verifyNonAuthzFinding({
      oracle: 'sqli_error',
      factLog: errorOnlyLog('run-sqli-error-direct'),
      exchangeIds: ['ex-err-ctrl', 'ex-err-probe'],
    })
    assert.equal(verdict.verified, false, JSON.stringify(verdict))
    if (verdict.verified) return
    assertSqliErrorSteer(verdict.nextHint, `direct ${verdict.failureCode}`)
  })

  test('ssrf Mode A without a host canary callback rejects with the concrete object-form hint', async () => {
    const log = new HostFactLog({ runId: 'run-ssrf-direct' })
    log.recordExchange({
      exchangeId: 'ex-ssrf-import',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/imports',
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ url: 'https://example.invalid/feed.xml' }),
      rawResponseBody: '{"queued":true}',
      actor: 'org_a_member',
    })
    const verdict = await verifyNonAuthzFinding({
      oracle: 'ssrf',
      factLog: log,
      exchangeIds: ['ex-ssrf-import'],
    })
    assert.equal(verdict.verified, false, JSON.stringify(verdict))
    if (verdict.verified) return
    for (const h of ['{{canaryUrl}}', "vulnClass: 'ssrf'", 'persona'])
      assert.ok(verdict.nextHint.includes(h), `ssrf nextHint names ${h}: ${verdict.nextHint}`)
  })
})

describe('generic transcript adjudication of claim-less scripts', () => {
  const proofOf = (log: HostFactLog): ScriptProofTranscriptView => {
    const hostTranscript = log.toHostSignedTranscript()
    return {
      verdict: { confirmed: false, reason: 'claims_missing', rejectedBy: null },
      receipt: null,
      compositeReceipt: null,
      hostTranscript,
      transcriptRecords: (hostTranscript.entries ?? []).map(e => ({
        exchangeId: e.exchangeId,
        request: { origin: ORIGIN },
      })),
    }
  }

  test('sqli_error error-only transcript stays rejected and its recovery hint is the class steer', () => {
    const runId = 'run-sqli-error-adj'
    const adj = adjudicateScriptProofTranscript({
      proof: proofOf(errorOnlyLog(runId)),
      runId,
      vulnClassHint: 'sqli_error',
    })
    assert.ok(adj)
    // sqli_error is a query_differential class: judged by its host custody kernel, never single-hop error matching.
    assert.equal(adj.trigger, 'non_authz_custody_class')
    assert.equal(adj.confirmed, false, 'error-only evidence never confirms (0 FP)')
    assert.notEqual(adj.receiptRow?.verification.confirmed, true)
    assertSqliErrorSteer(adj.recoveryHint ?? '', `adjudicated ${adj.rejectedBy}`)
  })

  test('AuthZ classes keep the adjudicator hint (never a non-AuthZ steer)', () => {
    const runId = 'run-authz-adj'
    const adj = adjudicateScriptProofTranscript({
      proof: proofOf(errorOnlyLog(runId)),
      runId,
      vulnClassHint: 'tenancy_canary',
    })
    assert.ok(adj)
    assert.equal(adj.confirmed, false)
    assert.equal((adj.recoveryHint ?? '').includes('ctx.prove.booleanDiff'), false)
  })
})

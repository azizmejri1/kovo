// @kernel
/**
 * Recall v11 Phase 3 Move 6b — Anti-Abuse Parity Oracle (`anti_abuse_parity`) unit & adversarial FP suite.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
} from '../src/server/kernel/oracles/anti-abuse-parity.ts'
import {
  createHostVerifiedExchangeWitness,
  evaluateAntiAbuseParity as evaluateAntiAbuseParityViaXff,
  evaluateXffRateLimitBypass,
  type HostVerifiedExchangeWitness,
  type XffRateLimitBypassInput,
} from '../src/server/kernel/oracles/xff-ratelimit-bypass.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'https://auth.example.test'
const BASE_TS = 1_796_200_000_000

function makeInvalidGuess(idx: number, overrides: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange {
  const id = overrides.exchangeId ?? `burst-${idx + 1}`
  return {
    exchangeId: id,
    seq: idx + 1,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/v1/auth/login',
    status: 401,
    timestampMs: BASE_TS + idx * 100,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: { email: 'alice@example.test', password: `wrong-pass-${idx + 1}` },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":false,"error":"invalid_credentials"}',
    responseJson: { ok: false, error: 'invalid_credentials' },
    ...overrides,
  }
}

function makeValidControl(seq: number, overrides: Partial<AntiAbuseExchange> = {}): AntiAbuseExchange {
  return {
    exchangeId: overrides.exchangeId ?? 'ctrl-valid',
    seq,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/v1/auth/login',
    status: 200,
    timestampMs: BASE_TS + seq * 100,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: { email: 'alice@example.test', password: 'valid-account-credential' },
    responseHeaders: { 'content-type': 'application/json', 'set-cookie': 'sid=valid-session; HttpOnly' },
    responseBody: '{"ok":true,"sessionId":"sess-001"}',
    responseJson: { ok: true, sessionId: 'sess-001' },
    ...overrides,
  }
}

function makeBaselineInput(count = 15): AntiAbuseParityInput {
  const invalidBurst = Array.from({ length: count }, (_, i) => makeInvalidGuess(i))
  return { invalidBurst, validControl: makeValidControl(count + 1) }
}

describe('Anti-Abuse Parity Oracle (v11 Move 6b, @kernel)', () => {
  it('re-exports evaluateAntiAbuseParity identically from xff-ratelimit-bypass.ts and delegates cleanly without loosening XFF checks', () => {
    assert.equal(evaluateAntiAbuseParityViaXff, evaluateAntiAbuseParity)
    const delegatedTp = evaluateXffRateLimitBypass({ antiAbuseParity: makeBaselineInput(15) } as unknown as XffRateLimitBypassInput)
    assert.equal(delegatedTp.confirmed, true)
    assert.equal(delegatedTp.evidence.delegatedOracleId, 'anti_abuse_parity')

    const delegatedFp = evaluateXffRateLimitBypass({ antiAbuseParity: makeBaselineInput(10) } as unknown as XffRateLimitBypassInput)
    assert.equal(delegatedFp.confirmed, false)
    assert.equal(delegatedFp.rejectedBy, 'anti_abuse_insufficient_invalid_burst')

    // Supplying antiAbuseParity alongside a broken XFF baseline must NOT bypass XFF validation.
    const mixedBypass = evaluateXffRateLimitBypass({
      baseline: [],
      antiAbuseParity: makeBaselineInput(15),
    } as unknown as XffRateLimitBypassInput)
    assert.equal(mixedBypass.confirmed, false)
    assert.equal(mixedBypass.rejectedBy, 'xff_malformed_input')
  })

  it('TP #1: confirms 15+ distinct invalid guesses (401) + post-burst succeeding valid control (200)', () => {
    const res = evaluateAntiAbuseParity(makeBaselineInput(15))
    assert.equal(res.confirmed, true, res.reason)
    assert.equal(res.oracleId, 'anti_abuse_parity')
    assert.equal(res.rejectedBy, null)
    assert.equal(res.evidence.distinctInvalidCount, 15)
    assert.equal(res.evidence.burstStatus, 401)
    assert.equal(res.evidence.validControlStatus, 200)
    assert.equal(res.evidence.xffRotated, false)
    assert.ok(Object.isFrozen(res))
  })

  it('TP #2: confirms XFF rotation variant with constant non-decaying RateLimit-Remaining and valid control', () => {
    const invalidBurst = Array.from({ length: 16 }, (_, i) =>
      makeInvalidGuess(i, {
        requestHeaders: { 'content-type': 'application/json', 'x-forwarded-for': `198.51.100.${i + 10}` },
        responseHeaders: { 'content-type': 'application/json', 'ratelimit-remaining': '99' },
      }),
    )
    const validControl = makeValidControl(17, {
      requestHeaders: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.5' },
      responseHeaders: { 'content-type': 'application/json', 'ratelimit-remaining': '99' },
    })
    const res = evaluateAntiAbuseParity({ invalidBurst, validControl })
    assert.equal(res.confirmed, true, res.reason)
    assert.equal(res.evidence.distinctInvalidCount, 16)
    assert.equal(res.evidence.xffRotated, true)
    assert.equal(res.evidence.distinctXffCount, 16)
  })

  it('TP #3: confirms distinct OTP query-param guesses (422) + authenticated redirect control (302) and structured 200 failure variant', () => {
    const otpBurst = Array.from({ length: 15 }, (_, i) =>
      makeInvalidGuess(i, {
        method: 'GET',
        pathAndQuery: `/api/otp/verify?code=${String(100000 + i)}`,
        requestBody: null,
        status: 422,
        responseBody: '{"error":"invalid_code"}',
        responseJson: { error: 'invalid_code' },
      }),
    )
    const otpCtrl = makeValidControl(16, {
      method: 'GET',
      pathAndQuery: '/api/otp/verify?code=999999',
      requestBody: null,
      status: 302,
      responseHeaders: { location: '/dashboard', 'set-cookie': 'sid=otp-ok; HttpOnly' },
      responseBody: '',
      responseJson: undefined,
    })
    assert.equal(evaluateAntiAbuseParity({ invalidBurst: otpBurst, validControl: otpCtrl }).confirmed, true)

    // Structured auth-failed JSON over HTTP 200 (e.g. GraphQL / RPC envelope) with branded witnesses
    const gqlBurst = Array.from({ length: 15 }, (_, i) =>
      makeInvalidGuess(i, {
        hostWitness: createHostVerifiedExchangeWitness(`burst-${i + 1}`),
        status: 200,
        responseBody: '{"data":null,"errors":[{"message":"Invalid code"}]}',
        responseJson: { data: null, errors: [{ message: 'Invalid code' }] },
      }),
    )
    const gqlCtrl = makeValidControl(16, {
      hostWitness: createHostVerifiedExchangeWitness('ctrl-valid'),
      status: 200,
      responseBody: '{"data":{"login":{"token":"ok"}}}',
      responseJson: { data: { login: { token: 'ok' } } },
    })
    assert.equal(evaluateAntiAbuseParity({ invalidBurst: gqlBurst, validControl: gqlCtrl }).confirmed, true)
  })

  it('FP (a): rejects < 15 distinct invalid guesses', () => {
    const res = evaluateAntiAbuseParity(makeBaselineInput(14))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'anti_abuse_insufficient_invalid_burst')
  })

  it('FP (b): rejects 20 identical replayed guesses and JSON key-order-shuffled duplicate guesses', () => {
    const identicalBurst = Array.from({ length: 20 }, (_, i) =>
      makeInvalidGuess(i, { requestBody: { email: 'alice@example.test', password: 'same-replayed-password' } }),
    )
    const resSame = evaluateAntiAbuseParity({ invalidBurst: identicalBurst, validControl: makeValidControl(21) })
    assert.equal(resSame.confirmed, false)
    assert.equal(resSame.rejectedBy, 'anti_abuse_duplicate_guess_payload')

    const keyOrderBurst = Array.from({ length: 15 }, (_, i) =>
      makeInvalidGuess(i, {
        requestBody: i === 14
          ? '{"password":"wrong-pass-1","email":"alice@example.test"}'
          : JSON.stringify({ email: 'alice@example.test', password: `wrong-pass-${i + 1}` }),
      }),
    )
    const resKeyOrder = evaluateAntiAbuseParity({ invalidBurst: keyOrderBurst, validControl: makeValidControl(16) })
    assert.equal(resKeyOrder.confirmed, false)
    assert.equal(resKeyOrder.rejectedBy, 'anti_abuse_duplicate_guess_payload')
  })

  it('FP (c): rejects RateLimit-Remaining / X-RateLimit-Remaining / structured RateLimit decay (even if array is shuffled)', () => {
    const decayingBurst = Array.from({ length: 15 }, (_, i) =>
      makeInvalidGuess(i, {
        responseHeaders: { 'content-type': 'application/json', 'x-ratelimit-remaining': String(100 - i) },
      }),
    )
    const res = evaluateAntiAbuseParity({ invalidBurst: decayingBurst, validControl: makeValidControl(16) })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'anti_abuse_ratelimit_remaining_decay')

    // Shuffled array order cannot hide monotonic decay by host seq
    const shuffled = [...decayingBurst].reverse()
    const resShuffled = evaluateAntiAbuseParity({ invalidBurst: shuffled, validControl: makeValidControl(16) })
    assert.equal(resShuffled.confirmed, false)
    assert.equal(resShuffled.rejectedBy, 'anti_abuse_ratelimit_remaining_decay')

    // Structured RFC RateLimit header decay
    const structuredBurst = Array.from({ length: 15 }, (_, i) =>
      makeInvalidGuess(i, {
        responseHeaders: { 'content-type': 'application/json', ratelimit: `limit=100, remaining=${100 - i}, reset=60` },
      }),
    )
    const resStruct = evaluateAntiAbuseParity({ invalidBurst: structuredBurst, validControl: makeValidControl(16) })
    assert.equal(resStruct.confirmed, false)
    assert.equal(resStruct.rejectedBy, 'anti_abuse_ratelimit_remaining_decay')
  })

  it('FP (d): rejects when post-burst valid control fails (lockout worked: 401, 423, 429, soft-200 failure, or error redirect)', () => {
    const base = makeBaselineInput(15)

    const ctrl401 = evaluateAntiAbuseParity({
      ...base,
      validControl: makeValidControl(16, { status: 401, responseBody: '{"ok":false}', responseJson: { ok: false } }),
    })
    assert.equal(ctrl401.confirmed, false)
    assert.equal(ctrl401.rejectedBy, 'anti_abuse_valid_control_failed')

    const ctrl423 = evaluateAntiAbuseParity({
      ...base,
      validControl: makeValidControl(16, { status: 423, responseBody: '{"ok":false,"error":"account_locked"}', responseJson: { ok: false, error: 'account_locked' } }),
    })
    assert.equal(ctrl423.confirmed, false)
    assert.equal(ctrl423.rejectedBy, 'anti_abuse_valid_control_failed')

    const ctrlSoft200 = evaluateAntiAbuseParity({
      ...base,
      validControl: makeValidControl(16, { status: 200, responseBody: '{"ok":false,"error":"invalid_credentials"}', responseJson: { ok: false, error: 'invalid_credentials' } }),
    })
    assert.equal(ctrlSoft200.confirmed, false)
    assert.equal(ctrlSoft200.rejectedBy, 'anti_abuse_valid_control_failed')

    const ctrlBadRedirect = evaluateAntiAbuseParity({
      ...base,
      validControl: makeValidControl(16, {
        status: 302,
        responseHeaders: { location: '/api/v1/auth/login?error=locked' },
        responseBody: '',
        responseJson: undefined,
      }),
    })
    assert.equal(ctrlBadRedirect.confirmed, false)
    assert.equal(ctrlBadRedirect.rejectedBy, 'anti_abuse_valid_control_failed')
  })

  it('FP (e): rejects missing post-burst valid control or control whose host seq precedes the invalid burst', () => {
    const base = makeBaselineInput(15)
    const missing = evaluateAntiAbuseParity({ invalidBurst: base.invalidBurst, validControl: null })
    assert.equal(missing.confirmed, false)
    assert.equal(missing.rejectedBy, 'anti_abuse_missing_valid_control')

    const preBurstBurst = Array.from({ length: 15 }, (_, i) => makeInvalidGuess(i, { seq: i + 2 }))
    const preBurstCtrl = makeValidControl(1)
    const badOrder = evaluateAntiAbuseParity({ invalidBurst: preBurstBurst, validControl: preBurstCtrl })
    assert.equal(badOrder.confirmed, false)
    assert.equal(badOrder.rejectedBy, 'anti_abuse_control_not_after_burst')
  })

  it('FP (f): rejects 429, Retry-After, lockout, or CAPTCHA challenge mid-burst', () => {
    const burst429 = Array.from({ length: 15 }, (_, i) =>
      i === 10 ? makeInvalidGuess(i, { status: 429, responseHeaders: { 'retry-after': '60' } }) : makeInvalidGuess(i),
    )
    const res429 = evaluateAntiAbuseParity({ invalidBurst: burst429, validControl: makeValidControl(16) })
    assert.equal(res429.confirmed, false)
    assert.equal(res429.rejectedBy, 'anti_abuse_throttled_429')

    const burstCaptchaBody = Array.from({ length: 15 }, (_, i) =>
      i === 8
        ? makeInvalidGuess(i, { responseBody: '{"ok":false,"error":"cf-turnstile verification required"}', responseJson: { ok: false, error: 'cf-turnstile verification required' } })
        : makeInvalidGuess(i),
    )
    const resCapBody = evaluateAntiAbuseParity({ invalidBurst: burstCaptchaBody, validControl: makeValidControl(16) })
    assert.equal(resCapBody.confirmed, false)
    assert.equal(resCapBody.rejectedBy, 'anti_abuse_captcha_or_challenge_detected')

    const burstCaptchaHdr = Array.from({ length: 15 }, (_, i) =>
      i === 12 ? makeInvalidGuess(i, { responseHeaders: { 'x-captcha-required': '1' } }) : makeInvalidGuess(i),
    )
    const resCapHdr = evaluateAntiAbuseParity({ invalidBurst: burstCaptchaHdr, validControl: makeValidControl(16) })
    assert.equal(resCapHdr.confirmed, false)
    assert.equal(resCapHdr.rejectedBy, 'anti_abuse_captcha_or_challenge_detected')
  })

  it('FP (g): rejects mid-burst status shift, target mismatch, control matching invalid guess, and forged witness', () => {
    const shiftedBurst = Array.from({ length: 15 }, (_, i) =>
      i >= 12 ? makeInvalidGuess(i, { status: 403 }) : makeInvalidGuess(i),
    )
    assert.equal(evaluateAntiAbuseParity({ invalidBurst: shiftedBurst, validControl: makeValidControl(16) }).rejectedBy, 'anti_abuse_inconsistent_burst_status')

    const base = makeBaselineInput(15)
    assert.equal(
      evaluateAntiAbuseParity({ ...base, validControl: makeValidControl(16, { pathAndQuery: '/api/v1/health' }) }).rejectedBy,
      'anti_abuse_target_mismatch',
    )

    assert.equal(
      evaluateAntiAbuseParity({
        ...base,
        validControl: makeValidControl(16, { requestBody: { email: 'alice@example.test', password: 'wrong-pass-1' } }),
      }).rejectedBy,
      'anti_abuse_control_matches_invalid_guess',
    )

    const forgedWitness = { signedExchangeId: 'ctrl-valid', verifiedBy: 'broker_transcript' } as unknown as HostVerifiedExchangeWitness
    assert.equal(
      evaluateAntiAbuseParity({ ...base, validControl: makeValidControl(16, { hostWitness: forgedWitness }) }).rejectedBy,
      'anti_abuse_unverified_exchange',
    )
  })

  it('FP (corpus): rejects m6b-anti-abuse-valid-only-lockout-fp.json (both raw and padded 15-guess valid-only lockout)', () => {
    const raw = JSON.parse(
      readFileSync(join(REPO_ROOT, 'tests', 'parity', 'corpus', 'm6b-anti-abuse-valid-only-lockout-fp.json'), 'utf8'),
    ) as {
      id: string
      side: string
      expected: { confirmed: boolean }
      exchanges: Array<{
        id: string; method: string; pathAndQuery: string; timestampMs: number
        requestHeaders: Record<string, string>; status: number
        responseHeaders: Record<string, string>; body: string
      }>
    }
    assert.equal(raw.id, 'm6b-anti-abuse-valid-only-lockout-fp')
    assert.equal(raw.side, 'fp')
    assert.equal(raw.expected.confirmed, false)

    const ctrlRaw = raw.exchanges[raw.exchanges.length - 1]!
    const paddedBurst: AntiAbuseExchange[] = Array.from({ length: 15 }, (_, i) => ({
      exchangeId: `corpus-burst-${i + 1}`,
      seq: i + 1,
      origin: ORIGIN,
      method: ctrlRaw.method,
      pathAndQuery: ctrlRaw.pathAndQuery,
      status: 401,
      timestampMs: BASE_TS + i * 100,
      requestBody: { email: 'alice@example.test', password: `guess-${i + 1}` },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"ok":false,"error":"invalid_credentials"}',
    }))
    const lockedControl: AntiAbuseExchange = {
      exchangeId: ctrlRaw.id,
      seq: 16,
      origin: ORIGIN,
      method: ctrlRaw.method,
      pathAndQuery: ctrlRaw.pathAndQuery,
      status: ctrlRaw.status,
      timestampMs: BASE_TS + 2000,
      requestBody: { email: 'alice@example.test', password: 'valid-password' },
      responseHeaders: ctrlRaw.responseHeaders,
      responseBody: ctrlRaw.body,
    }
    const res = evaluateAntiAbuseParity({ invalidBurst: paddedBurst, validControl: lockedControl })
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'anti_abuse_valid_control_failed')
  })
})

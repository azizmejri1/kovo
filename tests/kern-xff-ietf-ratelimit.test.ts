/**
 * @kernel
 * Confirmation-kernel tests for IETF draft-7/8 structured `RateLimit` / `RateLimit-Policy`
 * header parsing and `x-kovo-trace-id` exclusion in `evaluateXffRateLimitBypass`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  createHostVerifiedExchangeWitness,
  evaluateXffRateLimitBypass,
  type HostVerifiedExchangeWitness,
  type XffRateLimitBypassInput,
  type XffRateLimitExchange,
} from '../src/server/kernel/oracles/xff-ratelimit-bypass.ts'

const NOW_MS = Date.UTC(2026, 5, 1, 12, 0, 0)
const DEFAULT_CRED_FP = 'a'.repeat(64)
const DEFAULT_BODY_HASH = '1'.repeat(32)
const witness = (id: string): HostVerifiedExchangeWitness => createHostVerifiedExchangeWitness(id, 'broker_transcript')

function makeExchange(overrides: Partial<XffRateLimitExchange> & { hostWitness: HostVerifiedExchangeWitness; ts: number }): XffRateLimitExchange {
  return {
    origin: 'https://api.example.test',
    method: 'POST',
    path: '/v1/auth/login',
    status: 200,
    actor: 'anon',
    credentialFingerprint: DEFAULT_CRED_FP,
    requestBodyHash: DEFAULT_BODY_HASH,
    egressIp: '203.0.113.10',
    requestHeaders: { 'content-type': 'application/json' },
    responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' },
    ...overrides,
  }
}

function makeDraft7Input(overrides: Partial<XffRateLimitBypassInput> = {}): XffRateLimitBypassInput {
  return {
    baseline: [
      makeExchange({ hostWitness: witness('d7-b1'), ts: NOW_MS, responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' } }),
      makeExchange({ hostWitness: witness('d7-b2'), ts: NOW_MS + 500, responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' } }),
      makeExchange({ hostWitness: witness('d7-b3'), ts: NOW_MS + 1000, responseHeaders: { RateLimit: 'limit=100, remaining=97, reset=59' } }),
    ],
    spoofed: makeExchange({
      hostWitness: witness('d7-s1'),
      ts: NOW_MS + 1500,
      requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' },
      responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' },
    }),
    spoofedFollowUp: makeExchange({
      hostWitness: witness('d7-s2'),
      ts: NOW_MS + 2000,
      requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' },
      responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' },
    }),
    postSpoofControl: makeExchange({
      hostWitness: witness('d7-c1'),
      ts: NOW_MS + 2500,
      responseHeaders: { RateLimit: 'limit=100, remaining=96, reset=58' },
    }),
    ...overrides,
  }
}

function makeDraft8Input(overrides: Partial<XffRateLimitBypassInput> = {}): XffRateLimitBypassInput {
  return {
    baseline: [
      makeExchange({ hostWitness: witness('d8-b1'), ts: NOW_MS, responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=99;t=60' } }),
      makeExchange({ hostWitness: witness('d8-b2'), ts: NOW_MS + 500, responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=98;t=60' } }),
      makeExchange({ hostWitness: witness('d8-b3'), ts: NOW_MS + 1000, responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=97;t=59' } }),
    ],
    spoofed: makeExchange({
      hostWitness: witness('d8-s1'),
      ts: NOW_MS + 1500,
      requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.88' },
      responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=99;t=60' },
    }),
    spoofedFollowUp: makeExchange({
      hostWitness: witness('d8-s2'),
      ts: NOW_MS + 2000,
      requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.88' },
      responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=98;t=60' },
    }),
    postSpoofControl: makeExchange({
      hostWitness: witness('d8-c1'),
      ts: NOW_MS + 2500,
      responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=96;t=58' },
    }),
    ...overrides,
  }
}

describe('IETF draft-7/8 RateLimit & x-kovo-trace-id (@kernel)', () => {
  it('TP (draft-7): confirms standalone RateLimit dictionary and RateLimit + RateLimit-Policy pair', () => {
    const standalone = evaluateXffRateLimitBypass(makeDraft7Input())
    assert.equal(standalone.confirmed, true)
    assert.equal(standalone.rejectedBy, null)
    assert.equal(standalone.evidence.step, 1)
    assert.equal(standalone.evidence.limitPolicy, '100')

    const withPolicy = evaluateXffRateLimitBypass({
      baseline: [
        makeExchange({ hostWitness: witness('d7p-b1'), ts: NOW_MS, responseHeaders: { 'RateLimit-Policy': '100;w=60', RateLimit: 'remaining=99, limit=100, reset=60' } }),
        makeExchange({ hostWitness: witness('d7p-b2'), ts: NOW_MS + 500, responseHeaders: { 'RateLimit-Policy': '100;w=60', RateLimit: 'limit=100;w=60, remaining=98, reset=60' } }),
        makeExchange({ hostWitness: witness('d7p-b3'), ts: NOW_MS + 1000, responseHeaders: { 'RateLimit-Policy': '100;w=60', RateLimit: 'limit = 100, remaining = 97, reset = 59' } }),
      ],
      spoofed: makeExchange({
        hostWitness: witness('d7p-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { 'RateLimit-Policy': '100;w=60', RateLimit: 'limit=100, remaining=99, reset=60' },
      }),
      spoofedFollowUp: makeExchange({
        hostWitness: witness('d7p-s2'),
        ts: NOW_MS + 2000,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { 'RateLimit-Policy': '100;w=60', RateLimit: 'limit=100, remaining=98, reset=60' },
      }),
      postSpoofControl: makeExchange({
        hostWitness: witness('d7p-c1'),
        ts: NOW_MS + 2500,
        responseHeaders: { 'RateLimit-Policy': '100;w=60', RateLimit: 'limit=100, remaining=96, reset=58' },
      }),
    })
    assert.equal(withPolicy.confirmed, true)
    assert.equal(withPolicy.rejectedBy, null)
    assert.equal(withPolicy.evidence.limitPolicy, '100;w=60')
  })

  it('TP (draft-8): confirms named policy RateLimit + RateLimit-Policy with extension params and 429 depletion', () => {
    const res = evaluateXffRateLimitBypass(makeDraft8Input())
    assert.equal(res.confirmed, true)
    assert.equal(res.rejectedBy, null)
    assert.equal(res.evidence.step, 1)

    const depleted = evaluateXffRateLimitBypass({
      baseline: [
        makeExchange({ hostWitness: witness('d8d-b1'), ts: NOW_MS, responseHeaders: { 'RateLimit-Policy': '"api-login"; q=3; w=60', RateLimit: '"api-login"; r=2; t=60; pk=:YWJj:' } }),
        makeExchange({ hostWitness: witness('d8d-b2'), ts: NOW_MS + 500, responseHeaders: { 'RateLimit-Policy': '"api-login"; q=3; w=60', RateLimit: '"api-login"; r=1; t=60; pk=:YWJj:' } }),
        makeExchange({ hostWitness: witness('d8d-b3'), ts: NOW_MS + 1000, status: 429, responseHeaders: { 'RateLimit-Policy': '"api-login"; q=3; w=60', RateLimit: '"api-login"; r=0; t=59' } }),
      ],
      spoofed: makeExchange({
        hostWitness: witness('d8d-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '2001:db8::55' },
        responseHeaders: { 'RateLimit-Policy': '"api-login"; q=3; w=60', RateLimit: '"api-login"; r=2; t=60' },
      }),
      spoofedFollowUp: makeExchange({
        hostWitness: witness('d8d-s2'),
        ts: NOW_MS + 2000,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '2001:0db8::55' },
        responseHeaders: { 'RateLimit-Policy': '"api-login"; q=3; w=60', RateLimit: '"api-login"; r=1; t=60' },
      }),
      postSpoofControl: makeExchange({
        hostWitness: witness('d8d-c1'),
        ts: NOW_MS + 2500,
        status: 429,
        responseHeaders: { 'RateLimit-Policy': '"api-login"; q=3; w=60', RateLimit: '"api-login"; r=0; t=58' },
      }),
    })
    assert.equal(depleted.confirmed, true)
    assert.equal(depleted.rejectedBy, null)
  })

  it('TP (x-kovo-trace-id): admits all-distinct or all-identical x-kovo-trace-id case-insensitively while still catching real header asymmetry', () => {
    const withTraces = evaluateXffRateLimitBypass({
      baseline: [
        makeExchange({ hostWitness: witness('tr-b1'), ts: NOW_MS, requestHeaders: { 'content-type': 'application/json', 'X-Kovo-Trace-Id': 'trace-001' }, responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' } }),
        makeExchange({ hostWitness: witness('tr-b2'), ts: NOW_MS + 500, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-002' }, responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' } }),
        makeExchange({ hostWitness: witness('tr-b3'), ts: NOW_MS + 1000, requestHeaders: { 'content-type': 'application/json', 'X-KOVO-TRACE-ID': 'trace-003' }, responseHeaders: { RateLimit: 'limit=100, remaining=97, reset=59' } }),
      ],
      spoofed: makeExchange({
        hostWitness: witness('tr-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-004', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' },
      }),
      spoofedFollowUp: makeExchange({
        hostWitness: witness('tr-s2'),
        ts: NOW_MS + 2000,
        requestHeaders: { 'content-type': 'application/json', 'X-Kovo-Trace-Id': 'trace-005', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' },
      }),
      postSpoofControl: makeExchange({
        hostWitness: witness('tr-c1'),
        ts: NOW_MS + 2500,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-006' },
        responseHeaders: { RateLimit: 'limit=100, remaining=96, reset=58' },
      }),
    })
    assert.equal(withTraces.confirmed, true)
    assert.equal(withTraces.rejectedBy, null)

    const allIdenticalTrace = evaluateXffRateLimitBypass({
      baseline: [
        makeExchange({ hostWitness: witness('tri-b1'), ts: NOW_MS, requestHeaders: { 'content-type': 'application/json', 'X-Kovo-Trace-Id': 'same-trace' }, responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' } }),
        makeExchange({ hostWitness: witness('tri-b2'), ts: NOW_MS + 500, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'same-trace' }, responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' } }),
        makeExchange({ hostWitness: witness('tri-b3'), ts: NOW_MS + 1000, requestHeaders: { 'content-type': 'application/json', 'X-KOVO-TRACE-ID': 'same-trace' }, responseHeaders: { RateLimit: 'limit=100, remaining=97, reset=59' } }),
      ],
      spoofed: makeExchange({
        hostWitness: witness('tri-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'same-trace', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' },
      }),
      spoofedFollowUp: makeExchange({
        hostWitness: witness('tri-s2'),
        ts: NOW_MS + 2000,
        requestHeaders: { 'content-type': 'application/json', 'X-Kovo-Trace-Id': 'same-trace', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' },
      }),
      postSpoofControl: makeExchange({
        hostWitness: witness('tri-c1'),
        ts: NOW_MS + 2500,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'same-trace' },
        responseHeaders: { RateLimit: 'limit=100, remaining=96, reset=58' },
      }),
    })
    assert.equal(allIdenticalTrace.confirmed, true)
    assert.equal(allIdenticalTrace.rejectedBy, null)

    const withAltIpAndTrace = evaluateXffRateLimitBypass(makeDraft7Input({
      baseline: [
        makeExchange({ hostWitness: witness('trf-b1'), ts: NOW_MS, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-a' }, responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' } }),
        makeExchange({ hostWitness: witness('trf-b2'), ts: NOW_MS + 500, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-b' }, responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' } }),
        makeExchange({ hostWitness: witness('trf-b3'), ts: NOW_MS + 1000, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-c' }, responseHeaders: { RateLimit: 'limit=100, remaining=97, reset=59' } }),
      ],
      spoofed: makeExchange({
        hostWitness: witness('trf-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-d', 'X-Real-IP': '198.51.100.42', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' },
      }),
      spoofedFollowUp: makeExchange({
        hostWitness: witness('trf-s2'),
        ts: NOW_MS + 2000,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-e', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' },
      }),
      postSpoofControl: makeExchange({
        hostWitness: witness('trf-c1'),
        ts: NOW_MS + 2500,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-f' },
        responseHeaders: { RateLimit: 'limit=100, remaining=96, reset=58' },
      }),
    }))
    assert.equal(withAltIpAndTrace.confirmed, false)
    assert.equal(withAltIpAndTrace.rejectedBy, 'xff_alt_ip_header_asymmetry')
    assert.equal(withAltIpAndTrace.evidence.header, 'x-real-ip')
  })

  it('FP (x-kovo-trace-id partition guards): rejects A/B split, presence mismatch, partial reuse, and duplicate case-variant trace headers with xff_trace_id_partition', () => {
    // (a) A/B split: baseline+control=trace-A, spoofed+followUp=trace-B
    const abSplit = evaluateXffRateLimitBypass({
      baseline: [
        makeExchange({ hostWitness: witness('ab-b1'), ts: NOW_MS, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-A' }, responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' } }),
        makeExchange({ hostWitness: witness('ab-b2'), ts: NOW_MS + 500, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-A' }, responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' } }),
        makeExchange({ hostWitness: witness('ab-b3'), ts: NOW_MS + 1000, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-A' }, responseHeaders: { RateLimit: 'limit=100, remaining=97, reset=59' } }),
      ],
      spoofed: makeExchange({
        hostWitness: witness('ab-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-B', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' },
      }),
      spoofedFollowUp: makeExchange({
        hostWitness: witness('ab-s2'),
        ts: NOW_MS + 2000,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-B', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' },
      }),
      postSpoofControl: makeExchange({
        hostWitness: witness('ab-c1'),
        ts: NOW_MS + 2500,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-A' },
        responseHeaders: { RateLimit: 'limit=100, remaining=96, reset=58' },
      }),
    })
    assert.equal(abSplit.confirmed, false)
    assert.equal(abSplit.rejectedBy, 'xff_trace_id_partition')

    // (b) Presence mismatch: baseline+control present, spoofed+followUp absent
    const presenceMismatch = evaluateXffRateLimitBypass({
      baseline: [
        makeExchange({ hostWitness: witness('pm-b1'), ts: NOW_MS, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-001' }, responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' } }),
        makeExchange({ hostWitness: witness('pm-b2'), ts: NOW_MS + 500, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-002' }, responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' } }),
        makeExchange({ hostWitness: witness('pm-b3'), ts: NOW_MS + 1000, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-003' }, responseHeaders: { RateLimit: 'limit=100, remaining=97, reset=59' } }),
      ],
      spoofed: makeExchange({
        hostWitness: witness('pm-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' },
      }),
      spoofedFollowUp: makeExchange({
        hostWitness: witness('pm-s2'),
        ts: NOW_MS + 2000,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' },
      }),
      postSpoofControl: makeExchange({
        hostWitness: witness('pm-c1'),
        ts: NOW_MS + 2500,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-004' },
        responseHeaders: { RateLimit: 'limit=100, remaining=96, reset=58' },
      }),
    })
    assert.equal(presenceMismatch.confirmed, false)
    assert.equal(presenceMismatch.rejectedBy, 'xff_trace_id_partition')

    // (c) Partial reuse: distinct baseline, but spoofed & followUp share one trace ID
    const partialReuse = evaluateXffRateLimitBypass({
      baseline: [
        makeExchange({ hostWitness: witness('pr-b1'), ts: NOW_MS, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-001' }, responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' } }),
        makeExchange({ hostWitness: witness('pr-b2'), ts: NOW_MS + 500, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-002' }, responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' } }),
        makeExchange({ hostWitness: witness('pr-b3'), ts: NOW_MS + 1000, requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-003' }, responseHeaders: { RateLimit: 'limit=100, remaining=97, reset=59' } }),
      ],
      spoofed: makeExchange({
        hostWitness: witness('pr-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-dup', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' },
      }),
      spoofedFollowUp: makeExchange({
        hostWitness: witness('pr-s2'),
        ts: NOW_MS + 2000,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-dup', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=98, reset=60' },
      }),
      postSpoofControl: makeExchange({
        hostWitness: witness('pr-c1'),
        ts: NOW_MS + 2500,
        requestHeaders: { 'content-type': 'application/json', 'x-kovo-trace-id': 'trace-006' },
        responseHeaders: { RateLimit: 'limit=100, remaining=96, reset=58' },
      }),
    })
    assert.equal(partialReuse.confirmed, false)
    assert.equal(partialReuse.rejectedBy, 'xff_trace_id_partition')

    // (d) Duplicate case-variant x-kovo-trace-id headers on a single exchange
    const dupCaseTrace = evaluateXffRateLimitBypass(makeDraft7Input({
      spoofed: makeExchange({
        hostWitness: witness('dc-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'X-Kovo-Trace-Id': 'trace-a', 'x-kovo-trace-id': 'trace-b', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60' },
      }),
    }))
    assert.equal(dupCaseTrace.confirmed, false)
    assert.equal(dupCaseTrace.rejectedBy, 'xff_trace_id_partition')
  })

  it('FP (non-resetting & rollover guards): rejects draft-7/8 non-resetting spoofed buckets and window rollovers including quoted-param decoys', () => {
    const nonResetD7 = evaluateXffRateLimitBypass(makeDraft7Input({
      spoofed: makeExchange({
        hostWitness: witness('nr7-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=96, reset=58' },
      }),
      spoofedFollowUp: makeExchange({
        hostWitness: witness('nr7-s2'),
        ts: NOW_MS + 2000,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=95, reset=58' },
      }),
    }))
    assert.equal(nonResetD7.confirmed, false)
    assert.equal(nonResetD7.rejectedBy, 'xff_quota_not_reset_to_fresh_bucket')

    const nonResetD8 = evaluateXffRateLimitBypass(makeDraft8Input({
      spoofed: makeExchange({
        hostWitness: witness('nr8-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.88' },
        responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=96;t=58' },
      }),
      spoofedFollowUp: makeExchange({
        hostWitness: witness('nr8-s2'),
        ts: NOW_MS + 2000,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.88' },
        responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=60', RateLimit: '"default";r=95;t=58' },
      }),
    }))
    assert.equal(nonResetD8.confirmed, false)
    assert.equal(nonResetD8.rejectedBy, 'xff_quota_not_reset_to_fresh_bucket')

    // Quoted policy name containing fake "t=60" must not mask real t=1 rollover!
    const quotedResetDecoy = evaluateXffRateLimitBypass({
      baseline: [
        makeExchange({ hostWitness: witness('qd-b1'), ts: NOW_MS, responseHeaders: { 'RateLimit-Policy': '"t=60";q=100;w=60', RateLimit: '"t=60";r=99;t=1' } }),
        makeExchange({ hostWitness: witness('qd-b2'), ts: NOW_MS + 500, responseHeaders: { 'RateLimit-Policy': '"t=60";q=100;w=60', RateLimit: '"t=60";r=98;t=1' } }),
        makeExchange({ hostWitness: witness('qd-b3'), ts: NOW_MS + 1000, responseHeaders: { 'RateLimit-Policy': '"t=60";q=100;w=60', RateLimit: '"t=60";r=97;t=1' } }),
      ],
      spoofed: makeExchange({
        hostWitness: witness('qd-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.88' },
        responseHeaders: { 'RateLimit-Policy': '"t=60";q=100;w=60', RateLimit: '"t=60";r=99;t=60' },
      }),
      spoofedFollowUp: makeExchange({
        hostWitness: witness('qd-s2'),
        ts: NOW_MS + 2000,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.88' },
        responseHeaders: { 'RateLimit-Policy': '"t=60";q=100;w=60', RateLimit: '"t=60";r=98;t=60' },
      }),
      postSpoofControl: makeExchange({
        hostWitness: witness('qd-c1'),
        ts: NOW_MS + 2500,
        responseHeaders: { 'RateLimit-Policy': '"t=60";q=100;w=60', RateLimit: '"t=60";r=96;t=59' },
      }),
    })
    assert.equal(quotedResetDecoy.confirmed, false)
    assert.equal(quotedResetDecoy.rejectedBy, 'xff_ratelimit_window_rolled_over')
  })

  it('FP (malformed & conflicting header fail-closed guards): rejects malformed, duplicate, multi-policy, oversized, and conflicting headers', () => {
    const malformedHeaders: ReadonlyArray<Record<string, string>> = [
      { RateLimit: 'limit=100, remaining=abc, reset=60' },
      { RateLimit: 'limit=100, remaining=-1, reset=60' },
      { RateLimit: 'limit=100, remaining=99.5, reset=60' },
      { RateLimit: 'limit=abc, remaining=99, reset=60' },
      { RateLimit: 'limit=100, remaining=99, reset=abc' },
      { RateLimit: 'limit=100, remaining=99, remaining=10, reset=60' },
      { RateLimit: 'limit=100, remaining=99, r=99, reset=60' },
      { RateLimit: 'limit=100, comment="x"; remaining=99, reset=60' },
      { RateLimit: '"default;r=99;t=60', 'RateLimit-Policy': '"default";q=100;w=60' },
      { RateLimit: '"default";r=99;t=60, "burst";r=5;t=10', 'RateLimit-Policy': '"default";q=100;w=60' },
      { RateLimit: '"default";r=99;t=60', 'RateLimit-Policy': '"default";q=100;w=60, "burst";q=5;w=10' },
      { RateLimit: '"default";r=99;t=60', 'RateLimit-Policy': '"other";q=100;w=60' },
      { RateLimit: '"default";r=99;t=60' }, // missing quota/policy
      { RateLimit: 'limit=100, remaining=99, reset=60', 'RateLimit-Policy': '50;w=60' },
      { RateLimit: 'limit=100, remaining=99, reset=60', 'X-RateLimit-Limit': '50' },
      { RateLimit: `limit=100, remaining=99, reset=60, pad="${'a'.repeat(1100)}"` },
      { RateLimit: 'limit=100, remaining=99\r\n, reset=60' },
      { RateLimit: '"default";r=99;t=60', 'RateLimit-Policy': '"default";q=abc;w=60' },
      { RateLimit: '"default";r=99;t=60', 'RateLimit-Policy': '"default";w=60' },
      { RateLimit: 'limit=100, remaining=99, reset=60', ratelimit: 'limit=100, remaining=10, reset=1' },
    ]
    for (let i = 0; i < malformedHeaders.length; i += 1) {
      const res = evaluateXffRateLimitBypass(makeDraft7Input({
        spoofed: makeExchange({
          hostWitness: witness(`mf-${i}`),
          ts: NOW_MS + 1500,
          requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' },
          responseHeaders: malformedHeaders[i]!,
        }),
      }))
      assert.equal(res.confirmed, false, `Expected malformed header case #${i} to fail closed: ${JSON.stringify(malformedHeaders[i])}`)
    }

    // Conflicting structured RateLimit remaining vs X-RateLimit-Remaining
    const conflictRem = evaluateXffRateLimitBypass(makeDraft7Input({
      spoofed: makeExchange({
        hostWitness: witness('cf-rem'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' },
        responseHeaders: { RateLimit: 'limit=100, remaining=99, reset=60', 'X-RateLimit-Remaining': '50' },
      }),
    }))
    assert.equal(conflictRem.confirmed, false)
    assert.equal(conflictRem.rejectedBy, 'xff_missing_or_invalid_spoofed_remaining')

    // Policy name or window drift mid-sequence must fail closed with xff_limit_policy_mismatch
    const windowDrift = evaluateXffRateLimitBypass(makeDraft8Input({
      spoofed: makeExchange({
        hostWitness: witness('wd-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.88' },
        responseHeaders: { 'RateLimit-Policy': '"default";q=100;w=3600', RateLimit: '"default";r=99;t=3600' },
      }),
    }))
    assert.equal(windowDrift.confirmed, false)
    assert.equal(windowDrift.rejectedBy, 'xff_limit_policy_mismatch')

    const policyNameDrift = evaluateXffRateLimitBypass(makeDraft8Input({
      spoofed: makeExchange({
        hostWitness: witness('pd-s1'),
        ts: NOW_MS + 1500,
        requestHeaders: { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.88' },
        responseHeaders: { 'RateLimit-Policy': '"anon-tier";q=100;w=60', RateLimit: '"anon-tier";r=99;t=60' },
      }),
    }))
    assert.equal(policyNameDrift.confirmed, false)
    assert.equal(policyNameDrift.rejectedBy, 'xff_limit_policy_mismatch')
  })
})

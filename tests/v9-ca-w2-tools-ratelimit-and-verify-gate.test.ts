/**
 * Behavioral guards for HTTP rate-limit header visibility, cache-key isolation,
 * GET deduplication exemptions, lead classification, and non-2xx verify_chain gating.
 *
 * Benign synthetic fixtures only; zero external network calls.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { CodeAuditHypothesis } from '../src/server/v9/asset-triage.ts'
import { runOption7V9Engine } from '../src/server/v9/index.ts'
import {
  callerProbeVariantCredentialTag,
  checkVerifyChainTerminalStatus,
  extractRateLimitResponseHeaders,
  hasCorroboratedModernSaasLead,
} from '../src/server/v9/probing-helpers.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'

const ORIGIN_A = 'http://127.0.0.1:43201'
const ORIGIN_B = 'http://127.0.0.1:43202'

const ANON: GridPrincipal = {
  id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false,
}

const makeRoute = (origin: string, method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate,
  authSchemes: [], isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method), isAuthInfra: false, authoritative: true,
})

async function withLocalLab<T>(fn: () => Promise<T>): Promise<T> {
  const prev = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  try { return await fn() } finally {
    if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prev
  }
}

describe('1: RateLimit and Retry-After header visibility in http_send', () => {
  test('extractRateLimitResponseHeaders filters only allowlisted headers with lowercase keys', () => {
    const res = extractRateLimitResponseHeaders({
      'RateLimit': 'limit=5, remaining=4, reset=60',
      'RateLimit-Limit': '5',
      'RateLimit-Remaining': '4',
      'RateLimit-Reset': '60',
      'RateLimit-Policy': '5;w=60',
      'X-RateLimit-Limit': '5',
      'X-RateLimit-Remaining': '4',
      'X-RateLimit-Reset': '1700000060',
      'Retry-After': '30',
      'Set-Cookie': 'sid=secret',
      'Content-Type': 'application/json',
    })
    assert.deepEqual(res, {
      'ratelimit': 'limit=5, remaining=4, reset=60',
      'ratelimit-limit': '5',
      'ratelimit-remaining': '4',
      'ratelimit-reset': '60',
      'ratelimit-policy': '5;w=60',
      'x-ratelimit-limit': '5',
      'x-ratelimit-remaining': '4',
      'x-ratelimit-reset': '1700000060',
      'retry-after': '30',
    })
    assert.equal(extractRateLimitResponseHeaders({ 'Content-Type': 'application/json' }), undefined)
  })

  test('http_send includes rateLimitHeaders in tool summary for draft-7, X-RateLimit-*, and Retry-After', async () => {
    const outputs: Array<{ status?: number; rateLimitHeaders?: Record<string, string> }> = []
    await withLocalLab(() => runOption7V9Engine({
      runId: 'run_rl_headers_vis',
      allowedOrigins: [ORIGIN_A],
      routes: [makeRoute(ORIGIN_A, 'GET', '/api/quota')],
      principals: [ANON],
      maxTurnsPerBranch: 4,
      assetConcurrency: 1,
      transport: async req => {
        if (req.path.includes('step=1')) {
          const headers: Record<string, string> = { 'RateLimit': 'limit=2, remaining=1, reset=60', 'X-RateLimit-Remaining': '1', 'X-Other': 'ignored' }
          return { status: 200, exchangeId: 'w_1', bodyText: '{"ok":true}', headers }
        }
        const headers: Record<string, string> = { 'Retry-After': '45', 'RateLimit-Remaining': '0' }
        return { status: 429, exchangeId: 'w_2', bodyText: '{"error":"throttled"}', headers }
      },
      verifier: async () => ({ verified: false, reason: 'unused' }),
      turnDriver: async req => {
        const last = req.messages[req.messages.length - 1]
        if (last?.role === 'tool') outputs.push(JSON.parse(last.content))
        if (req.turn === 1) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'GET', path: '/api/quota?step=1' }]
        if (req.turn === 2) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'GET', path: '/api/quota?step=2' }]
        return [{ tool: 'complete', summary: 'done' }]
      },
    }))
    assert.equal(outputs.length, 2)
    assert.deepEqual(outputs[0]?.rateLimitHeaders, {
      'ratelimit': 'limit=2, remaining=1, reset=60',
      'x-ratelimit-remaining': '1',
    })
    assert.deepEqual(outputs[1]?.rateLimitHeaders, {
      'retry-after': '45',
      'ratelimit-remaining': '0',
    })
  })
})

describe('2: negativeCache credential key isolation for X-Forwarded-For and signature headers', () => {
  test('callerProbeVariantCredentialTag normalizes X-Forwarded-For and hashes signature headers without echoing raw values', () => {
    const a = callerProbeVariantCredentialTag({ 'X-Forwarded-For': ' 203.0.113.10 , 198.51.100.1 ' })
    const b = callerProbeVariantCredentialTag({ 'x-forwarded-for': '203.0.113.10,198.51.100.1' })
    const c = callerProbeVariantCredentialTag({ 'X-Forwarded-For': '203.0.113.11' })
    assert.equal(a, b)
    assert.notEqual(a, c)
    assert.ok(a.includes('+xff:203.0.113.10,198.51.100.1'))

    const sig1 = callerProbeVariantCredentialTag({ 'Stripe-Signature': 't=1,v1=sample_value_one' })
    const sig2 = callerProbeVariantCredentialTag({ 'Stripe-Signature': 't=1,v1=sample_value_two' })
    const hub1 = callerProbeVariantCredentialTag({ 'X-Hub-Signature-256': 'sha256=abc111' })
    assert.notEqual(sig1, sig2)
    assert.notEqual(sig1, hub1)
    assert.equal(sig1.includes('sample_value_one'), false, 'raw signature must never appear in credentialKey')
    assert.ok(sig1.startsWith('+sig:stripe-signature:'))
    assert.ok(hub1.startsWith('+sig:x-hub-signature-256:'))
    assert.equal(callerProbeVariantCredentialTag({ 'Accept': 'application/json' }), '')
  })

  test('distinct X-Forwarded-For and webhook signature probes bypass negativeCache after a 401', async () => {
    let wireCount = 0
    const outputs: Array<{ wireSent?: boolean; negativeCacheHit?: boolean; status?: number }> = []
    await withLocalLab(() => runOption7V9Engine({
      runId: 'run_neg_cache_xff_sig',
      allowedOrigins: [ORIGIN_A],
      routes: [makeRoute(ORIGIN_A, 'POST', '/api/hook')],
      principals: [ANON],
      maxTurnsPerBranch: 8,
      assetConcurrency: 1,
      transport: async () => {
        wireCount += 1
        return { status: 401, exchangeId: `w_${wireCount}`, bodyText: '{"error":"unauthorized"}' }
      },
      verifier: async () => ({ verified: false, reason: 'unused' }),
      turnDriver: async req => {
        const last = req.messages[req.messages.length - 1]
        if (last?.role === 'tool') outputs.push(JSON.parse(last.content))
        if (req.turn === 1) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/hook', body: '{}' }]
        if (req.turn === 2) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/hook', headers: { 'X-Forwarded-For': '203.0.113.10' }, body: '{}' }]
        if (req.turn === 3) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/hook', headers: { 'X-Forwarded-For': '203.0.113.11' }, body: '{}' }]
        if (req.turn === 4) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/hook', headers: { 'Stripe-Signature': 't=1,v1=aaa' }, body: '{}' }]
        if (req.turn === 5) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/hook', headers: { 'X-Hub-Signature-256': 'sha256=bbb' }, body: '{}' }]
        if (req.turn === 6) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/hook', headers: { 'Stripe-Signature': 't=1,v1=aaa' }, body: '{}' }]
        return [{ tool: 'complete', summary: 'done' }]
      },
    }))
    assert.equal(wireCount, 5, 'first 5 distinct probes must reach the wire; only exact duplicate 6th hits negativeCache')
    assert.equal(outputs.slice(0, 5).every(o => o.wireSent === true), true)
    assert.equal(outputs[5]?.negativeCacheHit, true)
    assert.equal(outputs[5]?.wireSent, false)
  })

  test('rate-limited 401 route never gets blocked by negativeCache on repeated baseline or same-XFF probes', async () => {
    let wireCount = 0
    await withLocalLab(() => runOption7V9Engine({
      runId: 'run_neg_cache_rl_401',
      allowedOrigins: [ORIGIN_A],
      routes: [makeRoute(ORIGIN_A, 'POST', '/api/login')],
      principals: [ANON],
      maxTurnsPerBranch: 6,
      assetConcurrency: 1,
      transport: async () => {
        wireCount += 1
        return {
          status: 401, exchangeId: `w_${wireCount}`, bodyText: '{"error":"bad_creds"}',
          headers: { 'RateLimit': `limit=5, remaining=${Math.max(0, 5 - wireCount)}, reset=60` },
        }
      },
      verifier: async () => ({ verified: false, reason: 'unused' }),
      turnDriver: async req => {
        if (req.turn <= 3) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/login', body: '{}' }]
        if (req.turn <= 5) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/login', headers: { 'X-Forwarded-For': '203.0.113.50' }, body: '{}' }]
        return [{ tool: 'complete', summary: 'done' }]
      },
    }))
    assert.equal(wireCount, 5, 'all 5 rate-limited 401 probes (including repeats) must reach the wire')
  })
})

describe('3: GET dedup skips when RateLimit headers, X-Forwarded-For, or origin XFF lead is present', () => {
  test('repeated GETs reach the wire with draft-7 RateLimit header, with X-Forwarded-For, or on origin with XFF lead', async () => {
    let wireDraft7 = 0
    await withLocalLab(() => runOption7V9Engine({
      runId: 'run_get_dedup_draft7',
      allowedOrigins: [ORIGIN_A],
      routes: [makeRoute(ORIGIN_A, 'GET', '/api/items')],
      principals: [ANON],
      maxTurnsPerBranch: 5,
      assetConcurrency: 1,
      transport: async () => {
        wireDraft7 += 1
        return { status: 200, exchangeId: `d7_${wireDraft7}`, bodyText: '{"ok":true}', headers: { 'RateLimit': 'limit=5, remaining=4, reset=60' } }
      },
      verifier: async () => ({ verified: false, reason: 'unused' }),
      turnDriver: async req => req.turn <= 3
        ? [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'GET', path: '/api/items' }]
        : [{ tool: 'complete', summary: 'done' }],
    }))
    assert.equal(wireDraft7, 3, 'draft-7 RateLimit header must prevent GET dedup across all 3 baseline probes')

    let wireXffHdr = 0
    await withLocalLab(() => runOption7V9Engine({
      runId: 'run_get_dedup_xff_hdr',
      allowedOrigins: [ORIGIN_A],
      routes: [makeRoute(ORIGIN_A, 'GET', '/api/plain')],
      principals: [ANON],
      maxTurnsPerBranch: 5,
      assetConcurrency: 1,
      transport: async () => {
        wireXffHdr += 1
        return { status: 200, exchangeId: `xh_${wireXffHdr}`, bodyText: '{"ok":true}' }
      },
      verifier: async () => ({ verified: false, reason: 'unused' }),
      turnDriver: async req => req.turn <= 3
        ? [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'GET', path: '/api/plain', headers: { 'X-Forwarded-For': '203.0.113.20' } }]
        : [{ tool: 'complete', summary: 'done' }],
    }))
    assert.equal(wireXffHdr, 3, 'explicit X-Forwarded-For header must prevent GET dedup even without response RateLimit headers')

    let wireXffLead = 0
    const xffLead = {
      id: 'h_xff', origin: ORIGIN_A, method: 'GET', pathTemplate: '/api/burst',
      summary: 'Trust proxy rate-limit key uses X-Forwarded-For',
      anomalyKind: 'trust_proxy_rate_limit_bypass',
    } as unknown as CodeAuditHypothesis
    await withLocalLab(() => runOption7V9Engine({
      runId: 'run_get_dedup_xff_lead',
      allowedOrigins: [ORIGIN_A],
      routes: [makeRoute(ORIGIN_A, 'GET', '/api/burst')],
      principals: [ANON],
      codeAuditHypotheses: [xffLead],
      maxTurnsPerBranch: 5,
      assetConcurrency: 1,
      transport: async () => {
        wireXffLead += 1
        return { status: 200, exchangeId: `xl_${wireXffLead}`, bodyText: '{"ok":true}' }
      },
      verifier: async () => ({ verified: false, reason: 'unused' }),
      turnDriver: async req => req.turn <= 3
        ? [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'GET', path: '/api/burst' }]
        : [{ tool: 'complete', summary: 'done' }],
    }))
    assert.equal(wireXffLead, 3, 'active card with XFF rate-limit lead on origin must skip GET dedup for burst baselines')

    let wirePlain = 0
    await withLocalLab(() => runOption7V9Engine({
      runId: 'run_get_dedup_plain_preserved',
      allowedOrigins: [ORIGIN_A],
      routes: [makeRoute(ORIGIN_A, 'GET', '/api/static')],
      principals: [ANON],
      maxTurnsPerBranch: 4,
      assetConcurrency: 1,
      transport: async () => {
        wirePlain += 1
        return { status: 200, exchangeId: `pl_${wirePlain}`, bodyText: '{"ok":true}' }
      },
      verifier: async () => ({ verified: false, reason: 'unused' }),
      turnDriver: async req => req.turn <= 2
        ? [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'GET', path: '/api/static' }]
        : [{ tool: 'complete', summary: 'done' }],
    }))
    assert.equal(wirePlain, 1, 'ordinary passive GET without RateLimit headers, XFF header, or XFF lead still deduplicates')
  })
})

describe('4: hasCorroboratedModernSaasLead XFF classification accuracy', () => {
  test('does not classify missing_rate_limit_vs_siblings as xff_ratelimit_bypass, and matches explicit and LLM-authored XFF leads', () => {
    assert.equal(
      hasCorroboratedModernSaasLead({ origin: ORIGIN_A, anomalyKind: 'missing_rate_limit_vs_siblings', summary: 'Route has no rate limit compared to sibling endpoints' }),
      null,
      'missing_rate_limit_vs_siblings must NOT be classified as xff_ratelimit_bypass',
    )
    assert.equal(
      hasCorroboratedModernSaasLead({ origin: ORIGIN_A, sinkKind: 'rate_limit', anomalyKind: 'missing_rate_limit_vs_siblings' }),
      null,
      'missing_rate_limit_vs_siblings exclusion must hold even if sinkKind mentions rate_limit',
    )
    assert.equal(
      hasCorroboratedModernSaasLead({ origin: ORIGIN_A, summary: 'Missing rate limit on login route' }),
      null,
      'plain missing rate limit prose without XFF/trust-proxy cue must return null',
    )
    assert.equal(
      hasCorroboratedModernSaasLead({ origin: ORIGIN_A, summary: 'Trust proxy misconfiguration alters access log IP' }),
      null,
      'trust proxy prose without rate-limit cue must return null',
    )
    assert.equal(
      hasCorroboratedModernSaasLead({ origin: ORIGIN_A, anomalyKind: 'trust_proxy_rate_limit_bypass' }),
      'xff_ratelimit_bypass',
    )
    assert.equal(
      hasCorroboratedModernSaasLead({ origin: ORIGIN_A, verificationHint: { requiredHeaders: ['X-Forwarded-For'] } }),
      'xff_ratelimit_bypass',
    )
    assert.equal(
      hasCorroboratedModernSaasLead({
        origin: ORIGIN_A,
        title: 'IP rate-limit reset via X-Forwarded-For header',
        detail: 'Middleware reads req.ip with trust proxy enabled so rotating forwarded IP resets the 429 bucket.',
      }),
      'xff_ratelimit_bypass',
    )
    assert.equal(
      hasCorroboratedModernSaasLead({
        origin: ORIGIN_B,
        summary: 'Rate limiter trust proxy issue',
        evidence: 'app.set("trust proxy", true) combined with express-rate-limit default keyGenerator',
      }),
      'xff_ratelimit_bypass',
    )
  })
})

describe('5: executeVerifyChain fast-rejects non-2xx terminal exchanges before compiling or invoking verifier', () => {
  test('checkVerifyChainTerminalStatus rejects 4xx/5xx terminals and suggests latest same-route 2xx sibling when present', () => {
    const exchanges = [
      { exchangeId: 'ex_1', origin: ORIGIN_A, method: 'POST', path: '/api/webhook', status: 401 },
      { exchangeId: 'ex_2', origin: ORIGIN_A, method: 'POST', path: '/api/webhook', status: 400 },
      { exchangeId: 'ex_3', origin: ORIGIN_A, method: 'POST', path: '/api/webhook', status: 200 },
      { exchangeId: 'ex_4', origin: ORIGIN_A, method: 'POST', path: '/api/other', status: 500 },
    ]
    const r401 = checkVerifyChainTerminalStatus(exchanges, 'ex_1')
    assert.ok(r401 !== null)
    assert.equal(r401.status, 401)
    assert.equal(r401.sibling2xxExchangeId, 'ex_3')
    assert.ok(r401.hint.includes('ex_3'))

    const r500 = checkVerifyChainTerminalStatus(exchanges, 'ex_4')
    assert.ok(r500 !== null)
    assert.equal(r500.status, 500)
    assert.equal(r500.sibling2xxExchangeId, undefined)
    assert.ok(r500.hint.includes('hmac_sign'))

    assert.equal(checkVerifyChainTerminalStatus(exchanges, 'ex_3'), null, '2xx terminal must pass gate')
    assert.equal(checkVerifyChainTerminalStatus(exchanges, undefined), null, 'omitted terminalExchangeId passes to compiler')
  })

  test('live verify_chain rejects 400 and 401 cited terminal exchanges with TERMINAL_NOT_SUCCEEDING and zero verifier calls', async () => {
    let verifierCalls = 0
    const verifyResults: Array<{ ok?: boolean; errorCode?: string; compiled?: boolean; verified?: boolean; status?: number }> = []
    let ex400 = ''
    let ex401 = ''
    await withLocalLab(() => runOption7V9Engine({
      runId: 'run_verify_gate_non2xx',
      allowedOrigins: [ORIGIN_A],
      routes: [makeRoute(ORIGIN_A, 'POST', '/api/webhook/events'), makeRoute(ORIGIN_A, 'POST', '/api/webhook/retry')],
      principals: [ANON],
      maxAssets: 1,
      maxTurnsPerBranch: 8,
      assetConcurrency: 1,
      transport: async req => {
        if (req.path === '/api/webhook/events') return { status: 401, exchangeId: 'w_401', bodyText: '{"error":"invalid_signature"}' }
        return { status: 400, exchangeId: 'w_400', bodyText: '{"error":"invalid_payload"}' }
      },
      verifier: async () => {
        verifierCalls += 1
        return { verified: false, reason: 'should_not_run' }
      },
      turnDriver: async req => {
        const last = req.messages[req.messages.length - 1]
        if (last?.role === 'tool') {
          const parsed = JSON.parse(last.content) as { exchangeId?: string; status?: number; errorCode?: string; ok?: boolean; compiled?: boolean; verified?: boolean }
          if (req.turn === 2 && parsed.exchangeId) ex401 = parsed.exchangeId
          if (req.turn === 3 && parsed.exchangeId) ex400 = parsed.exchangeId
          if (req.turn === 4 || req.turn === 5) verifyResults.push(parsed)
        }
        if (req.turn === 1) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/webhook/events', body: '{}' }]
        if (req.turn === 2) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/webhook/retry', body: '{}' }]
        if (req.turn === 3) return [{ tool: 'verify_chain', terminalExchangeId: ex401 }]
        if (req.turn === 4) return [{ tool: 'verify_chain', terminalExchangeId: ex400 }]
        return [{ tool: 'complete', summary: 'done' }]
      },
    }))
    assert.equal(verifierCalls, 0, 'verifier must never be invoked for non-2xx terminal exchanges')
    assert.equal(verifyResults.length, 2)
    assert.equal(verifyResults[0]?.ok, false)
    assert.equal(verifyResults[0]?.errorCode, 'TERMINAL_NOT_SUCCEEDING')
    assert.equal(verifyResults[0]?.compiled, false)
    assert.equal(verifyResults[0]?.verified, false)
    assert.equal(verifyResults[0]?.status, 401)
    assert.equal(verifyResults[1]?.ok, false)
    assert.equal(verifyResults[1]?.errorCode, 'TERMINAL_NOT_SUCCEEDING')
    assert.equal(verifyResults[1]?.compiled, false)
    assert.equal(verifyResults[1]?.verified, false)
    assert.equal(verifyResults[1]?.status, 400)
  })
})

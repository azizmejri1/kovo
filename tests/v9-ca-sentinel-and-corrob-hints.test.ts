/**
 * CA-W1 behavioral guards:
 *   1. `prompt-views` includes the anon sentinel exception right next to the broker auth-header rule when a card has a
 *      header-presence / missing-gateway lead, and keeps the strict rule when it does not.
 *   2. Proactive `anon` 401/403 sentinel hint fires via `renderHeaderPresenceSentinelHint` and live `runOption7V9Engine`
 *      once per `(origin, method, path)`, never after the sentinel was already sent, never on non-401/403 or persona arms,
 *      and takes precedence over `renderWritePersonaRetryHint` when no write persona is allowlisted for that origin.
 *   3. `renderVerifyCorroboratedReminder` (unit + live `http_send` verifyHint + turn-10 nudge) prints concrete
 *      `(advisoryId, packageName)` pairs verbatim from `sca_config` leads plus concrete `signed_url_upload_policy` and
 *      `xff_ratelimit_bypass` example calls.
 *   4. Multi-origin Wave-2 continuation (`isAssetFullyConfirmedForWave2` + live `runOption7V9Engine`) does NOT drop a
 *      multi-origin card after 1 origin confirms when another origin on that card still has unconfirmed leads, while
 *      single-origin cards and fully-confirmed multi-origin cards are excluded cleanly.
 *
 * Synthetic benign fixtures only; zero source-text assertions.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { CodeAuditHypothesis, CrownJewelAsset } from '../src/server/v9/asset-triage.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/v9/broker-policy.ts'
import { runOption7V9Engine, type InvestigatorAction } from '../src/server/v9/index.ts'
import {
  isAssetFullyConfirmedForWave2, isHeaderPresenceOrGatewayHypothesis, renderHeaderPresenceSentinelHint,
  renderVerifyCorroboratedReminder,
} from '../src/server/v9/probing-helpers.ts'
import { renderAssetOwnerSystemPrompt, renderWritePersonaRetryHint } from '../src/server/v9/prompt-views.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'

const ORIGIN_A = 'https://alpha.example.test'
const ORIGIN_B = 'https://beta.example.test'
const SENTINEL_HEADER = `Authorization: Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`

const makeRoute = (origin: string, method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate,
  authSchemes: [], isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method), isAuthInfra: false, authoritative: true,
})

const ANON_PRINCIPAL: GridPrincipal = {
  id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false,
}

const makeAsset = (origins: readonly string[], routes: readonly GridRoute[], codeAuditHypotheses?: readonly CodeAuditHypothesis[]): CrownJewelAsset => ({
  assetId: 'asset_documents_storage', category: 'documents_storage', title: 'Documents',
  origins, routes, principals: [ANON_PRINCIPAL],
  invariants: [{ id: 'inv_1', kind: 'privilege_boundary', targetRouteKeys: routes.map(r => r.routeKey), requiredEvidence: ['control', 'variant'], priority: 90 }],
  crossServiceSecretFlows: [], ...(codeAuditHypotheses ? { codeAuditHypotheses } : {}), asymmetryCount: 0, score: 80,
})

describe('CA-W1 1: prompt-views anon sentinel exception', () => {
  test('includes anon sentinel exception next to broker auth rule when a shown lead is header-presence / missing-gateway', () => {
    const headerLead = {
      id: 'h_gw', origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/reports',
      summary: 'header presence check without validator', anomalyKind: 'missing_gateway_vs_siblings', authStrength: 'header_presence_only',
    } as unknown as CodeAuditHypothesis
    const prompt = renderAssetOwnerSystemPrompt({
      asset: makeAsset([ORIGIN_A], [makeRoute(ORIGIN_A, 'POST', '/api/reports')], [headerLead]),
      principals: [ANON_PRINCIPAL], allowedPrincipalIds: ['anon'], allowedOrigins: [ORIGIN_A],
    })
    const personaSection = prompt.slice(prompt.indexOf('## Available personas'))
    const authRuleLine = personaSection.split('\n').find(l => l.includes('NEVER pass Cookie or Authorization in headers')) ?? ''
    assert.ok(authRuleLine.length > 0, 'strict base rule must still be present')
    assert.ok(authRuleLine.includes(SENTINEL_HEADER), `expected sentinel exception on auth-rule line, got: ${authRuleLine}`)
    assert.ok(authRuleLine.includes('anon'), `expected anon scope on auth-rule line, got: ${authRuleLine}`)
  })

  test('keeps strict auth-header rule without sentinel exception when no shown lead is header-presence / missing-gateway', () => {
    const plainLead: CodeAuditHypothesis = {
      id: 'h_plain', origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/reports',
      summary: 'missing ownership check on report update', sinkKind: 'sql',
    }
    const prompt = renderAssetOwnerSystemPrompt({
      asset: makeAsset([ORIGIN_A], [makeRoute(ORIGIN_A, 'POST', '/api/reports')], [plainLead]),
      principals: [ANON_PRINCIPAL], allowedPrincipalIds: ['anon'], allowedOrigins: [ORIGIN_A],
    })
    const personaSection = prompt.slice(prompt.indexOf('## Available personas'))
    const authRuleLine = personaSection.split('\n').find(l => l.includes('NEVER pass Cookie or Authorization in headers')) ?? ''
    assert.ok(authRuleLine.length > 0, 'strict base rule must be present')
    assert.equal(authRuleLine.includes(SYNTHETIC_INVALID_BEARER_SENTINEL), false, `unexpected sentinel exception on plain card: ${authRuleLine}`)
    assert.equal(isHeaderPresenceOrGatewayHypothesis(plainLead), false)
    assert.equal(isHeaderPresenceOrGatewayHypothesis({ authStrength: 'header_presence_only' }), true)
    assert.equal(isHeaderPresenceOrGatewayHypothesis({ anomalyKind: 'missing_gateway_vs_siblings' }), true)
  })
})

describe('CA-W1 2: proactive anon 401/403 sentinel nudge', () => {
  test('pure helper enforces status, anon principal, missing Authorization, matching lead, once-per-route, and prior-sentinel guard', () => {
    const lead = { origin: ORIGIN_A, authStrength: 'header_presence_only' } as const
    const base = { leads: [lead], origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/items', status: 401, principalId: 'anon', headers: {} }
    const first = renderHeaderPresenceSentinelHint(base)
    assert.ok(first?.includes(SENTINEL_HEADER), `expected sentinel hint on anon 401, got: ${first}`)
    assert.ok(renderHeaderPresenceSentinelHint({ ...base, status: 403 })?.includes(SENTINEL_HEADER), '403 also triggers')
    assert.equal(renderHeaderPresenceSentinelHint({ ...base, status: 200 }), undefined, 'never on 200')
    assert.equal(renderHeaderPresenceSentinelHint({ ...base, status: 404 }), undefined, 'never on 404')
    assert.equal(renderHeaderPresenceSentinelHint({ ...base, principalId: 'user-a' }), undefined, 'never on persona arm')
    assert.equal(renderHeaderPresenceSentinelHint({ ...base, headers: { Authorization: `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}` } }), undefined, 'never when Authorization already sent')
    assert.equal(renderHeaderPresenceSentinelHint({ ...base, origin: ORIGIN_B }), undefined, 'lead bound to other origin does not fire')
    assert.equal(renderHeaderPresenceSentinelHint({
      ...base, currentExchangeId: 'ex_2',
      exchanges: [{ exchangeId: 'ex_1', origin: ORIGIN_A, method: 'POST', path: '/api/items', status: 200, headers: { Authorization: `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}` }, personaId: 'anon' }],
    }), undefined, 'never after sentinel already sent on (origin, method, path)')
    assert.equal(renderHeaderPresenceSentinelHint({
      ...base, currentExchangeId: 'ex_2',
      exchanges: [{ exchangeId: 'ex_1', origin: ORIGIN_A, method: 'POST', path: '/api/items', status: 401, headers: {}, personaId: 'anon' }],
    }), undefined, 'at most once per (origin, method, path)')
  })

  test('live runOption7V9Engine emits sentinel hint once per route on anon 401, never after sentinel or on non-401/403, and suppresses unallowlisted write persona hints', async () => {
    const originTarget = 'http://127.0.0.1:43101'
    const originOther = 'http://127.0.0.1:43102'
    const principals: GridPrincipal[] = [
      ANON_PRINCIPAL,
      { id: 'member_other', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true, originAllowlist: [originOther] },
    ]
    assert.equal(
      renderWritePersonaRetryHint({ method: 'POST', pathTemplate: '/api/export', status: 401, principalId: 'anon', principals, allowedPrincipalIds: ['anon', 'member_other'], origin: originTarget }),
      undefined,
      'write persona allowlisted only on another origin must not be suggested on originTarget',
    )
    const lead = {
      id: 'h_hdr_live', origin: originTarget, method: 'POST', pathTemplate: '/api/export', routeOrAction: 'POST /api/export',
      category: 'documents_storage', priority: 95, summary: 'header_presence_only guard', anomalyKind: 'missing_gateway_vs_siblings', authStrength: 'header_presence_only',
    } as unknown as CodeAuditHypothesis
    const results: Array<{ turn: number; status?: number; retryHint?: string }> = []
    const prev = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    try {
      await runOption7V9Engine({
        runId: 'run_ca_w1_sentinel_hint',
        allowedOrigins: [originTarget],
        routes: [makeRoute(originTarget, 'POST', '/api/export'), makeRoute(originTarget, 'GET', '/api/status'), makeRoute(originTarget, 'POST', '/api/pre-sent')],
        principals,
        maxTurnsPerBranch: 8,
        assetConcurrency: 1,
        codeAuditHypotheses: [lead],
        transport: async req => {
          if (req.path.startsWith('/api/status')) return { status: 200, exchangeId: 'w_200', bodyText: '{"ok":true}' }
          if (req.headers.Authorization === `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`) return { status: 200, exchangeId: 'w_sent', bodyText: '{"ok":true}' }
          return { status: 401, exchangeId: `w_401_${req.path}`, bodyText: '{"error":"unauthorized"}' }
        },
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: async req => {
          const last = req.messages[req.messages.length - 1]
          if (last?.role === 'tool') {
            try {
              const parsed = JSON.parse(last.content) as { status?: number; retryHint?: string }
              results.push({ turn: req.turn - 1, ...(parsed.status !== undefined ? { status: parsed.status } : {}), ...(parsed.retryHint !== undefined ? { retryHint: parsed.retryHint } : {}) })
            } catch { /* non-json */ }
          }
          if (req.turn === 1) return [{ tool: 'http_send', principalId: 'anon', origin: originTarget, method: 'POST', path: '/api/export', body: '{}' }]
          if (req.turn === 2) return [{ tool: 'http_send', principalId: 'anon', origin: originTarget, method: 'POST', path: '/api/export?repeat=1', body: '{}' }]
          if (req.turn === 3) return [{ tool: 'http_send', principalId: 'anon', origin: originTarget, method: 'GET', path: '/api/status' }]
          if (req.turn === 4) return [{ tool: 'http_send', principalId: 'anon', origin: originTarget, method: 'POST', path: '/api/pre-sent', headers: { Authorization: `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}` }, body: '{}' }]
          if (req.turn === 5) return [{ tool: 'http_send', principalId: 'anon', origin: originTarget, method: 'POST', path: '/api/pre-sent', body: '{}' }]
          return [{ tool: 'complete', summary: 'done' }]
        },
      })
    } finally {
      if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prev
    }
    const t1 = results.find(r => r.turn === 1)
    assert.equal(t1?.status, 401)
    assert.ok(t1?.retryHint?.includes(SENTINEL_HEADER), `turn 1 anon 401 must emit sentinel hint, got: ${JSON.stringify(t1)}`)
    assert.equal(t1?.retryHint?.includes('member_other'), false, `unallowlisted write persona must not appear in retryHint: ${t1?.retryHint}`)
    const t2 = results.find(r => r.turn === 2)
    assert.equal(t2?.retryHint, undefined, `second anon 401 on same (origin, method, path) must not repeat sentinel hint: ${JSON.stringify(t2)}`)
    const t3 = results.find(r => r.turn === 3)
    assert.equal(t3?.status, 200)
    assert.equal(t3?.retryHint, undefined, 'non-401/403 must never emit sentinel hint')
    const t5 = results.find(r => r.turn === 5)
    assert.equal(t5?.status, 401)
    assert.equal(t5?.retryHint, undefined, `anon 401 after sentinel already sent on route must not emit hint: ${JSON.stringify(t5)}`)
  })
})

describe('CA-W1 3: renderVerifyCorroboratedReminder concrete SCA, signed-URL, and XFF examples', () => {
  test('prints exact advisoryId/packageName and concrete signed_url_upload_policy + xff_ratelimit_bypass calls', () => {
    const scaLead = { origin: ORIGIN_A, evidenceSource: 'sca_config', advisoryId: 'CVE-2026-99999', packageName: 'acme-pkg' } as const
    const signedLead = { origin: ORIGIN_A, anomalyKind: 'unbounded_upload', authCheck: 'missing:content_length_range', file: 'src/uploads/presign.ts', pathTemplate: '/api/uploads/sign' } as const
    const xffLead = { origin: ORIGIN_A, sinkKind: 'rate_limit', authCheck: 'x_forwarded_for' } as const

    const scaHint = renderVerifyCorroboratedReminder([scaLead], { origin: ORIGIN_A, status: 200 }) ?? ''
    assert.ok(scaHint.includes('"advisoryId":"CVE-2026-99999"'), scaHint)
    assert.ok(scaHint.includes('"packageName":"acme-pkg"'), scaHint)
    assert.ok(scaHint.includes('"kind":"sca_corroborated_cve"'), scaHint)

    const comboHint = renderVerifyCorroboratedReminder([scaLead, signedLead, xffLead]) ?? ''
    assert.ok(comboHint.includes('"advisoryId":"CVE-2026-99999"') && comboHint.includes('"packageName":"acme-pkg"'), comboHint)
    assert.ok(comboHint.includes('"kind":"signed_url_upload_policy"') && comboHint.includes('"handlerFile":"src/uploads/presign.ts"') && comboHint.includes('"handlerSymbol":"/api/uploads/sign"'), comboHint)
    assert.ok(comboHint.includes('"kind":"xff_ratelimit_bypass"') && comboHint.includes('"baselineExchangeIds"') && comboHint.includes('"postSpoofControlExchangeId"'), comboHint)
  })

  test('live http_send verifyHint and turn-10 nudge carry exact SCA advisoryId and packageName', async () => {
    const origin = 'http://127.0.0.1:43109'
    const scaLead = {
      id: 'wb_sca_exact', origin, method: 'GET', pathTemplate: '/api/health', routeOrAction: 'GET /api/health',
      category: 'identity_access', priority: 95, summary: 'confirmed config match',
      evidenceSource: 'sca_config', advisoryId: 'CVE-2026-99999', packageName: 'acme-pkg', file: 'package.json',
    } as unknown as CodeAuditHypothesis
    const verifyHints: string[] = []
    const nudges: string[] = []
    const prev = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    try {
      await runOption7V9Engine({
        runId: 'run_ca_w1_sca_exact',
        allowedOrigins: [origin],
        routes: [makeRoute(origin, 'GET', '/api/health')],
        principals: [ANON_PRINCIPAL],
        maxTurnsPerBranch: 12,
        assetConcurrency: 1,
        codeAuditHypotheses: [scaLead],
        transport: async () => ({ status: 200, exchangeId: 'w_sca_ok', bodyText: '{"ok":true}' }),
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: async req => {
          const last = req.messages[req.messages.length - 1]
          if (last?.role === 'tool') {
            try {
              const r = JSON.parse(last.content) as { verifyHint?: string }
              if (typeof r.verifyHint === 'string') verifyHints.push(r.verifyHint)
            } catch { /* non-json */ }
          }
          for (const m of req.messages) {
            if (m.role === 'user' && m.content.startsWith('Action nudge:') && !nudges.includes(m.content)) nudges.push(m.content)
          }
          return req.turn <= 11 ? [{ tool: 'http_send', principalId: 'anon', origin, method: 'GET', path: `/api/health?n=${req.turn}` }] : [{ tool: 'complete', summary: 'done' }]
        },
      })
    } finally {
      if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prev
    }
    assert.ok(verifyHints.some(h => h.includes('CVE-2026-99999') && h.includes('acme-pkg')), JSON.stringify(verifyHints.slice(0, 2)))
    assert.ok(nudges.length > 0 && nudges.every(n => n.includes('CVE-2026-99999') && n.includes('acme-pkg')), JSON.stringify(nudges))
  })
})

describe('CA-W1 4: multi-origin Wave-2 continuation stays eligible after 1 origin confirms', () => {
  test('isAssetFullyConfirmedForWave2 excludes confirmed single-origin cards and fully-confirmed multi-origin cards, but retains multi-origin cards with unconfirmed leads', () => {
    const leadA: CodeAuditHypothesis = { id: 'la', origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/docs', summary: 'lead a' }
    const leadB: CodeAuditHypothesis = { id: 'lb', origin: ORIGIN_B, method: 'POST', pathTemplate: '/api/files', summary: 'lead b' }
    const single = makeAsset([ORIGIN_A], [makeRoute(ORIGIN_A, 'POST', '/api/docs')], [leadA])
    const multi = makeAsset([ORIGIN_A, ORIGIN_B], [makeRoute(ORIGIN_A, 'POST', '/api/docs'), makeRoute(ORIGIN_B, 'POST', '/api/files')], [leadA, leadB])

    assert.equal(isAssetFullyConfirmedForWave2(single, []), false)
    assert.equal(isAssetFullyConfirmedForWave2(single, [{ assetId: single.assetId, terminal: { origin: ORIGIN_A } }]), true, 'single-origin card excluded once confirmed')
    assert.equal(isAssetFullyConfirmedForWave2(multi, [{ assetId: multi.assetId, terminal: { origin: ORIGIN_A } }]), false, 'multi-origin card stays eligible while ORIGIN_B still has unconfirmed lead')
    assert.equal(
      isAssetFullyConfirmedForWave2(multi, [
        { assetId: multi.assetId, terminal: { origin: ORIGIN_A } },
        { assetId: multi.assetId, terminal: { origin: ORIGIN_B } },
      ]),
      true,
      'multi-origin card excluded once every lead origin is confirmed',
    )
  })

  test('live runOption7V9Engine does not drop a multi-origin card from Wave-2 after 1 origin confirms while another origin still has unconfirmed leads', async () => {
    const startedAt = 1_700_000_000_000
    let nowMs = startedAt
    const wave2Prompts: string[] = []
    const leadA: CodeAuditHypothesis = { id: 'mo_a', origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/docs', category: 'documents_storage', priority: 90, summary: 'doc lead on alpha' }
    const leadB: CodeAuditHypothesis = { id: 'mo_b', origin: ORIGIN_B, method: 'POST', pathTemplate: '/api/files', category: 'documents_storage', priority: 90, summary: 'file lead on beta' }
    const result = await runOption7V9Engine({
      runId: 'run_ca_w1_multi_origin_wave2',
      allowedOrigins: [ORIGIN_A, ORIGIN_B],
      routes: [makeRoute(ORIGIN_A, 'POST', '/api/docs'), makeRoute(ORIGIN_B, 'POST', '/api/files')],
      principals: [ANON_PRINCIPAL],
      codeAuditHypotheses: [leadA, leadB],
      maxAssets: 1,
      maxTurnsPerBranch: 14,
      assetConcurrency: 1,
      now: () => nowMs,
      deadlineMs: startedAt + 30 * 60_000,
      runStartedAtMs: startedAt,
      transport: async req => ({ status: 200, exchangeId: `w_${req.origin}_${req.path}`, bodyText: '{"ok":true}' }),
      verifier: async req => ({
        verified: req.draft.terminal.origin === ORIGIN_A,
        reason: req.draft.terminal.origin === ORIGIN_A ? 'confirmed on alpha' : 'unconfirmed on beta',
      }),
      turnDriver: async req => {
        nowMs += 1_000
        const cont = req.messages.find(m => m.role === 'user' && m.content.startsWith('Wave-2 deep-dive continuation'))
        if (cont) {
          if (req.turn === 1) wave2Prompts.push(cont.content)
          if (req.turn === 1) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_B, method: 'POST', path: '/api/files', body: '{}' }]
          return [{ tool: 'complete', summary: 'wave-2 done' }]
        }
        if (req.turn === 1) return [{ tool: 'http_send', principalId: 'anon', origin: ORIGIN_A, method: 'POST', path: '/api/docs', body: '{}' }]
        if (req.turn === 2) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_1', invariant: 'privilege_boundary' }]
        return [{ tool: 'complete', summary: 'wave-1 done' }]
      },
    })
    assert.equal(result.assets.length, 1, 'both origins must share one multi-origin card')
    assert.equal(result.confirmedFindings.length, 1, 'ORIGIN_A confirmed in Wave-1')
    assert.equal(result.confirmedFindings[0]?.terminal.origin, ORIGIN_A)
    assert.ok((result.wave2?.rounds ?? 0) >= 1, `Wave-2 must not drop multi-origin card after 1 origin confirms: ${JSON.stringify(result.wave2)}`)
    assert.ok(wave2Prompts.length >= 1, 'Wave-2 continuation prompt must be issued for the remaining unconfirmed origin')
    assert.ok(wave2Prompts[0]!.includes(ORIGIN_B), `Wave-2 prompt should surface unprobed ORIGIN_B: ${wave2Prompts[0]}`)
  })
})

/**
 * C9-A regressions:
 *   1. A static endpoint route (`/hub/api/graphql`) echoed in a step response is never sealed as a capability and
 *      never scrubbed into `/[redacted:cap:...]` (hop target route stays canonical); identical structural
 *      `verify_chain` rejections are capped regardless of re-seal slot suffixes.
 *   2. Next.js Server Action `pageRoute` comes from the App Router page chunk path (route groups stripped), page chunks
 *      are fetched before vendor chunks, and `Next-Action` RPC writes never lock out browser session refresh on `/`.
 *   3. Shared-origin host briefs render deterministic leads first (sca_config, then sibling_diff by severity with
 *      missing_gateway/missing_auth leading), ahead of another repo's LLM leads on the same origin.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { DerivedCapabilityVault, isScrubbableCapabilityValue, scrubDerivedSecrets, vaultScrubDescriptors } from '../src/server/boundary/custody/derived.ts'
import { collectRunModifiedPaths, isPageRpcRequest } from '../src/server/boundary/auth/run-modified-paths.ts'
import { isStaticRouteLiteral } from '../src/server/core/url/static-route-literal.ts'
import {
  enqueuePrioritizedJsChunk, inferAppRouterPageRoute, isAppRouterPageChunkPath, NextServerActionLedger,
} from '../src/server/discovery/nextjs-server-actions.ts'
import { compileTraceToKovoVerifyScript, type RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { CodeAuditHypothesis, CrownJewelAsset } from '../src/server/v9/asset-triage.ts'
import { runOption7V9Engine } from '../src/server/v9/option7-coordinator.ts'
import {
  isStructuralVerifyReject, MAX_IDENTICAL_STRUCTURAL_VERIFY_REJECTS, normalizeVerifyRejectReason, STRUCTURAL_VERIFY_REJECT_HINT,
} from '../src/server/v9/probing-helpers.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/v9/prompt-views.ts'
import type { CodeGuidedHypothesis } from '../src/server/v9/whitebox-app-auditor.ts'
import { compareDossiersDeterministicFirst, deduplicateAndSelectDossiers } from '../src/server/v9/whitebox-hypothesis-selection.ts'

const APP_ORIGIN = 'https://app.example.test'
const ACTION_A = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678ab'
const ACTION_B = 'f0e1d2c3b4a5968778695a4b3c2d1e0f98765432cd'

// ---------------------------------------------------------------------------------------------------------------
// Bug 1: static route literals are never capabilities
// ---------------------------------------------------------------------------------------------------------------

test('C9-A Bug 1: isStaticRouteLiteral classifies plain endpoint routes, never opaque/secret-bearing values', () => {
  for (const route of ['/hub/api/graphql', 'hub/api/graphql', '/api/v2/user-profile', 'https://app.example.test/hub/api/graphql', '/_next/data', '/api/getUserById']) {
    assert.equal(isStaticRouteLiteral(route), true, route)
  }
  for (const value of [
    '/s/Ab3dE9xYzQ7', '/reset/9f8e7d6c5b4a3210', '/files/download?sig=abc123', '/api/orders/1234', '/hub/api/graphql#frag',
    'graphql', 'sunshine-dragon', 'hub/graphql', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig', '//evil.example/api', '/a b/c',
  ]) {
    assert.equal(isStaticRouteLiteral(value), false, value)
  }
})

test('C9-A Bug 1: vault never scrubs a sealed static route into "/[redacted:cap:...]" but still scrubs real secrets', () => {
  const vault = new DerivedCapabilityVault({ runId: 'run-c9a-scrub' })
  vault.seal({ hopReceiptId: 'step_1', slot: 'cap_1', rawValue: '/hub/api/graphql' })
  vault.seal({ hopReceiptId: 'step_1', slot: 'cap_2', rawValue: 'hub/api/graphql' })
  const tokenMeta = vault.seal({ hopReceiptId: 'step_1', slot: 'cap_3', rawValue: 'tok_9f8e7d6c5b4a3210ffee' })
  assert.equal(isScrubbableCapabilityValue('/hub/api/graphql'), false)
  assert.equal(isScrubbableCapabilityValue('hub/api/graphql'), false)
  assert.equal(isScrubbableCapabilityValue('tok_9f8e7d6c5b4a3210ffee'), true)

  const hopRoute = scrubDerivedSecrets('/hub/api/graphql', vault)
  assert.equal(hopRoute, '/hub/api/graphql', 'static route stays canonical')
  const receiptJson = scrubDerivedSecrets(JSON.stringify({ hopId: 'step_1', target: { method: 'POST', pathAndQuery: '/hub/api/graphql' }, token: 'tok_9f8e7d6c5b4a3210ffee' }), vault)
  assert.ok(receiptJson.includes('"pathAndQuery":"/hub/api/graphql"'))
  assert.ok(!receiptJson.includes('[redacted:cap:hop_step_1:cap_1'), 'no route placeholder')
  assert.ok(receiptJson.includes(`[redacted:${tokenMeta.handle}]`), 'real derived secret still redacted')
  assert.deepEqual(vaultScrubDescriptors(vault).map(d => d.value), ['tok_9f8e7d6c5b4a3210ffee'])
})

test('C9-A Bug 1: trace compiler keeps POST /hub/api/graphql hop routes literal when a step response echoes the route', () => {
  const exchanges: RecordedRequestExchange[] = [
    {
      exchangeId: 'gx-1', origin: APP_ORIGIN, method: 'POST', pathAndQuery: '/hub/api/graphql', persona: 'member_a',
      requestHeaders: { 'Content-Type': 'application/json' }, requestJson: { query: 'query Viewer { viewer { id } }' },
      status: 200,
      responseHeaders: { 'x-matched-path': '/hub/api/graphql', 'x-graphql-endpoint': 'hub/api/graphql' },
      responseJson: { data: { viewer: { id: 'usr_7f3a9c21' } }, extensions: { endpoint: '/hub/api/graphql', url: '/hub/api/graphql' } },
      timestampMs: 1000,
    },
    {
      exchangeId: 'gx-2', origin: APP_ORIGIN, method: 'POST', pathAndQuery: '/hub/api/graphql', persona: 'member_a',
      requestHeaders: { 'Content-Type': 'application/json' }, requestJson: { query: 'mutation Promote($userId: ID!) { promote(userId: $userId) { ok } }', variables: { userId: 'usr_7f3a9c21' } },
      status: 200, responseJson: { data: { promote: { ok: true } } }, timestampMs: 2000,
    },
  ]
  const compiled = compileTraceToKovoVerifyScript({
    submission: { title: 'GraphQL role promotion', vulnClass: 'privilege_escalation', exchangeIds: ['gx-1', 'gx-2'], terminalExchangeId: 'gx-2', attackerPersona: 'member_a' },
    exchanges, allowedPersonas: ['member_a'], runOrigin: APP_ORIGIN,
  })
  assert.equal(compiled.ok, true, compiled.uncompilableReasons.join('; '))
  const script = compiled.script!
  // Pre-fix: `cap_1 = ch.seal(step_1, { header: "x-matched-path", kind: "signed_url" })` + `ch.step({ path: cap_1 }, ...)`, which the
  // vault then scrubbed into hop route "/[redacted:cap:hop_step_1:cap_1_<hex>]" (14/14 GraphQL verify_chain rejections in Cycle 8).
  assert.ok(compiled.inferredBindings.some(b => b.target === 'body:variables.userId'), 'real step_1 -> step_2 binding kept (both hops compiled)')
  assert.ok(!compiled.inferredBindings.some(b => b.target === 'url'), 'route echo never binds as a signed URL capability')
  assert.ok(!/signed_url|x-matched-path|x-graphql-endpoint|redacted:cap/.test(script))
  const stepTargets = [...script.matchAll(/ch\.step\(([^,]+), \{ hopId: "(step_\d+)"/g)].map(m => [m[2], m[1]!.trim()])
  assert.deepEqual(stepTargets, [['step_1', '"/hub/api/graphql"'], ['step_2', '"/hub/api/graphql"']], 'hop target routes stay the canonical literal path')
})

test('C9-A Bug 1: structural reject reasons normalize re-seal suffixes and exchange ids', () => {
  const r1 = 'Hop "step_1" target route "/[redacted:cap:hop_step_1:cap_1_a1b2c3]" disagrees with signed exchange "gx-0a1b2c3d4e" path "/hub/api/graphql".'
  const r2 = 'Hop "step_1" target route "/[redacted:cap:hop_step_1:cap_1_ffee99]" disagrees with signed exchange "gx-9z8y7x6w5v" path "/hub/api/graphql".'
  assert.equal(isStructuralVerifyReject(r1), true)
  assert.equal(isStructuralVerifyReject('attacker_provenance: no denied control'), false)
  assert.equal(normalizeVerifyRejectReason(r1), normalizeVerifyRejectReason(r2))
  assert.ok(normalizeVerifyRejectReason(r1).includes('[redacted:cap]'))
})

test('C9-A Bug 1: identical structural verify_chain rejections are capped even when the placeholder suffix rotates', async () => {
  let verifierCalls = 0, turn = 0, exSeq = 0
  const outputs: Array<Record<string, unknown>> = []
  await runOption7V9Engine({
    runId: 'run-c9a-structural',
    allowedOrigins: [APP_ORIGIN],
    routes: [{ routeKey: `${APP_ORIGIN} POST /hub/api/graphql`, origin: APP_ORIGIN, method: 'POST', pathTemplate: '/hub/api/graphql', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true }],
    principals: [
      { id: 'anon', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false },
      { id: 'user-a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
    ],
    transport: async () => { exSeq += 1; return { status: 200, exchangeId: `ex_${exSeq}`, headers: {}, bodyText: '{"data":{"ok":true}}', durationMs: 3, stateMutated: true } },
    verifier: async () => {
      verifierCalls += 1
      const suffix = (0xa1b2c3 + verifierCalls).toString(16)
      return { verified: false, reason: `Hop "step_1" target route "/[redacted:cap:hop_step_1:cap_1_${suffix}]" disagrees with signed exchange "gx-${suffix}" path "/hub/api/graphql".` }
    },
    turnDriver: async () => {
      turn += 1
      if (turn === 1) return [{ tool: 'http_send', principalId: 'user-a', origin: APP_ORIGIN, method: 'POST', path: '/hub/api/graphql', body: '{"query":"mutation { promote { ok } }"}' }]
      if (turn >= 2 && turn <= 5) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_1' }]
      return [{ tool: 'complete', summary: 'done' }]
    },
    onTurn: rec => { for (const e of rec.entries) if (e.tool === 'verify_chain') { try { outputs.push(JSON.parse(e.result)) } catch { /* ignore */ } } },
  })
  assert.equal(verifierCalls, MAX_IDENTICAL_STRUCTURAL_VERIFY_REJECTS, 'verifier runs only until the identical structural cap is reached')
  const rejected = outputs.filter(o => o.compiled === true && o.verified === false)
  assert.equal(rejected.length, 4)
  assert.equal(rejected[1]!.nextActionHint, STRUCTURAL_VERIFY_REJECT_HINT, 'second identical rejection already pivots')
  assert.equal(rejected[2]!.cachedDenial, true)
  assert.equal(rejected[3]!.cachedDenial, true)
})

// ---------------------------------------------------------------------------------------------------------------
// Bug 2: Next.js Server Action page routes + refresh lockout
// ---------------------------------------------------------------------------------------------------------------

test('C9-A Bug 2: App Router page route is inferred from the chunk path (route groups stripped, basePath kept)', () => {
  assert.equal(inferAppRouterPageRoute('/_next/static/chunks/app/page-1a2b3c4d.js'), '/')
  assert.equal(inferAppRouterPageRoute('/_next/static/chunks/app/checkout/page-1a2b3c4d.js'), '/checkout')
  assert.equal(inferAppRouterPageRoute('/_next/static/chunks/app/(dashboard)/referrals/page-1a2b3c4d.js?dpl=x'), '/referrals')
  assert.equal(inferAppRouterPageRoute('/_next/static/chunks/app/%28marketing%29/plans/page-9f.js'), '/plans')
  assert.equal(inferAppRouterPageRoute('/_next/static/chunks/app/orders/[orderId]/page-77.js'), '/orders/:orderId')
  assert.equal(inferAppRouterPageRoute('/hub/_next/static/chunks/app/(app)/settings/page-ab.js'), '/hub/settings')
  assert.equal(inferAppRouterPageRoute('https://app.example.test/_next/static/chunks/app/beta-tester-checkout/page-ab.js'), '/beta-tester-checkout')
  for (const shared of [
    '/_next/static/chunks/app/layout-1a2b.js', '/_next/static/chunks/4821-1a2b3c.js', '/_next/static/chunks/main-app-1a2b.js',
    '/_next/static/chunks/app/_not-found/page-1a.js', '/_next/static/chunks/app/@modal/login/page-1a.js', '/_next/static/chunks/app/(.)photo/page-1a.js',
  ]) assert.equal(inferAppRouterPageRoute(shared), undefined, shared)
  assert.equal(isAppRouterPageChunkPath('/_next/static/chunks/app/checkout/page-1a2b3c4d.js'), true)
})

test('C9-A Bug 2: ledger prefers the chunk-derived page route over the crawled "/" page, falling back for shared chunks', () => {
  const ledger = new NextServerActionLedger()
  const code = (id: string, name: string) => `const x=(0,n.createServerReference)("${id}",n.callServer,void 0,n.findSourceMapURL,"${name}");`
  // Shared chunk discovered from "/" first: falls back to the HTML page.
  const shared = ledger.add({ origin: APP_ORIGIN, pageRoute: '/', chunkPath: '/_next/static/chunks/4821-1a2b.js', code: code(ACTION_A, 'redeemReferral') })
  assert.equal(shared[0]!.pageRoute, '/')
  // The same action later seen in its App Router page chunk (still crawled from "/"): chunk route wins.
  ledger.add({ origin: APP_ORIGIN, pageRoute: '/', chunkPath: '/_next/static/chunks/app/(dashboard)/referrals/page-77aa.js', code: code(ACTION_A, 'redeemReferral') })
  const viaPage = ledger.add({ origin: APP_ORIGIN, pageRoute: '/', chunkPath: '/_next/static/chunks/app/checkout/page-1a2b.js', code: code(ACTION_B, 'applyCoupon') })
  assert.equal(viaPage[0]!.pageRoute, '/checkout')
  // A later shared sighting never downgrades a chunk-derived route.
  ledger.add({ origin: APP_ORIGIN, pageRoute: '/', chunkPath: '/_next/static/chunks/9-ff.js', code: code(ACTION_B, 'applyCoupon') })
  const byId = new Map(ledger.hints().map(h => [h.actionId, h.pageRoute]))
  assert.equal(byId.get(ACTION_A), '/referrals')
  assert.equal(byId.get(ACTION_B), '/checkout')
  // Dynamic chunk routes resolve to the concrete HTML page when they agree.
  const dyn = ledger.add({ origin: 'https://b.example.test', pageRoute: '/orders/ord_42', chunkPath: '/_next/static/chunks/app/orders/[id]/page-1.js', code: code(ACTION_A, 'cancelOrder') })
  assert.equal(dyn[0]!.pageRoute, '/orders/ord_42')
})

test('C9-A Bug 2: App Router page chunks are queued ahead of unprocessed vendor chunks and evict them when full', () => {
  const q: string[] = ['/_next/static/chunks/webpack-1.js', '/_next/static/chunks/framework-2.js', '/_next/static/chunks/31-3.js']
  assert.equal(enqueuePrioritizedJsChunk(q, '/_next/static/chunks/app/checkout/page-a.js', 1, 10), true)
  assert.equal(enqueuePrioritizedJsChunk(q, '/_next/static/chunks/app/referrals/page-b.js', 1, 10), true)
  assert.deepEqual(q.slice(0, 4), ['/_next/static/chunks/webpack-1.js', '/_next/static/chunks/app/checkout/page-a.js', '/_next/static/chunks/app/referrals/page-b.js', '/_next/static/chunks/framework-2.js'], 'processed head untouched, page chunks FIFO ahead of vendor chunks')
  const full = ['/a-1.js', '/b-2.js', '/c-3.js']
  assert.equal(enqueuePrioritizedJsChunk(full, '/_next/static/chunks/vendor-4.js', 0, 3), false, 'non-page chunk respects the queue cap')
  assert.equal(enqueuePrioritizedJsChunk(full, '/_next/static/chunks/app/plans/page-c.js', 1, 3), true)
  assert.deepEqual(full, ['/a-1.js', '/_next/static/chunks/app/plans/page-c.js', '/b-2.js'], 'last unprocessed vendor chunk evicted')
})

test('C9-A Bug 2: Next-Action RPC writes never lock out browser session refresh; real writes still do', () => {
  assert.equal(isPageRpcRequest({ reqHeaders: { 'Next-Action': ACTION_A } }), true)
  assert.equal(isPageRpcRequest({ reqHeaders: { 'content-type': 'text/plain' } }), false)
  assert.equal(isPageRpcRequest({ reqHeaders: null }), false)
  const modified = collectRunModifiedPaths([
    { origin: APP_ORIGIN, method: 'POST', pathAndQuery: '/', status: 200, reqHeaders: { 'Next-Action': ACTION_A, Accept: 'text/x-component' } },
    { origin: APP_ORIGIN, method: 'POST', pathAndQuery: '/', status: 500, reqHeaders: { 'next-action': ACTION_B } },
    { origin: APP_ORIGIN, method: 'POST', pathAndQuery: '/checkout', status: 303, reqHeaders: { 'next-action': ACTION_B } },
    { origin: APP_ORIGIN, method: 'POST', pathAndQuery: '/account/profile', status: 200, reqHeaders: { 'content-type': 'application/json' } },
    { origin: APP_ORIGIN, method: 'PUT', pathAndQuery: '/settings', status: 204 },
  ])
  assert.deepEqual(modified.sort(), [`${APP_ORIGIN}/account/profile`, `${APP_ORIGIN}/settings`])
})

// ---------------------------------------------------------------------------------------------------------------
// Bug 3: deterministic-first ordering inside shared-origin host briefs
// ---------------------------------------------------------------------------------------------------------------

function dossier(over: Partial<CodeGuidedHypothesis> & Pick<CodeGuidedHypothesis, 'id' | 'summary' | 'evidenceSource'>): CodeGuidedHypothesis {
  return { origin: APP_ORIGIN, method: 'POST', file: 'src/route.ts', line: 1, ...over }
}

test('C9-A Bug 3: deterministic-first comparator orders sca_config, sibling_diff by severity (missing guard hop first), then priority', () => {
  const llmHigh = dossier({ id: 'llm', appId: 'repo-b', summary: 'LLM: coupon stacking', evidenceSource: 'llm_audit', priority: 99, pathTemplate: '/api/coupons' })
  const matrix = dossier({ id: 'mtx', appId: 'repo-b', summary: 'matrix: tenant read', evidenceSource: 'static_matrix', priority: 80, pathTemplate: '/api/reports' })
  const sibMedium = dossier({ id: 'sib_m', appId: 'repo-a', summary: 'weak guard', evidenceSource: 'sibling_diff', anomalyKind: 'weak_guard_vs_siblings', priority: 90, pathTemplate: '/api/a' })
  const sibHighAdmin = dossier({ id: 'sib_h_admin', appId: 'repo-a', summary: 'missing admin', evidenceSource: 'sibling_diff', anomalyKind: 'missing_admin_vs_siblings', priority: 96, pathTemplate: '/api/b' })
  const sibHighGateway = dossier({ id: 'sib_h_gw', appId: 'repo-a', summary: 'missing gateway', evidenceSource: 'sibling_diff', anomalyKind: 'missing_gateway_vs_siblings', authStrength: 'header_presence_only', priority: 96, pathTemplate: '/api/c' })
  const sca = dossier({ id: 'sca', appId: 'repo-a', summary: 'confirmed config match', evidenceSource: 'sca_config', priority: 88, pathTemplate: '/api/d' })
  const order = [llmHigh, matrix, sibMedium, sibHighAdmin, sibHighGateway, sca].sort(compareDossiersDeterministicFirst).map(h => h.id)
  assert.deepEqual(order, ['sca', 'sib_h_gw', 'sib_h_admin', 'sib_m', 'mtx', 'llm'])

  const sel = deduplicateAndSelectDossiers([sibMedium, sibHighGateway, sca, llmHigh], 2, true, 3)
  assert.deepEqual(sel.hypotheses.map(h => h.summary), ['confirmed config match', 'missing gateway'], 'reserved deterministic leads follow the same order')
})

test('C9-A Bug 3: a high missing_gateway sibling lead from repo A leads the shared-origin brief over repo B route leads', () => {
  const asset: CrownJewelAsset = {
    assetId: 'asset_shared', category: 'identity_access', title: 'Shared origin', origins: [APP_ORIGIN],
    routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 90,
  }
  const repoB: CodeAuditHypothesis[] = Array.from({ length: 9 }, (_, i) => dossier({
    id: `b_${i}`, appId: 'repo-b', origin: APP_ORIGIN, evidenceSource: 'llm_audit', priority: 99 - i,
    pathTemplate: `/api/b/route${String.fromCharCode(97 + i)}`, summary: `repo-b llm lead ${String.fromCharCode(97 + i)}`,
  }))
  // Repo A's deterministic lead is unbound (no origin) — it must still lead this origin's brief.
  const gateway = dossier({
    id: 'a_gw', appId: 'repo-a', origin: undefined, evidenceSource: 'sibling_diff', anomalyKind: 'missing_gateway_vs_siblings',
    authStrength: 'header_presence_only', priority: 96, pathTemplate: '/api/internal/sync', summary: 'repo-a missing_gateway_vs_siblings internal sync',
  })
  const prompt = renderAssetOwnerSystemPrompt({ asset, principals: [], allowedOrigins: [APP_ORIGIN], hasSourceTools: true, codeAuditHypotheses: [...repoB, gateway] })
  const gwIdx = prompt.indexOf('repo-a missing_gateway_vs_siblings internal sync')
  const firstB = prompt.indexOf('repo-b llm lead a')
  assert.ok(gwIdx >= 0, 'high deterministic lead is rendered (not crowded out by the render cap)')
  assert.ok(firstB < 0 || gwIdx < firstB, 'deterministic lead is #1 in the host brief')
})

/**
 * Asset triage, origin split, and worker prompt-hint contract suite.
 *
 * Consolidates former per-ticket v9 files (sentinel redaction + Flight dossier + refresh lockout, static-route
 * sealing + Server Action page routes, XFF rate-limit promotion + triage fairness, anon sentinel / corroborated
 * verify hints, two-persona IDOR prompting). Each former file lives in its own `describe` block with its original
 * cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import {
  collectRunModifiedPaths,
  isPageRpcRequest,
  requestHeaderNames,
} from '../src/server/boundary/auth/run-modified-paths.ts'
import type { RunWriteExchangeRow } from '../src/server/boundary/auth/run-modified-paths.ts'
import {
  DerivedCapabilityVault,
  isScrubbableCapabilityValue,
  scrubDerivedSecrets,
  vaultScrubDescriptors,
} from '../src/server/boundary/custody/derived.ts'
import { SYNTHETIC_INVALID_BEARER_SENTINEL } from '../src/server/boundary/transport/request-admission.ts'
import { isStaticRouteLiteral } from '../src/server/core/url/static-route-literal.ts'
import {
  enqueuePrioritizedJsChunk,
  inferAppRouterPageRoute,
  isAppRouterPageChunkPath,
  NextServerActionLedger,
} from '../src/server/discovery/nextjs-server-actions.ts'
import { isSyntheticProbeSentinelValue, redact } from '../src/server/redact.ts'
import { selectWithPerKeyFloor } from '../src/server/run-safety-budgets.ts'
import { compileTraceToKovoVerifyScript } from '../src/server/trace-proof-compiler.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import {
  corroboratedLeadKind,
  dedicatedOriginCap,
  isHighSignalHypothesis,
  MAX_SPLITS_PER_SMALL_CARD,
  MIN_DEDICATED_ORIGIN_SPLITS,
  splitHighSignalOrigins,
} from '../src/server/engine/asset-origin-split.ts'
import { triageCrownJewelAssets } from '../src/server/engine/asset-triage.ts'
import type { CodeAuditHypothesis, CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import { SYNTHETIC_SENTINEL_HINT } from '../src/server/engine/broker-policy.ts'
import { compileCausalReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import {
  buildMissingDeniedControlHint,
  createBranchSecondPersonaTracker,
  renderCrossAccountIdorRecipe,
} from '../src/server/engine/idor-prompt-helpers.ts'
import type { InvestigatorAction } from '../src/server/engine/index.ts'
import { runOption7V9Engine } from '../src/server/engine/option7-coordinator.ts'
import { buildVerifyRecoveryHint } from '../src/server/engine/option7-tools.ts'
import {
  isAssetFullyConfirmedForWave2,
  isHeaderPresenceOrGatewayHypothesis,
  isStructuralVerifyReject,
  MAX_IDENTICAL_STRUCTURAL_VERIFY_REJECTS,
  normalizeVerifyRejectReason,
  renderHeaderPresenceSentinelHint,
  renderVerifyCorroboratedReminder,
  STRUCTURAL_VERIFY_REJECT_HINT,
} from '../src/server/engine/probing-helpers.ts'
import { renderAssetOwnerSystemPrompt, renderWritePersonaRetryHint } from '../src/server/engine/prompt-views.ts'
import { ProxyGrid } from '../src/server/engine/proxy-grid.ts'
import { negativeCacheHeaderDigest } from '../src/server/engine/negative-knowledge.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { buildStaticRouteMatrix } from '../src/server/engine/static-route-matrix.ts'
import type { StaticRouteMatrix } from '../src/server/engine/static-route-types.ts'
import { promoteDeterministicHypotheses } from '../src/server/engine/whitebox-app-auditor.ts'
import type { CodeGuidedHypothesis } from '../src/server/engine/whitebox-app-auditor.ts'
import {
  compareDossiersDeterministicFirst,
  deduplicateAndSelectDossiers,
} from '../src/server/engine/whitebox-hypothesis-selection.ts'
import { detectWorkspaceApps } from '../src/server/engine/workspace-apps.ts'
import { withEnv } from './helpers/with-env.ts'

// Consolidated from tests/v9-c12-sentinel-flight-refresh-split.test.ts.
describe('sentinel redaction, Flight dossier, refresh lockout, and origin split ranking', () => {
  /**
   * C12-A class-level guards (fast, zero-LLM, hermetic):
   *  1. The fixed, public anon header-presence probe sentinel survives heuristic secret redaction verbatim (bearer,
   *     header-line and key/value shapes) while every other / extended / real bearer value still redacts identically.
   *  2. `Next-Action` dossiers (only when live Server Action leads exist) state the exact Next.js App Router Server Action
   *     Flight wire format: `Accept: text/x-component`, `Content-Type: text/plain;charset=UTF-8`, positional JSON-array body.
   *  3. Run-modified paths ignore 4xx AND 5xx writes and case-variant / JSON-encoded `Next-Action` page RPCs, while a real
   *     2xx/3xx non-RPC write still locks out automated browser session refresh on that path.
   *  4. Dedicated high-signal origin splits rank by white-box signal (SCA + high sibling-diff, then live `Next-Action`
   *     routes, then surface), give every distinct origin a card before any repeat, honor the raised cap, and never split
   *     `edge_protected` origins.
   */

  // ---------------------------------------------------------------------------------------------------------------
  // 1. Synthetic probe sentinel vs. secret redaction
  // ---------------------------------------------------------------------------------------------------------------

  test('C12-A Fix 1: redactor preserves the exact synthetic probe sentinel and still redacts every other bearer value', () => {
    assert.equal(SYNTHETIC_INVALID_BEARER_SENTINEL, 'kovo-invalid-probe', 'redact.ts sentinel mirror drifted from request-admission')
    const sentinel = `Bearer ${SYNTHETIC_INVALID_BEARER_SENTINEL}`
    assert.ok(isSyntheticProbeSentinelValue(sentinel) && isSyntheticProbeSentinelValue(SYNTHETIC_INVALID_BEARER_SENTINEL))

    const preserved = [
      `For an anon header-presence-only guard differential, the ONLY allowed synthetic value is exactly "${sentinel}".`,
      `the ONLY allowed synthetic value is exactly "Authorization: ${sentinel}".`,
      SYNTHETIC_SENTINEL_HINT,
      `variant with header Authorization: ${sentinel} (200).`,
      `Authorization: ${sentinel}`,
      `{"authorization":"${sentinel}"}`,
      'x BEARER KOVO-INVALID-PROBE y',
      `token=${SYNTHETIC_INVALID_BEARER_SENTINEL}`,
    ]
    for (const text of preserved) assert.equal(redact(text), text, `sentinel preserved verbatim: ${text}`)

    const leaked = ['real_secret_token_12345', 'kovo-invalid-probe-extended', 'kovo-invalid-probe_tail9876', 'abcdefghijkl12345']
    for (const token of leaked) {
      for (const text of [`Bearer ${token}`, `Authorization: Bearer ${token}`, `exactly "Authorization: Bearer ${token}".`, `{"authorization":"Bearer ${token}"}`]) {
        const out = redact(text)
        assert.ok(!out.includes(token.slice(-5)), `token tail must be redacted in ${JSON.stringify(text)} -> ${JSON.stringify(out)}`)
        assert.match(out, /\[redacted\]/)
      }
    }
    // A real secret on the same header line after the sentinel is still scrubbed.
    const mixed = redact(`Authorization: ${sentinel} Cookie: sid=abcdef1234567890`)
    assert.ok(mixed.startsWith(`Authorization: ${sentinel}`) && !mixed.includes('abcdef1234567890'), mixed)
  })

  // ---------------------------------------------------------------------------------------------------------------
  // 2. Next-Action Flight wire format in dossiers
  // ---------------------------------------------------------------------------------------------------------------

  const APP = 'https://app.example.test'
  const API = 'https://api.example.test'
  const CMS = 'https://cms.example.test'
  const WEB = 'https://web.example.test'
  const EDGE = 'https://preview.example.test'
  const HASH = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'

  const route = (origin: string, method: string, path: string): GridRoute => ({
    routeKey: `${origin} ${method} ${path}`, origin, method, pathTemplate: path, authSchemes: [], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
  })
  const lead = (id: string, origin: string, extra: Partial<CodeAuditHypothesis> = {}): CodeAuditHypothesis => ({
    id, origin, method: 'POST', pathTemplate: '/api/records', assetKey: 'identity_access', category: 'identity_access', priority: 94,
    summary: 'deterministic lead', leadSignal: 'confirmed_config_match', ...extra,
  })
  const assetOf = (origins: readonly string[]): CrownJewelAsset => ({
    assetId: 'asset_identity_access', category: 'identity_access', title: 'identity', origins, routes: origins.map(o => route(o, 'POST', '/settings')),
    principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 1,
  })

  test('C12-A Fix 2: Next-Action dossiers state the Server Action Flight wire format only when live leads exist', () => {
    const withActions = renderAssetOwnerSystemPrompt({
      asset: assetOf([APP]), principals: [], allowedOrigins: [APP], hasSourceTools: true,
      runtimeServerActions: [{ origin: APP, actionId: HASH, exportName: 'updateSettings', pagePath: '/settings' }],
    })
    assert.ok(withActions.includes(`Next-Action: ${HASH}`))
    assert.match(withActions, /ALWAYS send the exact 40-character hex hash in the Next-Action header/)
    assert.match(withActions, /40- or 42-hex/)
    assert.ok(withActions.includes('Accept: text/x-component'))
    assert.ok(withActions.includes('Content-Type: text/plain;charset=UTF-8'))
    assert.match(withActions, /JSON ARRAY of the positional arguments/)
    assert.ok(withActions.includes('[] for a 0-arg action') && withActions.includes('[{"key":"val"}]'))
    assert.match(withActions, /NEVER send a bare JSON object body \{\} with Content-Type: application\/json/)

    const plain = renderAssetOwnerSystemPrompt({ asset: assetOf([APP]), principals: [], allowedOrigins: [APP], hasSourceTools: true })
    assert.ok(!plain.includes('text/x-component') && !plain.includes('Flight wire format'), 'general prompts stay clean without Next-Action leads')
  })

  // ---------------------------------------------------------------------------------------------------------------
  // 3. Run-modified paths: only successful non-RPC writes lock out browser session refresh
  // ---------------------------------------------------------------------------------------------------------------

  const ex = (status: number, reqHeaders?: RunWriteExchangeRow['reqHeaders'], method = 'POST', pathAndQuery = '/'): RunWriteExchangeRow => ({
    origin: APP, method, pathAndQuery, status, ...(reqHeaders !== undefined ? { reqHeaders } : {}),
  })

  test('C12-A Fix 3: 4xx/5xx writes and case-variant Next-Action page RPCs never mark "/" modified', () => {
    for (const status of [400, 403, 404, 409, 422, 500, 502, 503, 504]) {
      assert.deepEqual(collectRunModifiedPaths([ex(status)]), [], `POST / -> ${status} must not mark "/" modified`)
    }
    for (const name of ['Next-Action', 'next-action', 'NEXT-ACTION', ' Next-action ']) {
      assert.deepEqual(collectRunModifiedPaths([ex(200, { [name]: HASH })]), [], `${JSON.stringify(name)} page RPC is not a document write`)
    }
    // Legacy / double-encoded header rows are still recognized case-insensitively.
    assert.ok(isPageRpcRequest({ reqHeaders: JSON.stringify({ 'NEXT-ACTION': HASH }) }))
    assert.ok(isPageRpcRequest({ reqHeaders: [['Next-Action', HASH]] }))
    assert.deepEqual(requestHeaderNames('not json'), [])
    assert.equal(isPageRpcRequest({ reqHeaders: { 'content-type': 'text/plain' } }), false)

    // Real successful non-RPC writes still lock the path out.
    assert.deepEqual(collectRunModifiedPaths([ex(200)]), [`${APP}/`])
    assert.deepEqual(collectRunModifiedPaths([ex(201, { 'content-type': 'application/json' })]), [`${APP}/`])
    assert.deepEqual(collectRunModifiedPaths([ex(302, JSON.stringify({ 'content-type': 'text/plain' }))]), [`${APP}/`])
    assert.deepEqual(collectRunModifiedPaths([ex(500), ex(200, { 'Next-Action': HASH }), ex(201, {}, 'PUT', '/profile')]), [`${APP}/profile`])
    assert.deepEqual(collectRunModifiedPaths([ex(200, {}, 'GET')]), [], 'read-only methods never modify')
  })

  // ---------------------------------------------------------------------------------------------------------------
  // 4. High-signal origin split ranking + cap
  // ---------------------------------------------------------------------------------------------------------------

  test('C12-A Fix 4: split candidates rank by SCA/high sibling-diff, then Next-Action routes, then surface', () => {
    // A 5-origin card: CMS (2 SCA leads), API (1 high sibling-diff), WEB (1 SCA, 1 Next-Action route), APP (1 SCA, big surface).
    const routes = [
      ...[CMS, API, WEB, EDGE].map(o => route(o, 'POST', '/api/records')),
      ...['/a', '/b', '/c', '/d'].map(p => route(APP, 'POST', p)),
    ]
    const hyps = [
      lead('cms1', CMS), lead('cms2', CMS), lead('api1', API, { leadSignal: 'high_sibling_diff', priority: 96 }), lead('web1', WEB), lead('app1', APP),
      lead('edge1', EDGE), lead('edge2', EDGE), lead('edge3', EDGE),
    ]
    const mk = () => ({ r: new Map([['identity_access', [...routes]]]), h: new Map([['identity_access', [...hyps]]]) })

    // Cap 2: the two strongest origins win (CMS by lead count, then WEB by live Next-Action routes over APP's larger surface).
    const two = mk()
    const split2 = splitHighSignalOrigins(two.r, two.h, 2, new Set([EDGE]), new Map([[WEB, 1]]))
    assert.deepEqual([...split2.values()].map(v => v.origin), [CMS, WEB])

    // Without Next-Action counts, APP's larger surface outranks the single-route API/WEB origins at equal lead count.
    const surf = mk()
    const splitSurface = splitHighSignalOrigins(surf.r, surf.h, 2, new Set([EDGE]))
    assert.deepEqual([...splitSurface.values()].map(v => v.origin), [CMS, APP])

    // Raised per-card cap: all four non-edge high-signal origins (CMS, WEB, APP AND the API auth-boundary origin) split.
    const four = mk()
    const split4 = splitHighSignalOrigins(four.r, four.h, 8, new Set([EDGE]), new Map([[WEB, 1]]))
    assert.equal(MAX_SPLITS_PER_SMALL_CARD, 4)
    assert.deepEqual([...split4.values()].map(v => v.origin), [CMS, WEB, APP, API])
    assert.ok(![...split4.values()].some(v => v.origin === EDGE), 'edge_protected origin never splits')
    assert.deepEqual(four.r.get('identity_access')!.map(r => r.origin), [EDGE], 'parent keeps the remaining origin')
  })

  test('C12-A Fix 4: distinct origins get a dedicated card before any origin repeats across categories', () => {
    const cats = ['identity_access', 'financial_ledger', 'documents_storage']
    const r = new Map<string, GridRoute[]>(cats.map(c => [c, [CMS, WEB, APP].map(o => route(o, 'POST', `/api/${c}`))]))
    // CMS is hot in every category (3 leads each); API's single high sibling-diff lead lives only in the last category.
    const h = new Map<string, CodeAuditHypothesis[]>(cats.map(c => [c, [lead(`${c}_c1`, CMS), lead(`${c}_c2`, CMS), lead(`${c}_c3`, CMS)]]))
    r.get('documents_storage')!.push(route(API, 'GET', '/api/documents_storage'))
    h.get('documents_storage')!.push(lead('api', API, { leadSignal: 'high_sibling_diff' }))
    const split = splitHighSignalOrigins(r, h, 2)
    assert.deepEqual([...split.values()].map(v => v.origin).sort(), [API, CMS].sort(), 'API auth-boundary origin is not starved by a repeat CMS split')
  })

  test('C12-A Fix 4: run-wide dedicated cap floor and triage wiring of live Next-Action counts', () => {
    assert.equal(MIN_DEDICATED_ORIGIN_SPLITS, 4)
    assert.equal(dedicatedOriginCap(8), 4)
    assert.equal(dedicatedOriginCap(6), 4, 'floor raises the cap above half the budget')
    assert.equal(dedicatedOriginCap(4), 2, 'always leaves category coverage slots')
    assert.equal(dedicatedOriginCap(3), 1)
    assert.equal(dedicatedOriginCap(1), 0)
    assert.equal(dedicatedOriginCap(20), 10)

    const routes = [CMS, WEB, APP, API, EDGE].map(o => route(o, 'POST', '/api/records'))
    const hyps = [lead('c', CMS), lead('w', WEB), lead('a', APP), lead('api', API, { leadSignal: 'high_sibling_diff' }), lead('e', EDGE)]
    const assets = triageCrownJewelAssets({
      routes, principals: [], codeAuditHypotheses: hyps, maxAssets: 6, edgeProtectedOrigins: [EDGE],
      runtimeServerActions: [{ origin: `${WEB}/` }],
    })
    const dedicated = assets.filter(a => a.category.includes('_origin_')).map(a => a.origins[0])
    assert.ok(dedicated.includes(API), `API auth-boundary origin earns a dedicated card: ${assets.map(a => a.assetId).join(', ')}`)
    assert.ok(!dedicated.includes(EDGE))
    assert.equal(dedicated.length, 4)
  })
})

// Consolidated from tests/v9-c9-route-redaction-and-nextaction.test.ts.
describe('static route sealing, Server Action page routes, and shared-origin lead order', () => {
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
      leadMarketEnabled: false,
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
})

// Consolidated from tests/v9-ca-w2-xff-static-triage-cache.test.ts.
describe('XFF rate-limit promotion, negative-cache keys, and triage fairness', () => {
  /**
   * CA-W2 (xff / static / triage / cache) class-level guards:
   *  1. `trust_proxy_rate_limit_bypass` is promoted deterministically even at `severity: 'medium'` and carries an XFF
   *     control-vs-variant hint; static extraction sees inline / factory limiters, keyers reading `x-forwarded-for`
   *     (with or without `trust proxy`), call-site keyed limiters, and anchors on a business route (never `/health`).
   *  2. `ProxyGrid` negative cache distinguishes `X-Forwarded-For` values and webhook signature headers, and never caches a
   *     denial carrying rate-limit response headers.
   *  3. `asset-triage` keeps a high-signal lead on an unmapped origin in its own pinned card.
   *  4. White-box hypothesis selection never lets one large app starve smaller apps.
   * Synthetic, generic fixtures only (reserved `example.test` origins, RFC 5737 documentation IPs).
   */

  const lines = (...l: string[]): string => `${l.join('\n')}\n`

  function withApp<T>(deps: Record<string, string>, files: Record<string, string>, fn: (m: StaticRouteMatrix) => T): T {
    const root = mkdtempSync(join(tmpdir(), 'kovo-ca-w2-xff-'))
    try {
      const put = (rel: string, content: string): void => { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), content, 'utf8') }
      put('package.json', JSON.stringify({ name: 'svc', dependencies: deps }))
      for (const [rel, content] of Object.entries(files)) put(rel, content)
      const app = detectWorkspaceApps(root, 'svc').apps[0]
      assert.ok(app, 'single-app repo detected')
      return fn(buildStaticRouteMatrix(app))
    } finally { rmSync(root, { recursive: true, force: true }) }
  }

  const xffAnomalies = (m: StaticRouteMatrix) => m.anomalies.filter(a => a.type === 'trust_proxy_rate_limit_bypass')

  // ---------------------------------------------------------------------------------------------------------------------
  // 1. Static detection + deterministic promotion
  // ---------------------------------------------------------------------------------------------------------------------

  test('static: inline app.use(rateLimit({...keyPrefix})) + trust proxy -> IP limiter, anchored on a business route (not /health)', () => {
    withApp({ express: '4', 'express-rate-limit': '7' }, {
      'src/index.ts': lines(
        `import express from 'express'`,
        `import rateLimit from 'express-rate-limit'`,
        `const app = express()`,
        `app.set('trust proxy', true)`,
        `app.get('/health', (req, res) => res.json({ ok: true }))`,
        `app.use(rateLimit({ windowMs: 60000, max: 5, keyPrefix: 'rl:' }))`,
        `app.get('/api/items/:id', (req, res) => res.json({}))`,
        `app.post('/api/contact', (req, res) => res.json({}))`,
        `app.listen(8080)`,
      ),
    }, m => {
      assert.ok(m.appSignals.some(s => s.code === 'ip_rate_limiter'), 'inline limiter classified (keyPrefix is namespacing, not custom keying)')
      assert.ok(!m.appSignals.some(s => s.code === 'rate_limiter_custom_key'))
      const xff = xffAnomalies(m)
      assert.equal(xff.length, 1)
      assert.equal(xff[0]!.path, '/api/contact')
      assert.deepEqual(xff[0]!.missingGuards, ['trusted_proxy_hop_count'])
    })
  })

  test('static: keyGenerator reading x-forwarded-for fires WITHOUT trust proxy; a user-id keyer behind trust proxy never fires', () => {
    withApp({ express: '4', 'express-rate-limit': '7' }, {
      'src/index.ts': lines(
        `import express from 'express'`,
        `import rateLimit from 'express-rate-limit'`,
        `const app = express()`,
        `const limiter = rateLimit({ windowMs: 60000, max: 5, keyGenerator: (req) => String(req.headers['x-forwarded-for'] ?? 'anon') })`,
        `app.post('/api/login', limiter, (req, res) => res.json({}))`,
        `app.listen(8080)`,
      ),
    }, m => {
      assert.ok(m.appSignals.some(s => s.code === 'ip_rate_limiter' && s.detail === 'xff_keyer'))
      const xff = xffAnomalies(m)
      assert.equal(xff.length, 1)
      assert.equal(xff[0]!.path, '/api/login')
      assert.deepEqual(xff[0]!.missingGuards, ['trusted_client_ip_source'])
      assert.equal(xff[0]!.suggestedAuthState, 'anonymous_spoofed_forwarded_for')
    })
    withApp({ express: '4', 'express-rate-limit': '7' }, {
      'src/index.ts': lines(
        `import express from 'express'`,
        `import rateLimit from 'express-rate-limit'`,
        `const app = express()`,
        `app.set('trust proxy', true)`,
        `function userKey(req) { return String(req.user?.id ?? 'anon') }`,
        `const limiter = rateLimit({ windowMs: 60000, max: 5, keyGenerator: userKey })`,
        `app.post('/api/login', limiter, (req, res) => res.json({}))`,
        `app.listen(8080)`,
      ),
    }, m => {
      assert.ok(m.appSignals.some(s => s.code === 'rate_limiter_custom_key'))
      assert.equal(xffAnomalies(m).length, 0, 'custom non-IP keyer is precision-safe')
    })
  })

  test('static: factory-returned limiter and call-site keyed limiter reading x-forwarded-for are both detected', () => {
    withApp({ express: '4', 'express-rate-limit': '7' }, {
      'src/limits.ts': lines(
        `import rateLimit from 'express-rate-limit'`,
        `export function makeLimiter(max: number) { return rateLimit({ windowMs: 60000, max }) }`,
      ),
      'src/index.ts': lines(
        `import express from 'express'`,
        `import { makeLimiter } from './limits'`,
        `const app = express()`,
        `app.set('trust proxy', true)`,
        `app.post('/api/reset', makeLimiter(3), (req, res) => res.json({}))`,
        `app.listen(8080)`,
      ),
    }, m => {
      assert.ok(m.appSignals.some(s => s.code === 'ip_rate_limiter' && s.file.endsWith('limits.ts')), 'factory return classified')
      assert.equal(xffAnomalies(m).length, 1)
    })
    withApp({ hono: '4', '@upstash/ratelimit': '2' }, {
      'src/index.ts': lines(
        `import { Hono } from 'hono'`,
        `import { Ratelimit } from '@upstash/ratelimit'`,
        `const ratelimit = new Ratelimit({ redis: {} as any, limiter: Ratelimit.slidingWindow(5, '60 s') })`,
        `const app = new Hono()`,
        `app.post('/api/signup', async (c) => {`,
        `  const ip = c.req.header('x-forwarded-for') ?? 'anon'`,
        `  const { success } = await ratelimit.limit(ip)`,
        `  return success ? c.json({ ok: true }) : c.json({ error: 'slow down' }, 429)`,
        `})`,
        `export default app`,
      ),
    }, m => {
      assert.ok(m.appSignals.some(s => s.code === 'ip_rate_limiter' && s.detail === 'xff_keyer'), 'call-site XFF keyer detected')
      assert.equal(xffAnomalies(m).length, 1)
    })
  })

  test('promotion: trust_proxy_rate_limit_bypass promotes at medium severity with an XFF hint and classifies as a corroborated XFF lead', () => {
    const promoted = promoteDeterministicHypotheses({
      units: [{ appId: 'svc', relRoot: '', name: 'svc' }],
      guardAnomalies: [
        { appId: 'svc', kind: 'trust_proxy_rate_limit_bypass', severity: 'medium', method: 'POST', path: '/api/login', file: 'src/index.ts', line: 4, missingGuards: ['trusted_proxy_hop_count'], authState: 'anon' },
        { appId: 'svc', kind: 'missing_admin_vs_siblings', severity: 'medium', method: 'POST', path: '/api/roles', file: 'src/index.ts', line: 9, missingGuards: ['requireAdmin'] },
      ],
      allowedOrigins: ['https://api.example.test'],
    })
    assert.equal(promoted.length, 1, 'medium XFF lead promoted; unrelated medium sibling kind still gated')
    const h = promoted[0]!
    assert.equal(h.anomalyKind, 'trust_proxy_rate_limit_bypass')
    assert.equal(h.evidenceSource, 'sibling_diff')
    assert.deepEqual(h.verificationHint?.requiredHeaders, ['X-Forwarded-For'])
    assert.ok(h.verificationHint?.controlVsVariant?.includes('verify_corroborated'))
    assert.equal(corroboratedLeadKind(h), 'xff_ratelimit_bypass')
    assert.equal(isHighSignalHypothesis(h), true)
  })

  // ---------------------------------------------------------------------------------------------------------------------
  // 2. ProxyGrid negative cache: variant headers + rate-limit responses
  // ---------------------------------------------------------------------------------------------------------------------

  const ORIGIN = 'https://api.example.test'
  function gridWithRoute(pathTemplate: string): { grid: ProxyGrid; route: GridRoute } {
    const grid = new ProxyGrid()
    const route: GridRoute = { routeKey: `POST ${ORIGIN}${pathTemplate}`, origin: ORIGIN, method: 'POST', pathTemplate, authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true }
    grid.upsertRoute(route)
    return { grid, route }
  }
  let seq = 0
  const observe = (grid: ProxyGrid, route: GridRoute, status: number, extra: { requestHeaders?: Record<string, string>; responseHeaders?: Record<string, string> } = {}): void => {
    seq += 1
    grid.recordObservation({ routeKey: route.routeKey, credentialKey: 'anon', status, stateEpoch: grid.getStateEpoch(), exchangeId: `ex_${seq}`, observedAt: seq, ...extra })
  }
  const lookup = (grid: ProxyGrid, route: GridRoute, requestHeaders?: Record<string, string>): boolean =>
    grid.negativeCache.checkNegativeCache({ origin: route.origin, method: route.method, pathTemplate: route.pathTemplate, credentialKey: 'anon', ...(requestHeaders ? { requestHeaders } : {}) }, grid.getStateEpoch()).hit

  test('ProxyGrid: X-Forwarded-For values are distinct negative-cache keys (normalized), the plain control stays cached', () => {
    const { grid, route } = gridWithRoute('/api/login')
    observe(grid, route, 401)
    assert.equal(lookup(grid, route), true, 'plain control denial still short-circuits')
    assert.equal(lookup(grid, route, { 'X-Forwarded-For': '203.0.113.7' }), false, 'spoofed variant reaches the wire')
    observe(grid, route, 401, { requestHeaders: { 'X-Forwarded-For': '203.0.113.7' } })
    assert.equal(lookup(grid, route, { 'x-forwarded-for': ' 203.0.113.7 ' }), true, 'same normalized XFF value is the same proof')
    assert.equal(lookup(grid, route, { 'X-Forwarded-For': '198.51.100.9' }), false, 'a fresh XFF value is a new probe')
    const tag = negativeCacheHeaderDigest({ 'X-Forwarded-For': '203.0.113.7', 'Stripe-Signature': 't=1,v1=00' })
    assert.match(tag, /^[0-9a-f]{16}$/, 'bounded fixed-width digest')
    assert.ok(!tag.includes('203.0.113.7') && !tag.includes('v1=00'), 'header values never enter the key in clear')
    assert.equal(negativeCacheHeaderDigest({ Accept: 'application/json' }), '')
  })

  test('ProxyGrid: webhook signature header variants never short-circuit on a prior unsigned / differently-signed denial', () => {
    const { grid, route } = gridWithRoute('/webhooks/events')
    observe(grid, route, 401)
    for (const name of ['Stripe-Signature', 'X-Hub-Signature-256', 'X-Hub-Signature', 'Svix-Signature', 'X-Webhook-Signature']) {
      assert.equal(lookup(grid, route, { [name]: 'sig-a' }), false, `${name} variant reaches the wire`)
      observe(grid, route, 401, { requestHeaders: { [name]: 'sig-a' } })
      assert.equal(lookup(grid, route, { [name]: 'sig-a' }), true, `${name} identical retry is cached`)
      assert.equal(lookup(grid, route, { [name]: 'sig-b' }), false, `${name} different value is a new probe`)
    }
  })

  test('ProxyGrid: 401/403/404 carrying RateLimit / X-RateLimit-* / Retry-After headers are never negative-cached (route stays open)', () => {
    for (const [header, status] of [['RateLimit-Remaining', 401], ['X-RateLimit-Remaining', 403], ['RateLimit', 404], ['Retry-After', 401]] as const) {
      const { grid, route } = gridWithRoute(`/api/limited-${status}`)
      observe(grid, route, status, { responseHeaders: { [header]: '3' } })
      assert.equal(lookup(grid, route), false, `${header} on ${status} not cached`)
      observe(grid, route, status)
      assert.equal(lookup(grid, route), false, 'a route that answered with rate-limit headers never short-circuits later')
    }
    const { grid, route } = gridWithRoute('/api/plain')
    observe(grid, route, 403, { responseHeaders: { 'Content-Type': 'application/json' } })
    assert.equal(lookup(grid, route), true, 'ordinary denial still cached')
  })

  // ---------------------------------------------------------------------------------------------------------------------
  // 3. Asset triage: unmapped high-signal origin keeps a dedicated, pinned card
  // ---------------------------------------------------------------------------------------------------------------------

  test('asset-triage: high-signal lead on an unmapped origin gets its own pinned card (not card #0) despite 12 lead-heavy cards', () => {
    const app = 'https://app.example.test', hooks = 'https://hooks.example.test'
    const stems = ['widgets', 'gadgets', 'sprockets', 'gizmos', 'doohickeys', 'contraptions', 'trinkets', 'baubles', 'knickknacks', 'thingamajigs', 'whatsits', 'oddments']
    const routes: GridRoute[] = stems.flatMap(s => ['GET', 'POST'].map(method => ({
      routeKey: `${method} ${app}/api/${s}`, origin: app, method, pathTemplate: `/api/${s}`, authSchemes: [], isMutation: method === 'POST', isAuthInfra: false, authoritative: true,
    })))
    const hyps: CodeAuditHypothesis[] = stems.flatMap(s => Array.from({ length: 20 }, (_, i) => ({
      id: `llm_${s}_${i}`, origin: app, method: 'POST', pathTemplate: `/api/${s}`, priority: 80, summary: `llm lead ${s} ${i}`,
    })))
    // Route-less confirmed SCA x config lead (no grid route / category of its own) bound to an origin with no live routes.
    const strong: CodeAuditHypothesis = {
      id: 'det_sca_hooks', origin: hooks, file: 'services/relay/package.json', assetKey: 'identity_access', priority: 98, summary: 'confirmed config match on relay host', leadSignal: 'confirmed_config_match',
    }
    const assets = triageCrownJewelAssets({ routes, principals: [], codeAuditHypotheses: [...hyps, strong], maxAssets: 8 })
    assert.equal(assets.length, 8)
    const owner = assets.filter(a => (a.codeAuditHypotheses ?? []).some(h => h.id === strong.id))
    assert.equal(owner.length, 1)
    assert.deepEqual(owner[0]!.origins, [hooks], 'dedicated to the high-signal origin')
    assert.ok(owner[0]!.category.startsWith('domain_misc_'))
    assert.ok(!(assets[0]!.codeAuditHypotheses ?? []).some(h => h.id === strong.id) || assets[0] === owner[0], 'never dumped on the top card')
  })

  // ---------------------------------------------------------------------------------------------------------------------
  // 4. Hypothesis selection fairness
  // ---------------------------------------------------------------------------------------------------------------------

  const dossier = (appId: string, i: number, priority: number, det = false): CodeGuidedHypothesis => ({
    id: `${appId}_${i}`, appId, summary: `${appId} lead ${i}`, priority, file: `apps/${appId}/src/f${i}.ts`, line: 1, routeOrAction: `POST /${appId}/r${i}`,
    evidenceSource: det ? 'sibling_diff' : 'llm_audit', ...(det ? { anomalyKind: 'missing_auth_vs_siblings' } : {}),
  })

  test('selection: one prolific app cannot starve six smaller apps (LLM fill capped at 30% of the total cap while others wait)', () => {
    const big = Array.from({ length: 60 }, (_, i) => dossier('big', i, 95))
    const small = ['a', 'b', 'c', 'd', 'e', 'f'].flatMap(app => [dossier(app, 0, 70), dossier(app, 1, 69)])
    const { hypotheses, perApp } = deduplicateAndSelectDossiers([...big, ...small], 20, true, 0)
    assert.equal(hypotheses.length, 20)
    for (const app of ['a', 'b', 'c', 'd', 'e', 'f']) assert.equal(perApp[app], 2, `${app} keeps both leads`)
    assert.equal(perApp.big, 8, 'big app holds its 30% share plus only true leftovers')
  })

  test('selection: deterministic reservation is fair too, and a lone app still absorbs leftovers', () => {
    const det = [...Array.from({ length: 20 }, (_, i) => dossier('big', i, 96, true)), ...[0, 1, 2].map(i => dossier('small', i, 90, true))]
    const { perApp } = deduplicateAndSelectDossiers(det, 10, true, det.length)
    assert.equal(perApp.small, 3, 'small app deterministic leads survive a 20-lead app')
    assert.equal(perApp.big, 7)
    const solo = selectWithPerKeyFloor([...Array.from({ length: 12 }, (_, i) => ({ k: 'x', i })), { k: 'y', i: 0 }], 10, v => v.k, { maxKeyShare: 0.3 })
    assert.equal(solo.length, 10, 'share cap never leaves slots empty')
    assert.equal(solo.filter(v => v.k === 'y').length, 1)
    const legacy = selectWithPerKeyFloor(Array.from({ length: 12 }, (_, i) => ({ k: i < 10 ? 'x' : 'y', i })), 5, v => v.k)
    assert.deepEqual(legacy.map(v => v.i), [0, 1, 2, 3, 10], 'no maxKeyShare -> unchanged floor + rank fill')
  })
})

// Consolidated from tests/v9-ca-sentinel-and-corrob-hints.test.ts.
describe('anon sentinel and corroborated-verify prompt hints', () => {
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
      {
        using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
        await runOption7V9Engine({
          leadMarketEnabled: false,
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
      {
        using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
        await runOption7V9Engine({
          leadMarketEnabled: false,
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
        leadMarketEnabled: false,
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
})

// Consolidated from tests/v9-2persona-idor-prompts.test.ts.
describe('two-persona IDOR prompting, nudge, and control hint', () => {
  /**
   * Stream 2B behavioral tests (Audit #8 D3 & D4 — 2-Persona IDOR Prompting, Nudge & Control Hint):
   *   1. `renderAssetOwnerSystemPrompt` / `renderCrossAccountIdorRecipe` renders the concrete
   *      Cross-Account IDOR pair recipe when >= 2 non-elevated named personas share a live origin,
   *      omits it when 0 or 1 eligible personas exist (or origins are disjoint), and documents that
   *      open self-registration (201) alone is not a finding unless chained.
   *   2. Per-branch unused second-persona nudge (`createBranchSecondPersonaTracker` + live
   *      `runOption7V9Engine`) fires once when persona A completes a 2xx mutation while persona B
   *      has 0 sends in the branch, stays silent once B sends (before or in the same turn), and
   *      respects per-origin `originAllowlist`.
   *   3. `buildVerifyRecoveryHint` / `buildMissingDeniedControlHint` aligns with the real
   *      `compileCausalReplayDraft` `pairControl` contract (accepts `anon` OR same-`principalId`
   *      denied control, never a different named persona) and surfaces through live `verify_chain`.
   *
   * Strictly behavioral with synthetic benign fixtures; zero source-text regex assertions.
   */

  const ORIGIN_A = 'https://app.example.test'
  const ORIGIN_B = 'https://hub.example.test'

  const makeRoute = (origin: string, method: string, pathTemplate: string): GridRoute => ({
    routeKey: `${origin} ${method} ${pathTemplate}`,
    origin,
    method,
    pathTemplate,
    authSchemes: ['cookie'],
    isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method),
    isAuthInfra: false,
    authoritative: true,
  })

  const ANON: GridPrincipal = {
    id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false,
  }
  const USER_A: GridPrincipal = {
    id: 'user-a', tenantId: 'unresolved', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN_A],
  }
  const USER_B: GridPrincipal = {
    id: 'user-b', tenantId: 'unresolved', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN_A],
  }
  const ADMIN_A: GridPrincipal = {
    id: 'admin-a', tenantId: 'org_a', role: 'admin', privilegeTier: 'high', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN_A],
  }
  const REVOKED_USER: GridPrincipal = {
    id: 'revoked-user', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'revoked', multiTenant: false, originAllowlist: [ORIGIN_A],
  }
  const MULTI_TENANT: GridPrincipal = {
    id: 'dual-member', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true, originAllowlist: [ORIGIN_A],
  }

  const makeAsset = (origins: readonly string[], routes: readonly GridRoute[], principals: readonly GridPrincipal[]): CrownJewelAsset => ({
    assetId: 'asset_private_notes',
    category: 'documents_storage',
    title: 'Private Notes',
    origins,
    routes,
    principals,
    invariants: [
      { id: 'inv_tenant', kind: 'tenant_isolation', targetRouteKeys: routes.map(r => r.routeKey), requiredEvidence: ['control', 'variant'], priority: 95 },
    ],
    crossServiceSecretFlows: [],
    asymmetryCount: 0,
    score: 90,
  })

  describe('Stream 2B-1: prompt-views Cross-Account IDOR recipe & open self-registration note', () => {
    test('renders cross-account pair recipe when >= 2 non-elevated named personas share a live origin', () => {
      const principals = [ANON, USER_A, USER_B]
      const routes = [makeRoute(ORIGIN_A, 'POST', '/api/notes'), makeRoute(ORIGIN_A, 'GET', '/api/notes/:id')]
      const prompt = renderAssetOwnerSystemPrompt({
        asset: makeAsset([ORIGIN_A], routes, principals),
        principals,
        allowedPrincipalIds: ['anon', 'user-a', 'user-b'],
        allowedOrigins: [ORIGIN_A],
      })

      assert.ok(prompt.includes("Cross-Account IDOR pair ('user-a' -> 'user-b')"), `expected cross-account pair header in prompt:\n${prompt}`)
      assert.ok(prompt.includes("as 'user-a' (POST/PUT)"), 'recipe must instruct creating/owning a resource as persona A')
      assert.ok(prompt.includes("as 'user-b'"), 'recipe must instruct accessing the recorded ID as persona B')
      assert.ok(prompt.includes("'anon' returns 401/403"), 'recipe must include anon 401/403 check')
      assert.ok(prompt.includes("verify_chain on the 2xx response from 'user-b'"), 'recipe must instruct calling verify_chain on B 2xx')
      assert.ok(
        prompt.includes('Open self-registration (201) alone is not a finding unless chained (register -> login -> access a denied protected route).'),
        'operating rules must clarify that open self-registration alone is not a finding',
      )
    })

    test('omits cross-account pair recipe when 0 or 1 eligible non-elevated named personas exist or origins are disjoint', () => {
      const routes = [makeRoute(ORIGIN_A, 'POST', '/api/notes')]
      const renderFor = (principals: readonly GridPrincipal[], liveOrigins: readonly string[] = [ORIGIN_A]): string =>
        renderAssetOwnerSystemPrompt({
          asset: makeAsset(liveOrigins, routes, principals),
          principals,
          allowedPrincipalIds: principals.map(p => p.id),
          allowedOrigins: liveOrigins,
        })

      assert.equal(renderFor([ANON]).includes('Cross-Account IDOR pair'), false, '0 named personas must omit recipe')
      assert.equal(renderFor([ANON, USER_A]).includes('Cross-Account IDOR pair'), false, '1 named persona must omit recipe')
      assert.equal(renderFor([ANON, USER_A, ADMIN_A]).includes('Cross-Account IDOR pair'), false, 'elevated admin must not count as 2nd non-elevated persona')
      assert.equal(renderFor([ANON, USER_A, REVOKED_USER]).includes('Cross-Account IDOR pair'), false, 'revoked persona must not count as 2nd active persona')
      assert.equal(renderFor([ANON, USER_A, MULTI_TENANT]).includes('Cross-Account IDOR pair'), false, 'multi-tenant persona must not count as single-tenant peer')

      const sameAccountAlias: GridPrincipal = { ...USER_A, id: 'user-a__alt' }
      assert.equal(renderFor([ANON, USER_A, sameAccountAlias]).includes('Cross-Account IDOR pair'), false, 'same-account alias handles must not pair with each other')

      const userBOtherOrigin: GridPrincipal = { ...USER_B, originAllowlist: [ORIGIN_B] }
      assert.equal(renderFor([ANON, USER_A, userBOtherOrigin], [ORIGIN_A, ORIGIN_B]).includes('Cross-Account IDOR pair'), false, 'disjoint originAllowlists must omit recipe')
      assert.equal(renderCrossAccountIdorRecipe([ANON, USER_A, { ...USER_B, originAllowlist: [] }], [ORIGIN_A]), undefined, 'empty originAllowlist must be excluded')
    })

    test('orders write-capable persona ahead of read-only viewer as creator <A>', () => {
      const viewerA: GridPrincipal = { id: 'viewer-a', tenantId: 't1', role: 'viewer', privilegeTier: 'low', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN_A] }
      const memberB: GridPrincipal = { id: 'member-b', tenantId: 't2', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN_A] }
      const recipe = renderCrossAccountIdorRecipe([ANON, viewerA, memberB], [ORIGIN_A])
      assert.ok(recipe?.includes("Cross-Account IDOR pair ('member-b' -> 'viewer-a')"), `expected write-capable member-b as <A>, got: ${recipe}`)
    })
  })

  describe('Stream 2B-2: per-branch unused second-persona nudge', () => {
    test('pure tracker fires once after A completes a 2xx mutation while B has 0 sends, and stays silent otherwise', () => {
      const tracker = createBranchSecondPersonaTracker({
        principals: [ANON, USER_A, USER_B],
        allowedPrincipalIds: ['anon', 'user-a', 'user-b'],
      })

      // GET 200 or failed POST 403 must not trigger nudge.
      tracker.observe({ tool: 'http_send', principalId: 'user-a', origin: ORIGIN_A, method: 'GET', path: '/api/notes' }, JSON.stringify({ status: 200, wireSent: true, exchangeId: 'ex_1' }))
      tracker.observe({ tool: 'http_send', principalId: 'user-a', origin: ORIGIN_A, method: 'POST', path: '/api/notes', }, JSON.stringify({ status: 403, wireSent: true, exchangeId: 'ex_2' }))
      tracker.observe({ tool: 'http_send', principalId: 'user-a', origin: ORIGIN_A, method: 'POST', path: '/api/notes' }, JSON.stringify({ status: 201, wireSent: false, exchangeId: 'ex_cached' }))
      assert.equal(tracker.consumeNudge(), undefined, 'must stay silent before a wire-sent 2xx mutation')

      // Wire-sent 2xx mutation by user-a triggers once.
      tracker.observe({ tool: 'http_send', principalId: 'user-a', origin: ORIGIN_A, method: 'POST', path: '/api/notes' }, JSON.stringify({ status: 201, wireSent: true, exchangeId: 'ex_3' }))
      const nudge = tracker.consumeNudge()
      assert.ok(typeof nudge === 'string' && nudge.startsWith('Cross-account nudge:'), `expected cross-account nudge, got: ${nudge}`)
      assert.ok(nudge.includes("'user-a'") && nudge.includes("'user-b'") && nudge.includes('POST /api/notes'), nudge)
      assert.equal(tracker.consumeNudge(), undefined, 'nudge must fire at most once per branch')

      // Once B has sent any wire request before A mutates, nudge stays silent.
      const trackerWithB = createBranchSecondPersonaTracker({
        principals: [ANON, USER_A, USER_B],
        allowedPrincipalIds: ['anon', 'user-a', 'user-b'],
      })
      trackerWithB.observe({ tool: 'http_send', principalId: 'user-b', origin: ORIGIN_A, method: 'GET', path: '/api/notes' }, JSON.stringify({ status: 403, wireSent: true, exchangeId: 'ex_b1' }))
      trackerWithB.observe({ tool: 'http_send', principalId: 'user-a', origin: ORIGIN_A, method: 'POST', path: '/api/notes' }, JSON.stringify({ status: 201, wireSent: true, exchangeId: 'ex_a1' }))
      assert.equal(trackerWithB.consumeNudge(), undefined, 'must stay silent once persona B already sent in this branch')
    })

    test('live runOption7V9Engine emits unused second-persona nudge once after A mutates with 0 B sends, and omits once B sends', async () => {
      const origin = 'http://127.0.0.1:43211'
      const userA: GridPrincipal = { ...USER_A, originAllowlist: [origin] }
      const userB: GridPrincipal = { ...USER_B, originAllowlist: [origin] }
      const routes = [makeRoute(origin, 'POST', '/api/notes'), makeRoute(origin, 'GET', '/api/notes/:id')]

      const seenNudgesWhenBUnused: string[] = []
      await runOption7V9Engine({
        leadMarketEnabled: false,
        runId: 'run_2persona_nudge_fires',
        allowedOrigins: [origin],
        routes,
        principals: [ANON, userA, userB],
        maxAssets: 1,
        assetConcurrency: 1,
        maxTurnsPerBranch: 6,
        transport: async req => ({
          status: req.method === 'POST' ? 201 : 200,
          exchangeId: `wire_${req.principalId}_${req.method}`,
          bodyText: JSON.stringify({ id: 'note_42', owner: req.principalId }),
        }),
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: async req => {
          for (const m of req.messages) {
            if (m.role === 'user' && m.content.startsWith('Cross-account nudge:') && !seenNudgesWhenBUnused.includes(m.content)) {
              seenNudgesWhenBUnused.push(m.content)
            }
          }
          if (req.turn === 1) return [{ tool: 'http_send', principalId: 'user-a', origin, method: 'POST', path: '/api/notes', body: '{"title":"private"}' }]
          if (req.turn === 2) return [{ tool: 'http_send', principalId: 'user-a', origin, method: 'POST', path: '/api/notes', body: '{"title":"second"}' }]
          if (req.turn === 3) return [{ tool: 'http_send', principalId: 'user-a', origin, method: 'GET', path: '/api/notes' }]
          return [{ tool: 'complete', summary: 'done' }]
        },
      })

      assert.equal(seenNudgesWhenBUnused.length, 1, `expected exactly 1 cross-account nudge, got: ${JSON.stringify(seenNudgesWhenBUnused)}`)
      assert.ok(seenNudgesWhenBUnused[0]!.includes("'user-a'") && seenNudgesWhenBUnused[0]!.includes("'user-b'"), seenNudgesWhenBUnused[0])
      assert.ok(seenNudgesWhenBUnused[0]!.includes('POST /api/notes') && seenNudgesWhenBUnused[0]!.includes('verify_chain'), seenNudgesWhenBUnused[0])

      // Same-turn send by B OR prior send by B keeps the nudge completely silent.
      const seenNudgesWhenBSent: string[] = []
      await runOption7V9Engine({
        runId: 'run_2persona_nudge_silent',
        allowedOrigins: [origin],
        routes,
        principals: [ANON, userA, userB],
        maxAssets: 1,
        assetConcurrency: 1,
        maxTurnsPerBranch: 5,
        transport: async req => ({
          status: req.method === 'POST' ? 201 : 200,
          exchangeId: `wire_${req.principalId}_${req.method}`,
          bodyText: JSON.stringify({ id: 'note_99' }),
        }),
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: async req => {
          for (const m of req.messages) {
            if (m.role === 'user' && m.content.startsWith('Cross-account nudge:')) seenNudgesWhenBSent.push(m.content)
          }
          if (req.turn === 1) return [{ tool: 'http_send', principalId: 'user-a', origin, method: 'POST', path: '/api/notes', body: '{"title":"private"}' }]
          if (req.turn === 2) return [{ tool: 'http_send', principalId: 'user-b', origin, method: 'GET', path: '/api/notes/note_99' }]
          if (req.turn === 3) return [{ tool: 'http_send', principalId: 'user-a', origin, method: 'GET', path: '/api/notes' }]
          return [{ tool: 'complete', summary: 'done' }]
        },
      })
      assert.equal(seenNudgesWhenBSent.length, 0, `expected 0 nudges once user-b has sent, got: ${JSON.stringify(seenNudgesWhenBSent)}`)

      // Disjoint originAllowlist for B must NOT emit an impossible nudge on A's origin.
      const seenNudgesDisjointOrigin: string[] = []
      await runOption7V9Engine({
        runId: 'run_2persona_nudge_disjoint_origin',
        allowedOrigins: [origin],
        routes,
        principals: [ANON, userA, { ...USER_B, originAllowlist: [ORIGIN_B] }],
        maxAssets: 1,
        assetConcurrency: 1,
        maxTurnsPerBranch: 4,
        transport: async () => ({ status: 201, exchangeId: 'wire_disjoint', bodyText: '{"id":"note_7"}' }),
        verifier: async () => ({ verified: false, reason: 'unused' }),
        turnDriver: async req => {
          for (const m of req.messages) {
            if (m.role === 'user' && m.content.startsWith('Cross-account nudge:')) seenNudgesDisjointOrigin.push(m.content)
          }
          if (req.turn === 1) return [{ tool: 'http_send', principalId: 'user-a', origin, method: 'POST', path: '/api/notes', body: '{}' }]
          if (req.turn === 2) return [{ tool: 'http_send', principalId: 'user-a', origin, method: 'POST', path: '/api/notes', body: '{}' }]
          return [{ tool: 'complete', summary: 'done' }]
        },
      })
      assert.equal(seenNudgesDisjointOrigin.length, 0, 'must not nudge for a persona not allowlisted on the mutated origin')
    })
  })

  describe('Stream 2B-3: buildVerifyRecoveryHint aligns with real autocompiler control contract', () => {
    test('recovery hint teaches anon OR same-principalId denied control and matches compileCausalReplayDraft pairControl', () => {
      const hint = buildVerifyRecoveryHint('Missing clean denied control (401/403/404) on GET /api/notes/note_42')
      assert.equal(hint, buildMissingDeniedControlHint())
      assert.ok(hint?.includes("'anon'"), `expected anon guidance: ${hint}`)
      assert.ok(hint?.includes('SAME principalId'), `expected SAME principalId guidance: ${hint}`)
      assert.ok(hint?.includes('401/403/404') && hint.includes('BEFORE calling verify_chain'), `expected pre-verify 401/403/404 guidance: ${hint}`)
      assert.equal(hint?.includes('lower-privilege / cross-tenant persona'), false, `old drifted guidance must be gone: ${hint}`)

      // Contract parity against real `compileCausalReplayDraft`:
      // (a) Prior anon 401 pairs as observed control for user-b terminal.
      const withAnonControl = compileCausalReplayDraft({
        brokerExchanges: [
          { exchangeId: 'ex_1', seq: 1, timestamp: 1000, origin: ORIGIN_A, method: 'GET', path: '/api/notes/note_42', status: 401, personaId: 'anon' },
          { exchangeId: 'ex_2', seq: 2, timestamp: 2000, origin: ORIGIN_A, method: 'GET', path: '/api/notes/note_42', status: 200, personaId: 'user-b', responseJson: { id: 'note_42' } },
        ],
        capabilityNodes: [],
        terminalExchangeId: 'ex_2',
      })
      assert.equal(withAnonControl.control.source, 'observed')
      assert.equal(withAnonControl.control.exchangeId, 'ex_1')

      // (b) Prior SAME principalId (user-b) 403 on forbidden sibling pairs as observed control.
      const withSameActorControl = compileCausalReplayDraft({
        brokerExchanges: [
          { exchangeId: 'ex_1', seq: 1, timestamp: 1000, origin: ORIGIN_A, method: 'GET', path: '/api/notes/note_forbidden', status: 403, personaId: 'user-b' },
          { exchangeId: 'ex_2', seq: 2, timestamp: 2000, origin: ORIGIN_A, method: 'GET', path: '/api/notes/note_42', status: 200, personaId: 'user-b', responseJson: { id: 'note_42' } },
        ],
        capabilityNodes: [],
        terminalExchangeId: 'ex_2',
      })
      assert.equal(withSameActorControl.control.source, 'observed')
      assert.equal(withSameActorControl.control.exchangeId, 'ex_1')

      // (c) Prior DIFFERENT named persona (user-c) 403 is rejected by requireSameActor (falls back to synthesized) —
      // proving why the old "lower-privilege / cross-tenant persona" hint was drifted.
      const withOtherPersonaControl = compileCausalReplayDraft({
        brokerExchanges: [
          { exchangeId: 'ex_1', seq: 1, timestamp: 1000, origin: ORIGIN_A, method: 'GET', path: '/api/notes/note_42', status: 403, personaId: 'user-c' },
          { exchangeId: 'ex_2', seq: 2, timestamp: 2000, origin: ORIGIN_A, method: 'GET', path: '/api/notes/note_42', status: 200, personaId: 'user-b', responseJson: { id: 'note_42' } },
        ],
        capabilityNodes: [],
        terminalExchangeId: 'ex_2',
      })
      assert.equal(withOtherPersonaControl.control.source, 'synthesized')
    })

    test('live verify_chain surfaces aligned missing-control nextActionHint on named-persona rejection', async () => {
      const origin = ORIGIN_A
      const userB: GridPrincipal = { ...USER_B, originAllowlist: [origin] }
      let observedNextActionHint: string | undefined

      await runOption7V9Engine({
        runId: 'run_2persona_missing_ctrl_hint',
        allowedOrigins: [origin],
        routes: [makeRoute(origin, 'GET', '/api/notes/:id')],
        principals: [ANON, userB],
        maxAssets: 1,
        assetConcurrency: 1,
        maxTurnsPerBranch: 5,
        transport: async () => ({ status: 200, exchangeId: 'wire_b_200', bodyText: '{"id":"note_42","secret":"private"}' }),
        verifier: async () => ({ verified: false, reason: 'Missing clean denied control (401/403/404) on GET /api/notes/note_42' }),
        turnDriver: async req => {
          for (const m of req.messages) {
            if (m.role !== 'tool') continue
            try {
              const parsed = JSON.parse(m.content) as { compiled?: boolean; nextActionHint?: string }
              if (parsed.compiled === true && typeof parsed.nextActionHint === 'string') observedNextActionHint = parsed.nextActionHint
            } catch { /* ignore */ }
          }
          if (req.turn === 1) return [{ tool: 'http_send', principalId: 'user-b', origin, method: 'GET', path: '/api/notes/note_42' }]
          if (req.turn === 2) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_1' }]
          return [{ tool: 'complete', summary: 'done' }]
        },
      })

      assert.equal(observedNextActionHint, buildMissingDeniedControlHint())
    })
  })
})

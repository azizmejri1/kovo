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
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { CrownJewelAsset } from '../src/server/v9/asset-triage.ts'
import { compileCausalReplayDraft } from '../src/server/v9/causal-autocompiler.ts'
import {
  buildMissingDeniedControlHint,
  createBranchSecondPersonaTracker,
  renderCrossAccountIdorRecipe,
} from '../src/server/v9/idor-prompt-helpers.ts'
import { runOption7V9Engine } from '../src/server/v9/index.ts'
import { buildVerifyRecoveryHint } from '../src/server/v9/option7-tools.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/v9/prompt-views.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'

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

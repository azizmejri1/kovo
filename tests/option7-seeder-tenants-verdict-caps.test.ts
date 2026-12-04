/**
 * Council 3 Phase 1 (S1 / S4 / S5) live-seam caps & wiring guards — fast (<5s), zero external network, scripted drivers.
 *
 *   S1  Flash Stage 0.5 seeder: a productive session runs to its run-safety-budgets turn ceiling (governed by the Stage 0.5
 *       wall-clock cap, `world-builder-wall-clock-cap.test.ts`) + consecutive no-progress stall stop, and attested
 *       `appTenants` structurally backfill missing persona-grant `tenantRef`s (+ `unresolved` GridPrincipal tenants),
 *       fail-closed against configured tenant labels.
 *   S4  direct-oracle `verify_chain` cap: semantic rejects never brick an operation (any new exchange / canary mint
 *       between retries clears them); structural rejects keep their evidence-shape cap.
 *   S5  `verify_claim` / `run_experiment` are verdict tools (tool mix + Turn-10 nudge accounting); full-duplex hunters get
 *       live tools through `executeLeadMarketSweep` (default-OFF flag `KOVO_V11_FULL_DUPLEX_HUNTERS` until the flip gates pass); hunter budget share 0.25; hunter assets carry default authz invariants.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { WorldAppTenant, WorldSetupTransport } from '../src/server/engine/domain-state-materializer.ts'
import {
  backfillAttestedAppTenants, FLASH_WORLD_SEEDER_MAX_TURNS, FLASH_WORLD_SEEDER_STALL_TURNS, runFlashWorldSeeder, type AppTenantPersonaGrant,
} from '../src/server/engine/flash-world-seeder.ts'
import {
  buildHunterAsset, defaultHunterInvariants, HUNTER_DEFAULT_RUN_BUDGET_SHARE, isFullDuplexHuntersEnabled, resolveHunterBudgetShare,
} from '../src/server/engine/multi-lens-hunters.ts'
import { runOption7V9Engine, type EngineHttpRequest, type InvestigatorAction, type Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { WORLD_BUILDER_WALL_CLOCK_DEFAULTS } from '../src/server/run-safety-budgets.ts'

const act = (a: Record<string, unknown>): InvestigatorAction => a as unknown as InvestigatorAction
const ORIGIN = 'http://app.c3p1.test'
const principal = (id: string, tenantId: string, role = 'member'): GridPrincipal => ({ id, tenantId, role, privilegeTier: 'low', authState: 'active', multiTenant: false })
const route = (method: string, pathTemplate: string, origin = ORIGIN): GridRoute => ({
  routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: ['bearer'], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})

// ---- S1: Flash world seeder turn ceiling + stall stop -------------------------------------------------------------------
function seederTransport(orgOf: Readonly<Record<string, string>>): { transport: WorldSetupTransport; sent: number } {
  const state = { sent: 0 }
  const transport: WorldSetupTransport = async req => {
    state.sent += 1
    const body = req.path.startsWith('/api/me') ? { id: `usr_${req.principalId}`, orgId: orgOf[req.principalId] } : { ok: true, n: state.sent }
    return { status: 200, exchangeId: `sx_${state.sent}`, bodyText: JSON.stringify(body), headers: { 'content-type': 'application/json' } }
  }
  return { transport, get sent() { return state.sent } }
}

test('S1: a productive session is never stall-stopped and runs to the budgeted turn ceiling, attesting tenants', async () => {
  assert.equal(FLASH_WORLD_SEEDER_MAX_TURNS, WORLD_BUILDER_WALL_CLOCK_DEFAULTS.seederMaxTurns)
  assert.equal(FLASH_WORLD_SEEDER_STALL_TURNS, 3)
  const h = seederTransport({ alice: 'org_alpha_111', bob: 'org_beta_222' }), seen: number[] = []
  const res = await runFlashWorldSeeder({
    transport: h.transport, principals: [principal('alice', 'unresolved'), principal('bob', 'unresolved')], allowedOrigins: [ORIGIN], env: {},
    // Slow but productive discovery: one distinct setup request per turn (turns 1..4), identity reads on turn 5, complete on 6.
    turnDriver: async req => {
      seen.push(req.turn)
      if (req.turn <= 4) return [act({ tool: 'http_send', callId: `d${req.turn}`, principalId: 'alice', origin: ORIGIN, method: 'GET', path: `/api/discover/${req.turn}` })]
      if (req.turn === 5) return ['alice', 'bob'].map(p => act({ tool: 'http_send', callId: `me_${p}`, principalId: p, origin: ORIGIN, method: 'GET', path: '/api/me' }))
      return [act({ tool: 'complete', callId: 'done', summary: '{"tenants":[],"objects":[],"credentials":[]}' })]
    },
  })
  assert.equal(res.status, 'seeded')
  assert.equal(res.turnsUsed, FLASH_WORLD_SEEDER_MAX_TURNS, 'a productive discovery run uses the full turn ceiling')
  assert.deepEqual(seen, [1, 2, 3, 4, 5, 6])
  assert.deepEqual(res.appTenants.map(t => [t.principalId, t.appTenantId]).sort(), [['alice', 'org_alpha_111'], ['bob', 'org_beta_222']])
})

test('S1: a stalled seeder (no new evidence) stops fast at the stall window, never burning the turn ceiling', async () => {
  for (const variant of ['empty', 'identical'] as const) {
    const h = seederTransport({ alice: 'org_alpha_111' }), seen: Option7TurnRequest[] = []
    const res = await runFlashWorldSeeder({
      transport: h.transport, principals: [principal('alice', 'unresolved')], allowedOrigins: [ORIGIN], env: {},
      turnDriver: async req => {
        seen.push(req)
        // `identical`: turn 1 records one exchange (progress), then only IDENTICAL_CALL_STALL repeats (zero new evidence).
        return variant === 'empty' ? [] : [act({ tool: 'http_send', callId: `s${req.turn}`, principalId: 'alice', origin: ORIGIN, method: 'GET', path: '/api/ping' })]
      },
    })
    const want = variant === 'empty' ? FLASH_WORLD_SEEDER_STALL_TURNS : FLASH_WORLD_SEEDER_STALL_TURNS + 1
    assert.equal(res.turnsUsed, want, `${variant}: stall stop after ${FLASH_WORLD_SEEDER_STALL_TURNS} zero-progress turns`)
    assert.equal(h.sent, variant === 'empty' ? 0 : 1)
    assert.ok(seen.at(-1)!.messages.some(m => m.role === 'user' && m.content.includes('Final turn')), `${variant}: final-turn nudge before the stall stop`)
    assert.ok(res.diagnostics.some(d => d.reasonCode === 'seeder_turns_exhausted'), `${variant}: typed exhaustion diagnostic`)
  }
})

// ---- S1: attested appTenants -> persona grant tenantRef backfill -------------------------------------------------------
const tenant = (principalId: string, appTenantId: string, tenantId = 'unresolved'): WorldAppTenant => ({ principalId, tenantId, appTenantId, exchangeId: `ex_${principalId}`, source: 'flash_seeder' })

test('S1: backfill sets ONLY missing tenantRefs (never overwrites), and unresolved GridPrincipal tenants adopt them', () => {
  const grants = new Map<string, AppTenantPersonaGrant>([['alice', { tenantRef: null }], ['bob', {}], ['carol', { tenantRef: '  ' }]])
  const principals = [principal('alice', 'unresolved'), principal('bob', 'org-inferred'), principal('carol', '')]
  const res = backfillAttestedAppTenants([tenant('alice', 'ws_A'), tenant('bob', 'ws_B'), tenant('carol', 'ws_A'), tenant('dave', 'ws_D')], grants, principals)
  assert.deepEqual([...res.backfilled].sort(), [['alice', 'ws_A'], ['bob', 'ws_B'], ['carol', 'ws_A']])
  assert.deepEqual([grants.get('alice')!.tenantRef, grants.get('bob')!.tenantRef, grants.get('carol')!.tenantRef], ['ws_A', 'ws_B', 'ws_A'])
  assert.deepEqual(principals.map(p => p.tenantId), ['ws_A', 'org-inferred', 'ws_A'], 'only unresolved / empty principal tenants are rewritten')
  assert.deepEqual(res.skipped, [{ principalId: 'dave', reason: 'no_grant' }])
  // A verified / configured tenantRef is never overwritten.
  const g2 = new Map<string, AppTenantPersonaGrant>([['alice', { tenantRef: 'org-a' }]])
  assert.deepEqual(backfillAttestedAppTenants([tenant('alice', 'ws_A')], g2).skipped, [{ principalId: 'alice', reason: 'already_set' }])
  assert.equal(g2.get('alice')!.tenantRef, 'org-a')
  // Nothing attested / no grants: inert.
  assert.equal(backfillAttestedAppTenants([], grants).backfilled.size, 0)
  assert.equal(backfillAttestedAppTenants([tenant('alice', 'ws_A')], null).backfilled.size, 0)
})

test('S1 clean twin: backfill is fail-closed against configured tenant labels (no fabricated cross-tenant split)', () => {
  // Same app tenant as a configured persona -> reuse ITS label (one tenant, one label), never a second label.
  const same = new Map<string, AppTenantPersonaGrant>([['owner', { tenantRef: 'org-a' }], ['member', { tenantRef: null }]])
  const r1 = backfillAttestedAppTenants([tenant('owner', 'ws_A', 'org-a'), tenant('member', 'ws_A')], same)
  assert.equal(same.get('member')!.tenantRef, 'org-a'); assert.deepEqual([...r1.backfilled], [['member', 'org-a']])
  // A configured persona WITHOUT an attested app tenant: "different label" would not prove "different tenant" -> skip.
  const unmapped = new Map<string, AppTenantPersonaGrant>([['owner', { tenantRef: 'org-a' }], ['member', { tenantRef: null }]])
  const r2 = backfillAttestedAppTenants([tenant('member', 'ws_A')], unmapped)
  assert.equal(unmapped.get('member')!.tenantRef, null); assert.deepEqual(r2.skipped, [{ principalId: 'member', reason: 'unmapped_configured_tenant' }])
  // One app tenant behind two different configured labels -> ambiguous, skip.
  const amb = new Map<string, AppTenantPersonaGrant>([['a1', { tenantRef: 'org-a' }], ['a2', { tenantRef: 'org-b' }], ['m', {}]])
  const r3 = backfillAttestedAppTenants([tenant('a1', 'ws_X'), tenant('a2', 'ws_X'), tenant('m', 'ws_X')], amb)
  assert.equal(amb.get('m')!.tenantRef, undefined); assert.ok(r3.skipped.some(s => s.principalId === 'm' && s.reason === 'ambiguous_configured_tenant'))
  // A raw app id colliding with another tenant's configured label -> ambiguous, skip.
  const clash = new Map<string, AppTenantPersonaGrant>([['owner', { tenantRef: 'ws_B' }], ['member', {}]])
  const r4 = backfillAttestedAppTenants([tenant('owner', 'ws_A', 'ws_B'), tenant('member', 'ws_B')], clash)
  assert.equal(clash.get('member')!.tenantRef, undefined); assert.ok(r4.skipped.some(s => s.principalId === 'member' && s.reason === 'ambiguous_configured_tenant'))
})

// Loopback REST app: `/api/me` reveals each persona's real workspace id (Rail 1 identity readback attests it).
async function startRestApp(): Promise<{ origin: string; ws: Record<string, string>; close: () => Promise<void> }> {
  const ws: Record<string, string> = { 'tok-alice': 'ws_alice_7f3a9c', 'tok-bob': 'ws_bob_2d8e41' }
  const notes = new Map<string, { id: string; ws: string; name: string }>()
  let seq = 0
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const tok = (req.headers.authorization ?? '').replace(/^Bearer /, ''), own = ws[tok], url = new URL(req.url ?? '/', 'http://x')
      const send = (status: number, body: unknown): void => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)) }
      if (!own) return send(401, { error: 'unauthenticated' })
      if (req.method === 'GET' && url.pathname === '/api/me') return send(200, { id: `usr_${tok}`, orgId: own })
      if (req.method === 'POST' && url.pathname === '/api/notes') {
        let body: Record<string, unknown> = {}
        try { body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<string, unknown> } catch { /* empty */ }
        const id = `note_${++seq}_${own.slice(-4)}`; notes.set(id, { id, ws: own, name: String(body.name ?? body.title ?? '') }); return send(201, { id, name: body.name ?? body.title })
      }
      const m = /^\/api\/notes\/([^/]+)$/.exec(url.pathname)
      if (req.method === 'GET' && m) { const n = notes.get(m[1]!); return n && n.ws === own ? send(200, { id: n.id, name: n.name }) : send(404, { error: 'not found' }) }
      return send(404, { error: 'not found' })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return { origin, ws: { alice: ws['tok-alice']!, bob: ws['tok-bob']! }, close: () => new Promise<void>(r => server.close(() => r())) }
}

test('S1 coordinator wiring: Stage 0.5 attested appTenants backfill the live persona grants (deps + verifier ride-along)', async () => {
  const app = await startRestApp(), repoDir = mkdtempSync(join(tmpdir(), 'kovo-c3p1-repo-'))
  try {
    for (const via of ['deps', 'verifier'] as const) {
      const grants = new Map<string, AppTenantPersonaGrant>([['alice', { tenantRef: null }], ['bob', { tenantRef: null }]])
      const principals = [principal('alice', 'unresolved', 'admin'), principal('bob', 'unresolved', 'admin')]
      const tokens: Record<string, string> = { alice: 'tok-alice', bob: 'tok-bob' }
      const verifier = Object.assign(async () => ({ verified: false, reason: 'not reproduced' }), via === 'verifier' ? { personaGrants: grants } : {})
      const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
      const result = await runOption7V9Engine({
        runId: `run_c3p1_backfill_${via}`, leadMarketEnabled: false, matrixSweepEnabled: false, worldBuilderEnabled: true, repoDir,
        routes: [route('GET', '/api/me', app.origin), route('POST', '/api/notes', app.origin), route('GET', '/api/notes/{id}', app.origin)],
        principals, principalScopePolicy: ['alice', 'bob'], allowedOrigins: [app.origin], maxTurnsPerBranch: 1, maxAssets: 1,
        ...(via === 'deps' ? { personaGrants: grants } : {}), verifier,
        transport: async req => {
          const res = await fetch(`${app.origin}${req.path}`, { method: req.method, headers: { ...req.headers, authorization: `Bearer ${tokens[req.principalId ?? ''] ?? 'none'}` }, ...(req.body !== undefined ? { body: req.body } : {}) })
          return { status: res.status, exchangeId: `ex_${Math.random().toString(16).slice(2, 10)}`, bodyText: await res.text(), headers: Object.fromEntries(res.headers.entries()) }
        },
        turnDriver: async () => [act({ tool: 'complete', summary: 'done' })],
        onEvent: (kind, _m, detail) => events.push({ kind, detail }),
      })
      assert.deepEqual(result.world?.appTenants.map(t => [t.principalId, t.appTenantId]).sort(), [['alice', app.ws.alice], ['bob', app.ws.bob]], `${via}: Rail 1 attests both app tenants`)
      assert.deepEqual([grants.get('alice')!.tenantRef, grants.get('bob')!.tenantRef], [app.ws.alice, app.ws.bob], `${via}: grant tenantRef backfilled (adjudicator fact-log actorTenant)`)
      assert.deepEqual(principals.map(p => p.tenantId), [app.ws.alice, app.ws.bob], `${via}: unresolved GridPrincipal tenants adopt the attested tenant`)
      assert.ok(result.notes.some(n => n.includes('app-tenant backfill: 2 persona tenantRef(s) set')), `${via}: structured note`)
      assert.equal(events.find(e => e.kind === 'world_builder')?.detail.appTenantsBackfilled, 2)
    }
  } finally { rmSync(repoDir, { recursive: true, force: true }); await app.close() }
})

// ---- S4: direct-oracle structural cap vs semantic rejects ----------------------------------------------------------------
async function runDirectOracleLoop(reason: string, actions: readonly InvestigatorAction[]): Promise<{ verifierCalls: number; capEvents: number; outputs: string[] }> {
  let verifierCalls = 0, capEvents = 0, idx = 0, n = 0
  const outputs: string[] = []
  const verifier = Object.assign(async () => { verifierCalls += 1; return { verified: false, reason } }, {
    onPreflightReject: (ev: { failedStage: string }) => { if (ev.failedStage === 'preflight_structural_verify_cap') capEvents += 1 },
  })
  await runOption7V9Engine({
    runId: 'run_c3p1_s4', leadMarketEnabled: false, matrixSweepEnabled: false, worldBuilderEnabled: false,
    routes: [route('POST', '/api/trpc/team.delete'), route('GET', '/api/trpc/team.get')],
    principals: [principal('org_a_owner', 'org-a', 'owner'), principal('org_a_member', 'org-a', 'member')], allowedOrigins: [ORIGIN],
    transport: async () => ({ status: 200, exchangeId: `host_${++n}`, bodyText: '{"ok":true}' }), verifier,
    oracleHandlers: { mintCanary: async () => ({ token: `kovo_tc_${String(++n).padStart(32, '0')}`, httpUrl: '', url: '', dnsHost: '', listenerActive: false, dnsListenerActive: false, synthetic: true }) },
    turnDriver: async req => {
      for (const m of req.messages) if (m.role === 'tool') outputs.push(m.content)
      const next = actions[idx++]
      return next ? [next] : [act({ tool: 'complete', summary: 'done' })]
    },
    maxAssets: 1, maxTurnsPerBranch: actions.length + 2,
  })
  return { verifierCalls, capEvents, outputs }
}
const del = (principalId = 'org_a_member'): InvestigatorAction => act({ tool: 'http_send', principalId, origin: ORIGIN, method: 'POST', path: '/api/trpc/team.delete', headers: { 'content-type': 'application/json' }, body: '{"teamId":1}' })
const read = (i: number): InvestigatorAction => act({ tool: 'http_send', principalId: 'org_a_member', origin: ORIGIN, method: 'GET', path: `/api/trpc/team.get?i=${i}` })
const verify = (): InvestigatorAction => act({ tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' })
const mint = (): InvestigatorAction => act({ tool: 'mint_canary', purpose: 'victim_seed', principalId: 'org_a_owner' })

test('S4: semantic rejects never brick an operation — new evidence (exchange or canary mint) between retries is never an identical duplicate', async () => {
  for (const semantic of ['missing_privileged_control: honest privileged control on the same object is required', 'victim_mint_unbound: no host-minted victim_seed canary bound']) {
    // 5 retries, each after gathering NEW evidence (alternating fresh exchanges and fresh canary mints): every one reaches the kernel.
    const r = await runDirectOracleLoop(semantic, [del(), verify(), read(1), verify(), mint(), verify(), read(2), verify(), mint(), verify()])
    assert.equal(r.capEvents, 0, `${semantic.split(':')[0]}: never trips preflight_structural_verify_cap`)
    assert.ok(r.verifierCalls >= 5, 'every retry reaches the kernel (auto-choreography may add a re-verify per call)')
    assert.ok(!r.outputs.some(o => o.includes('"cachedDenial":true')))
  }
})

test('S4: a canary mint alone resets the identical-retry key (mint watermark), identical zero-evidence retries are still deduped', async () => {
  const semantic = 'victim_mint_unbound: no host-minted victim_seed canary bound'
  // verify x2 (no new evidence) -> 3rd blocked; mint_canary -> retry reaches the kernel again.
  const r = await runDirectOracleLoop(semantic, [del(), verify(), verify(), verify(), mint(), verify()])
  assert.equal(r.verifierCalls, 3, 'identical zero-evidence retry is deduped; the post-mint retry is not')
  assert.equal(r.capEvents, 1)
})

test('S4: structural rejects keep their evidence-shape cap even across unrelated new exchanges', async () => {
  const structural = 'hop route disagrees with signed exchange "gx-1"'
  const r = await runDirectOracleLoop(structural, [del(), verify(), read(1), verify(), read(2), verify(), read(3), verify()])
  assert.equal(r.verifierCalls, 2, 'deterministic structural mismatch: an identical shape cannot change the verdict')
  assert.equal(r.capEvents, 2)
  assert.ok(r.outputs.some(o => o.includes('"cachedDenial":true')))
})

// ---- S5: verdict tools, full-duplex hunters, budget share, hunter invariants --------------------------------------------
test('S5: verify_claim / run_experiment count as verdict tools (tool mix + verifyCalls: no false Turn-10 verify_chain nudge)', async () => {
  for (const tool of ['verify_claim', 'run_experiment'] as const) {
    let lastMessages: Option7TurnRequest['messages'] = []
    const result = await runOption7V9Engine({
      runId: `run_c3p1_s5_${tool}`, leadMarketEnabled: false, matrixSweepEnabled: false, worldBuilderEnabled: false,
      routes: [route('GET', '/api/items')], principals: [principal('alice', 'org-a')], allowedOrigins: [ORIGIN],
      transport: async req => ({ status: 200, exchangeId: `h_${req.path}`, bodyText: '{"items":[]}' }),
      verifier: async () => ({ verified: false, reason: 'not reproduced' }),
      turnDriver: async req => {
        lastMessages = req.messages
        if (req.turn === 1) return [act({ tool, oracle: 'intra_tenant_rbac_bfla', probeExchangeId: 'ex_1', arms: [] })]
        if (req.turn <= 11) return [act({ tool: 'http_send', principalId: 'alice', origin: ORIGIN, method: 'GET', path: `/api/items?page=${req.turn}` })]
        return [act({ tool: 'complete', summary: 'done' })]
      },
      maxAssets: 1, maxTurnsPerBranch: 14,
    })
    assert.equal(result.toolCounts[tool], 1, `${tool} is counted in the tool mix`)
    assert.ok(!lastMessages.some(m => m.role === 'user' && m.content.includes('Action nudge: turn 10')), `${tool} counts as a verify call (no false Turn-10 nudge)`)
  }
  // Unused companion verdict tools keep the result shape byte-identical (lazily counted).
  const plain = await runOption7V9Engine({
    runId: 'run_c3p1_s5_plain', leadMarketEnabled: false, matrixSweepEnabled: false, worldBuilderEnabled: false,
    routes: [route('GET', '/api/items')], principals: [principal('alice', 'org-a')], allowedOrigins: [ORIGIN],
    transport: async () => ({ status: 200, exchangeId: 'h1', bodyText: '{}' }), verifier: async () => ({ verified: false, reason: 'x' }),
    turnDriver: async () => [act({ tool: 'complete', summary: 'done' })], maxAssets: 1, maxTurnsPerBranch: 1,
  })
  assert.equal('verify_claim' in plain.toolCounts, false); assert.equal('run_experiment' in plain.toolCounts, false)
})

test('S5: executeLeadMarketSweep hands hunters a live executor — full-duplex hunters probe the live app, not source-only', async () => {
  const hunterReqs: Option7TurnRequest[] = [], wire: EngineHttpRequest[] = []
  const result = await runOption7V9Engine({
    runId: 'run_c3p1_full_duplex', leadMarketEnabled: true, fullDuplexHunters: true, matrixSweepEnabled: false, worldBuilderEnabled: false,
    routes: [route('GET', '/api/items/{id}')], principals: [principal('alice', 'org-a'), principal('bob', 'org-b')], allowedOrigins: [ORIGIN],
    transport: async req => { wire.push(req); return { status: 200, exchangeId: `w_${wire.length}`, bodyText: '{"id":"1"}' } },
    verifier: async () => ({ verified: false, reason: 'not reproduced' }),
    turnDriver: async req => {
      if (!req.branchId.startsWith('hunter_')) return [act({ tool: 'complete', summary: 'done' })]
      hunterReqs.push(req)
      return req.turn === 1
        ? [act({ tool: 'http_send', callId: `hp_${req.branchId}`, principalId: 'bob', origin: ORIGIN, method: 'GET', path: `/api/items/1?probe=${req.branchId}` })]
        : [act({ tool: 'complete', summary: 'done' })]
    },
    maxAssets: 1, maxTurnsPerBranch: 1,
  })
  assert.ok(hunterReqs.length > 0, 'hunters ran')
  const tools = hunterReqs[0]!.toolNames
  for (const t of ['http_send', 'verify_chain', 'inspect_exchange']) assert.ok(tools.includes(t), `hunter offered live tool ${t}: ${tools.join(',')}`)
  assert.ok(!tools.includes('verify_claim') && !tools.includes('run_experiment'), 'companion verdict tools only when their host handlers are wired')
  assert.ok(wire.some(r => r.path.includes('probe=hunter_') && r.principalId === 'bob'), 'hunter http_send reached the live transport')
  assert.ok((result.toolCounts.http_send ?? 0) >= 1, 'hunter live calls are counted in the run tool mix')
  const hunterToolResults = hunterReqs.filter(r => r.turn === 2).flatMap(r => r.messages.filter(m => m.role === 'tool').map(m => m.content))
  assert.ok(hunterToolResults.some(c => !c.includes('TOOL_NOT_OFFERED') && !c.includes('LIVE_TOOL_ERROR')), 'live hunter call executed host-side')
})

test('S5 flip gate: full-duplex hunters stay default-OFF (KOVO_V11_FULL_DUPLEX_HUNTERS unset => source-only hunters, zero hunter wire traffic)', async () => {
  assert.equal(isFullDuplexHuntersEnabled({}), false)
  assert.equal(isFullDuplexHuntersEnabled({ KOVO_V11_FULL_DUPLEX_HUNTERS: '1' }), true)
  const prior = process.env.KOVO_V11_FULL_DUPLEX_HUNTERS
  delete process.env.KOVO_V11_FULL_DUPLEX_HUNTERS
  try {
    const hunterReqs: Option7TurnRequest[] = [], wire: EngineHttpRequest[] = []
    await runOption7V9Engine({
      runId: 'run_c3p1_full_duplex_off', leadMarketEnabled: true, matrixSweepEnabled: false, worldBuilderEnabled: false,
      routes: [route('GET', '/api/items/{id}')], principals: [principal('alice', 'org-a'), principal('bob', 'org-b')], allowedOrigins: [ORIGIN],
      transport: async req => { wire.push(req); return { status: 200, exchangeId: `w_${wire.length}`, bodyText: '{}' } },
      verifier: async () => ({ verified: false, reason: 'not reproduced' }),
      turnDriver: async req => {
        if (!req.branchId.startsWith('hunter_')) return [act({ tool: 'complete', summary: 'done' })]
        hunterReqs.push(req)
        return [act({ tool: 'http_send', principalId: 'bob', origin: ORIGIN, method: 'GET', path: `/api/items/1?probe=${req.branchId}` })]
      },
      maxAssets: 1, maxTurnsPerBranch: 1,
    })
    assert.ok(hunterReqs.length > 0 && hunterReqs.every(r => !r.toolNames.includes('http_send')), 'hunters are offered no live tools')
    assert.equal(wire.filter(r => r.path.includes('probe=hunter_')).length, 0)
  } finally { if (prior !== undefined) process.env.KOVO_V11_FULL_DUPLEX_HUNTERS = prior }
})

test('S5: hunter budget share is 0.25 by default (env still overrides); hunter assets always carry authz invariants', () => {
  assert.equal(HUNTER_DEFAULT_RUN_BUDGET_SHARE, 0.25)
  assert.equal(resolveHunterBudgetShare({}), 0.25)
  assert.equal(resolveHunterBudgetShare({ env: { KOVO_HUNTER_BUDGET_SHARE: '0.6' } }), 0.6)
  const asset = buildHunterAsset('authz', 'Authz Hunter', { allowedOrigins: [ORIGIN], routes: [], principals: [] })
  assert.deepEqual(asset.invariants.map(i => i.kind), ['tenant_isolation', 'privilege_boundary'])
  assert.deepEqual(defaultHunterInvariants('authz').map(i => i.id), asset.invariants.map(i => i.id))
  const custom = buildHunterAsset('x', 'X', { allowedOrigins: [], routes: [], principals: [], invariants: [{ id: 'inv_custom', kind: 'state_conservation', targetRouteKeys: [], requiredEvidence: [], priority: 1 }] })
  assert.deepEqual(custom.invariants.map(i => i.id), ['inv_custom'], 'caller-supplied invariants win')
})

/**
 * Angle 3 P0 prompt / tool steering guards:
 *   - `scripts/dispatch-worker.mjs`: concurrent dispatches never share a worker log file;
 *   - `multi-lens-hunters.ts`: tRPC / GraphQL / Server-Action / REST leads keep their real operation (canonical
 *     `operationKey` synthesized when omitted, never a fake route), and hunters stop on a workload-scaled lead-quiet
 *     window or the hunter-phase budget share instead of burning the run on fruitless source calls;
 *   - `option7-tools.ts`: missing-fact recovery hints name THIS scan's personas (generic labels when unknown), and
 *     victim_seed hints name the tenancy `mint_canary` call and its `token` field.
 */
import assert from 'node:assert/strict'
import { basename } from 'node:path'
import test from 'node:test'
import {
  effectiveQuietWindow, HUNTER_LENSES, HUNTER_QUIET_WINDOW_DEFAULTS, normalizeHunterOperation, parseHunterLeadActions,
  reHuntSiblings, resolveHunterBudgetShare, resolveHunterQuietWindow, runMultiLensHunters, startHunterPhaseBudget,
} from '../src/server/engine/multi-lens-hunters.ts'
import { runOption7V9Engine, type InvestigatorAction, type Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import { buildVerifyRecoveryHint, personalizeRecoveryHint, type HintPersona } from '../src/server/engine/option7-tools.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { SpendController } from '../src/server/engine/spend-controller.ts'
import { describeMissingFactRecovery } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
// @ts-expect-error -- plain ESM script without type declarations
import * as dispatch from '../scripts/dispatch-worker.mjs'

const ORIGIN = 'http://127.0.0.1:4521'
const route = (method: string, pathTemplate: string, extra: Partial<GridRoute> = {}): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['cookie'],
  isMutation: method !== 'GET', isAuthInfra: false, authoritative: true, ...extra,
})
const act = (a: Record<string, unknown>): InvestigatorAction => a as unknown as InvestigatorAction
const ROSTER: GridPrincipal[] = [
  { id: 'anon', tenantId: '', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
  { id: 'acme_admin', tenantId: 'acme', role: 'admin', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'acme_viewer', tenantId: 'acme', role: 'viewer', privilegeTier: 'low', authState: 'active', multiTenant: true },
  { id: 'globex_admin', tenantId: 'globex', role: 'admin', privilegeTier: 'high', authState: 'active', multiTenant: true },
]

// ---- dispatch-worker log names ----------------------------------------------------------------------------------

test('dispatch-worker: same-ms dispatches on one branch get distinct <branch>-<ts>-<pid>-<salt>.log files', () => {
  const now = Date.UTC(2026, 11, 3, 12, 0, 0, 123)
  const env = { KOVO_DISPATCH_LOG_DIR: '/tmp/kovo-logs-test' }
  const a = dispatch.resolveWorkerLogPath({ branch: 'main', env, now, pid: 4242, random: () => 0.123456 }) as string
  const b = dispatch.resolveWorkerLogPath({ branch: 'main', env, now, pid: 4243, random: () => 0.123456 }) as string
  const c = dispatch.resolveWorkerLogPath({ branch: 'main', env, now, pid: 4242, random: () => 0.987654 }) as string
  assert.match(basename(a), /^main-20261203T120000123Z-4242-[0-9a-z]{4}\.log$/)
  assert.notEqual(a, b, 'different processes never collide')
  assert.notEqual(a, c, 'same pid + same ms still differs by the random salt')
  // Real defaults (process.pid + Math.random): a burst of same-ms research dispatches stays unique.
  const burst = new Set(Array.from({ length: 64 }, () => dispatch.resolveWorkerLogPath({ branch: 'main', env, now }) as string))
  assert.equal(burst.size, 64)
  assert.ok([...burst].every(p => basename(p).includes(`-${process.pid}-`)))
  assert.match(basename(dispatch.resolveWorkerLogPath({ branch: 'main', env, now, pid: 1, random: () => 0.5 }) as string), /-1-[0-9a-z]{4}\.log$/, 'short base36 tails are padded')
  assert.equal(dispatch.resolveWorkerLogPath({ opts: { log: '/tmp/explicit.log' }, branch: 'main', env, now }), '/tmp/explicit.log', '--log still wins verbatim')
})

// ---- hunter lead normalization ------------------------------------------------------------------------------------

test('hunter leads keep real tRPC / GraphQL / Server-Action / REST operations and synthesize a missing operationKey', () => {
  const routes = [
    route('GET', '/api/trpc/team.byId'), route('POST', '/api/trpc/team.delete'), route('POST', '/graphql'),
    route('POST', 'graphql:Mutation.updateMember'), route('POST', '/settings', { operationKey: 'POST /settings#next-action:abc123' }),
    route('GET', '/api/projects/:id'),
  ]
  const cases: Array<[Record<string, unknown>, { operationKey: string; method: string; pathTemplate: string }]> = [
    [{ operationKey: 'trpc:team.delete' }, { operationKey: 'trpc:team.delete', method: 'POST', pathTemplate: '/api/trpc/team.delete' }],
    [{ operationKey: 'GET /api/trpc/team.byId?input=%7B%7D' }, { operationKey: 'trpc:team.byId', method: 'GET', pathTemplate: '/api/trpc/team.byId' }],
    [{ procedure: 'billing.listInvoices' }, { operationKey: 'trpc:billing.listInvoices', method: 'GET', pathTemplate: '/api/trpc/billing.listInvoices' }],
    [{ route: 'trpc.billing.refund' }, { operationKey: 'trpc:billing.refund', method: 'POST', pathTemplate: '/api/trpc/billing.refund' }],
    [{ operationKey: 'graphql:Mutation.updateMember' }, { operationKey: 'graphql:Mutation.updateMember', method: 'POST', pathTemplate: '/graphql' }],
    [{ operationKey: 'mutation updateMember' }, { operationKey: 'graphql:Mutation.updateMember', method: 'POST', pathTemplate: '/graphql' }],
    [{ operationKey: 'POST /graphql (deleteTeam)' }, { operationKey: 'graphql:deleteTeam', method: 'POST', pathTemplate: '/graphql' }],
    [{ operationKey: 'next_action:abc123' }, { operationKey: 'next_action:abc123', method: 'POST', pathTemplate: '/settings' }],
    [{ operationKey: 'POST /billing#next-action:ff00' }, { operationKey: 'next_action:ff00', method: 'POST', pathTemplate: '/billing' }],
    [{ method: 'get', path: '/api/projects/42' }, { operationKey: 'GET /api/projects/:id', method: 'GET', pathTemplate: '/api/projects/:id' }],
    [{ operationKey: '/api/projects/{projectId}' }, { operationKey: 'GET /api/projects/:id', method: 'GET', pathTemplate: '/api/projects/:id' }],
    [{ operationKey: `DELETE ${ORIGIN}/api/projects/7?force=1` }, { operationKey: 'DELETE /api/projects/:id', method: 'DELETE', pathTemplate: '/api/projects/:id' }],
    [{ operationKey: 'POST api/import' }, { operationKey: 'POST /api/import', method: 'POST', pathTemplate: '/api/import' }],
    [{ operationKey: 'trpc:team.delete (mutation, owner-only)' }, { operationKey: 'trpc:team.delete', method: 'POST', pathTemplate: '/api/trpc/team.delete' }],
    [{ operationKey: 'graphql: mutation updateMember' }, { operationKey: 'graphql:Mutation.updateMember', method: 'POST', pathTemplate: '/graphql' }],
  ]
  for (const [item, want] of cases) {
    const got = normalizeHunterOperation(item, routes)
    assert.ok(got, `normalized: ${JSON.stringify(item)}`)
    assert.deepEqual({ operationKey: got.operationKey, method: got.method, pathTemplate: got.pathTemplate }, want, JSON.stringify(item))
    assert.ok(got.pathTemplate.startsWith('/'), `real wire path (never a fake "trpc:"-as-method route): ${JSON.stringify(item)}`)
  }
  assert.equal(normalizeHunterOperation({ operationKey: `DELETE ${ORIGIN}/api/projects/7` }, routes)?.origin, ORIGIN.toLowerCase())
  assert.equal(normalizeHunterOperation({ operationKey: 'the login helper' }, routes), null, 'no recognizable operation => observation, not a fake lead')
  assert.equal(normalizeHunterOperation({}, routes), null)
  // No live tRPC routes: the canonical wire base still applies (never `/`).
  assert.equal(normalizeHunterOperation({ operationKey: 'trpc:org.update' })?.pathTemplate, '/api/trpc/org.update')
})

test('parseHunterLeadActions binds protocol leads to wire routes and keeps unbound items as observations (never dropped)', () => {
  const routes = [route('POST', '/api/trpc/team.delete')]
  const { leads, observations } = parseHunterLeadActions('authz_tenancy_sessions', { vulnClass: 'bfla', oracle: 'authz' }, [act({
    tool: 'submit_specialist_leads',
    leads: [
      { operationKey: 'trpc:team.delete', vulnClass: 'bfla', handlerFileLine: 'src/server/routers/team.ts:40' },
      { route: 'POST /graphql', graphqlOperation: 'Mutation.removeMember', vulnClass: 'bola' },
      { actionId: '7f3a', path: '/settings/billing', vulnClass: 'bfla' },
      { operationKey: 'somewhere in the billing module', vulnClass: 'business_logic', handlerFileLine: 'src/billing.ts:9' },
    ],
  })], ['acme_admin'], ORIGIN, { n: 0 }, routes)
  assert.deepEqual(leads.map(l => [l.operationKey, l.method, l.pathTemplate]), [
    ['trpc:team.delete', 'POST', '/api/trpc/team.delete'],
    ['graphql:Mutation.removeMember', 'POST', '/graphql'],
    ['next_action:7f3a', 'POST', '/settings/billing'],
  ])
  assert.ok(leads.every(l => l.origin === ORIGIN))
  assert.equal(observations.length, 1)
  assert.match(observations[0]!.summary ?? '', /unbound operation/)
})

// ---- hunter budget discipline -------------------------------------------------------------------------------------

test('lead-quiet window: workload-scaled (not a micro-cap), env/explicit configurable, shrinks with the budget share', () => {
  const d = HUNTER_QUIET_WINDOW_DEFAULTS
  assert.equal(resolveHunterQuietWindow({ routes: [] }), d.minSourceCalls)
  const many = Array.from({ length: 150 }, (_, i) => route('GET', `/api/r${i}`))
  assert.equal(resolveHunterQuietWindow({ routes: many }), 150)
  assert.equal(resolveHunterQuietWindow({ routes: Array.from({ length: 5_000 }, (_, i) => route('GET', `/r${i}`)) }), d.maxSourceCalls)
  assert.equal(resolveHunterQuietWindow({ routes: [], quietSourceCalls: 12 }), 12)
  assert.equal(resolveHunterQuietWindow({ routes: [], env: { KOVO_HUNTER_QUIET_SOURCE_CALLS: '90' } }), 90)
  assert.equal(resolveHunterQuietWindow({ routes: [], quietSourceCalls: 1e9 }), d.hardMax, 'finite DoS bound')
  assert.equal(resolveHunterBudgetShare({}), 1, 'C17: no default hunter share cap')
  assert.equal(resolveHunterBudgetShare({ env: { KOVO_HUNTER_BUDGET_SHARE: '0.6' } }), 0.6)
  assert.equal(startHunterPhaseBudget(new SpendController({}), 0.6)?.consumedFraction(), 0, 'unbounded runs never trip the share')
  let now = 0
  const spend = new SpendController({ budgetUsd: 10, deadlineMs: 1_000, startedAtMs: 0, now: () => now })
  const phase = startHunterPhaseBudget(spend, 0.5)!
  assert.equal(effectiveQuietWindow(200, phase), 200)
  now = 250 // half of the hunter share consumed on the wall clock
  assert.equal(effectiveQuietWindow(200, phase), 100)
  now = 600
  assert.equal(effectiveQuietWindow(200, phase), 50, 'floors at base / 4')
  assert.equal(startHunterPhaseBudget(spend, 1), null, 'share >= 1 disables the guard')
})

test('hunters stop on the lead-quiet window after a nudge, but a productive hunter keeps cooking past it', async () => {
  const toolTexts: string[] = []
  const res = await runMultiLensHunters({
    routes: [route('POST', '/api/import')], principals: ROSTER, allowedOrigins: [ORIGIN], quietSourceCalls: 10,
    lenses: ['sinks_parsers_injection', 'business_logic_crypto_races'],
    sourceToolNames: ['repo_bash'],
    executeSourceTool: async () => '{"ok":true}',
    turnDriver: async req => {
      const lens = req.asset.assetId.replace('asset_hunter_', '')
      if (lens === 'business_logic_crypto_races') {
        for (const m of req.messages) if (m.role === 'tool') toolTexts.push(m.content)
        return [act({ tool: 'repo_bash', command: `rg -n balance src/mod${req.turn}` })] // distinct forever, never submits
      }
      // Productive: a fresh lead every 4 distinct reads for 30 turns, then settles.
      if (req.turn > 30) return [act({ tool: 'complete' })]
      return req.turn % 4 === 0
        ? [act({ tool: 'submit_specialist_leads', leads: [{ operationKey: `trpc:import.step${req.turn}`, vulnClass: 'ssrf', targetOracle: 'oob' }] })]
        : [act({ tool: 'repo_bash', command: `cat src/import${req.turn}.ts` })]
    },
  })
  const quiet = res.summaries.find(s => s.lensId === 'business_logic_crypto_races')!
  assert.equal(quiet.stopReason, 'lead_quiet_window')
  assert.equal(quiet.sourceCalls, 10)
  assert.equal(quiet.quietWindow, 10)
  assert.ok(toolTexts.some(t => t.includes('[host]') && t.includes('submit_specialist_leads')), 'half-window nudge reached the model')
  const busy = res.summaries.find(s => s.lensId === 'sinks_parsers_injection')!
  assert.equal(busy.stopReason, 'settled')
  assert.ok(busy.sourceCalls > 10, `productive hunter outlived the quiet window (${busy.sourceCalls} calls)`)
  assert.equal(busy.leadsEmitted, 7)
  assert.ok(res.leads.every(l => l.pathTemplate?.startsWith('/api/trpc/import.step')))
})

test('hunters yield to live verification once the hunter phase spends its share of the run budget', async () => {
  let now = 0
  const spend = new SpendController({ budgetUsd: 10, deadlineMs: 10_000, startedAtMs: 0, now: () => now })
  const res = await runMultiLensHunters({
    routes: [], principals: ROSTER, allowedOrigins: [ORIGIN], spendController: spend, budgetShare: 0.5,
    lenses: ['wildcard_free_cook'], sourceToolNames: ['repo_bash'], executeSourceTool: async () => 'ok',
    turnDriver: async req => { now += 1_000; spend.recordSpend('tactical', 0.1); return [act({ tool: 'submit_specialist_leads', leads: [{ operationKey: `GET /api/x${req.turn}` }] })] },
  })
  const s = res.summaries[0]!
  assert.equal(s.stopReason, 'budget_share')
  assert.equal(s.turns, 5, 'stops at 50% of the wall clock, leaving the rest for live verification')
  assert.equal(spend.evaluateStop().shouldStop, false, 'the run itself is NOT stopped')
  const sib = await reHuntSiblings({
    routes: [], principals: ROSTER, allowedOrigins: [ORIGIN], spendController: spend, budgetShare: 0.1,
    sourceToolNames: ['repo_bash'], executeSourceTool: async () => 'ok',
    trigger: { kind: 'confirmed', operationKey: 'GET /api/x/:id', vulnClass: 'bola', targetOracle: 'authz' },
    turnDriver: async () => { now += 1_000; return [act({ tool: 'repo_bash', command: `ls ${now}` })] },
  })
  assert.equal(sib.summary?.stopReason, 'budget_share', 'sibling re-hunts share the same guard')
})

test('hunter system prompts ask for streamed leads and canonical protocol operationKeys', () => {
  for (const lens of HUNTER_LENSES) {
    assert.match(lens.systemPrompt, /as soon as each is traced/)
    assert.match(lens.systemPrompt, /trpc:<procedure>/)
    assert.match(lens.systemPrompt, /graphql:<Query\|Mutation>\.<field>/)
    assert.match(lens.systemPrompt, /next_action:<actionId>/)
    assert.match(lens.systemPrompt, /no file, byte, or turn quota/, 'still uncuffed')
  }
})

// ---- persona-agnostic recovery hints ------------------------------------------------------------------------------

test('recovery hints name the runtime roster (never lab literals) and fall back to generic labels', () => {
  const privileged = buildVerifyRecoveryHint('missing_privileged_control', ROSTER)!
  assert.match(privileged, /as acme_admin \(privileged control\), then as acme_viewer \(probe\)/)
  const anchor = buildVerifyRecoveryHint('missing_victim_setup_exchange', ROSTER)!
  assert.match(anchor, /acme_admin's setup\/readback, then probe with globex_admin/)
  const premise = buildVerifyRecoveryHint('missing_role_restriction_premise', ROSTER)!
  assert.match(premise, /globex_admin \(cross-tenant\) denial/)
  const seed = buildVerifyRecoveryHint('no host-minted victim_seed canary exists for a tenant other than probe actor tenant "globex"', ROSTER)!
  assert.match(seed, /use globex_admin against acme_admin's seeded resource/)
  assert.match(seed, /mint_canary\(\{"purpose":"victim_seed"\}\) returns it in `token`/)
  assert.match(seed, /created as acme_admin/)
  for (const hint of [privileged, anchor, premise, seed]) assert.doesNotMatch(hint, /org_[ab]/, hint)

  const generic = buildVerifyRecoveryHint('missing_victim_setup_exchange', [])!
  assert.match(generic, /via victim persona's setup\/readback, then probe with attacker persona/)
  assert.doesNotMatch(generic, /org_[ab]/)
  const ownerOnly: HintPersona[] = [{ id: 'solo_owner', tenantId: 't1', role: 'owner' }]
  assert.match(personalizeRecoveryHint(describeMissingFactRecovery('privileged_control'), ownerOnly), /as solo_owner \(privileged control\), then as attacker persona \(probe\)/)
  // Legacy pure call (no roster) is unchanged; a lab roster reproduces the lab names exactly.
  assert.equal(buildVerifyRecoveryHint('missing_privileged_control'), describeMissingFactRecovery('privileged_control'))
  const lab: HintPersona[] = [{ id: 'org_a_owner', tenantId: 'org-a', role: 'owner' }, { id: 'org_a_member', tenantId: 'org-a', role: 'member' }, { id: 'org_b_owner', tenantId: 'org-b', role: 'owner' }]
  assert.equal(personalizeRecoveryHint(describeMissingFactRecovery('victim_anchor'), lab), describeMissingFactRecovery('victim_anchor'))
})

test('live verify_chain reject surfaces a nextActionHint bound to the scan personas', async () => {
  const verifyResults: string[] = []
  await runOption7V9Engine({
    runId: 'run_v11_persona_hint', leadMarketEnabled: true, matrixSweepEnabled: false,
    routes: [route('POST', '/api/prefs')], principals: ROSTER, allowedOrigins: [ORIGIN], maxTurnsPerBranch: 5,
    transport: async req => ({ status: 200, exchangeId: `host_${req.path}`, bodyText: '{"ok":true}' }),
    verifier: async () => ({ verified: false, reason: 'missing_privileged_control: honest privileged control required' }),
    onTurn: rec => { for (const e of rec.entries) if (e.tool === 'verify_chain') verifyResults.push(e.result) },
    turnDriver: async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
      if (req.asset.assetId.startsWith('asset_hunter_')) {
        if (req.asset.assetId !== 'asset_hunter_authz_tenancy_sessions') return [act({ tool: 'complete' })]
        return [act({ tool: 'submit_specialist_leads', leads: [{ operationKey: 'POST /api/prefs', vulnClass: 'bfla', targetOracle: 'authz', confidence: 0.9 }] })]
      }
      if (!req.asset.assetId.startsWith('asset_lead_')) return [act({ tool: 'complete' })]
      if (req.turn === 1) return [act({ tool: 'http_send', principalId: 'acme_viewer', origin: ORIGIN, method: 'POST', path: '/api/prefs', body: '{"theme":"dark"}' })]
      if (req.turn === 2) return [act({ tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' })]
      return [act({ tool: 'complete' })]
    },
  })
  assert.ok(verifyResults.length >= 1, 'verify_chain executed')
  const hint = String((JSON.parse(verifyResults[0]!) as { nextActionHint?: unknown }).nextActionHint ?? '')
  assert.match(hint, /acme_admin \(privileged control\)/)
  assert.doesNotMatch(hint, /org_[ab]_/)
})

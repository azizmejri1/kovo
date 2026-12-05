/**
 * v11 Move 3a — "let the models cook": uncuffed multi-lens Flash hunters, no arbitrary micro-caps.
 *
 * Hermetic and structural (scripted turn drivers, synthetic route catalogs, temp repos). Locks:
 *   - direct-oracle verdict rejects reach the Lead Market (Tier-2 escalation), not only compiled-draft rejects;
 *   - source tools are bounded only by the identical-call stall guard (no per-asset 4/8/12 quota);
 *   - SpendController halts only on operator budgets / provable frontier exhaustion and records `stopReason`;
 *   - 5 parallel class-agnostic hunters on the tactical pool, ending on settle / stall / budget (no turn cap);
 *   - reachability skeptic, live-feedback sibling re-hunter, deterministic domain topology manifest;
 *   - code-traced model dossiers are reserved (never buried) and the obligation cap has no USD bound;
 *   - the policy extractor tiers every handler (`guardStrengthTier`) and emits privileged-read recall leads without
 *     changing the kernel role premises;
 *   - the white-box app auditor ends follow-ups on a zero-progress repeat, not on a 4-turn cap.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { extractPolicyModel, type PolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  applyReachabilitySkeptic,
  buildDomainTopologyManifest,
  HUNTER_LENSES,
  MAX_HUNTER_TOOL_RESULT_CHARS,
  reHuntSiblings,
  runMultiLensHunters,
} from '../src/server/engine/multi-lens-hunters.ts'
import { runOption7V9Engine, type InvestigatorAction, type Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  consumeSourceCallSlot,
  createSourceCallBudgetState,
  IDENTICAL_SOURCE_CALL_REPEAT_LIMIT,
  recordSourceBudgetWireProgress,
  sourceCallSignature,
} from '../src/server/engine/source-call-budgets.ts'
import { SpendController } from '../src/server/engine/spend-controller.ts'
import { guardLevelRecallDossiers, runShardedAppAudit, type CodeGuidedHypothesis } from '../src/server/engine/whitebox-app-auditor.ts'
import { deduplicateAndSelectDossiers, dossierEvidenceTier, isCodeTracedDossier } from '../src/server/engine/whitebox-hypothesis-selection.ts'
import { resolveObligationScaledHypothesisCap } from '../src/server/run-safety-budgets.ts'

const ORIGIN = 'http://127.0.0.1:4520'
const PRINCIPALS: GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org_a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'org_a_member', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
]
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['cookie'],
  isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const act = (a: Record<string, unknown>): InvestigatorAction => a as unknown as InvestigatorAction

test('direct-oracle verdict rejects (compiled:false) are recorded and drive Tier-2 (prove_hypothesis) escalation of a high-confidence authz lead', async () => {
  const routes = [route('POST', '/api/prefs')]
  const focusedTurns: number[] = [], escalationTools: string[][] = [], verifyKeys: string[][] = []
  const result = await runOption7V9Engine({
    runId: 'run_m3a_direct_oracle_reject',
    leadMarketEnabled: true,
    matrixSweepEnabled: false,
    routes,
    principals: PRINCIPALS,
    allowedOrigins: [ORIGIN],
    maxTurnsPerBranch: 6,
    transport: async req => ({ status: 200, exchangeId: `host_${req.path}`, bodyText: '{"ok":true}' }),
    verifier: async () => ({ verified: false, reason: 'missing_privileged_control: honest privileged control required' }),
    oracleHandlers: { submitVerifyScript: async () => ({ confirmed: false, reason: 'not reproduced' }) },
    onTurn: rec => {
      for (const e of rec.entries) if (e.tool === 'verify_chain') {
        try { verifyKeys.push(Object.keys(JSON.parse(e.result) as Record<string, unknown>).sort()) } catch { /* non-JSON */ }
      }
    },
    turnDriver: async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
      if (req.asset.assetId.startsWith('asset_hunter_')) {
        if (req.asset.assetId !== 'asset_hunter_authz_tenancy_sessions') return [act({ tool: 'complete', summary: 'none' })]
        return [act({ tool: 'submit_specialist_leads', leads: [{ operationKey: 'POST /api/prefs', vulnClass: 'bfla', targetOracle: 'authz', confidence: 0.9, requiredPersonas: ['org_a_member'], summary: 'Preference write may skip the owner role check' }] })]
      }
      if (req.toolNames.includes('submit_verify_script') && !req.toolNames.includes('http_send')) {
        escalationTools.push([...req.toolNames])
        return [act({ tool: 'complete', summary: 'no script' })]
      }
      if (!req.asset.assetId.startsWith('asset_lead_')) return [act({ tool: 'complete', summary: 'n/a' })]
      focusedTurns.push(req.turn)
      if (req.turn === 1) return [act({ tool: 'http_send', principalId: 'org_a_member', origin: ORIGIN, method: 'POST', path: '/api/prefs', body: '{"theme":"dark"}' })]
      if (req.turn === 2) return [act({ tool: 'http_send', principalId: 'org_a_owner', origin: ORIGIN, method: 'POST', path: '/api/prefs', body: '{"theme":"dark"}' })]
      if (req.turn === 3) return [act({ tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' })]
      return [act({ tool: 'complete', summary: 'settled' })]
    },
  })
  assert.ok(focusedTurns.includes(3), `focused lead must reach the verify turn, got ${JSON.stringify(focusedTurns)}`)
  assert.ok(verifyKeys.length >= 1, 'verify_chain must execute')
  assert.equal(result.confirmedFindings.length, 0, '0 FP: rejected verdict stays unconfirmed')
  assert.ok((result.leadMarket?.totalEscalated ?? 0) >= 1, `a recorded direct-oracle reject must escalate the 0.9-confidence lead (snapshot ${JSON.stringify(result.leadMarket)}, verify keys ${JSON.stringify(verifyKeys)})`)
  assert.equal(escalationTools.length, 0, 'authz leads never spend a Tier-2 script-synthesis turn')
  const tier2Notes = JSON.stringify(result.notes.filter(n => n.includes('tier-2')))
  assert.ok(result.notes.some(n => n.includes('tier-2 prove_hypothesis on')), `the escalated authz lead hands off to prove_hypothesis: ${tier2Notes}`)
})

test('source tools: no per-asset quota — 40 distinct calls all run; only an identical zero-progress repeat is refused', () => {
  const s = createSourceCallBudgetState()
  for (let i = 0; i < 40; i += 1) {
    const d = consumeSourceCallSlot(s, 'read_source', sourceCallSignature('read_source', { path: `src/f${i}.ts` }))
    assert.equal(d.allowed, true, `distinct call ${i} must run`)
  }
  const sig = sourceCallSignature('grep_source', { pattern: 'tenantId', path: 'src' })
  assert.equal(sourceCallSignature('grep_source', { path: 'src', pattern: '  tenantId ' }), sig, 'signature is order- and whitespace-insensitive')
  for (let i = 0; i < IDENTICAL_SOURCE_CALL_REPEAT_LIMIT; i += 1) assert.equal(consumeSourceCallSlot(s, 'grep_source', sig).allowed, true)
  const refused = consumeSourceCallSlot(s, 'grep_source', sig)
  assert.equal(refused.allowed, false)
  assert.equal(refused.cappedBy, 'identical_call_stall')
  assert.equal(consumeSourceCallSlot(s, 'http_send', 'x').allowed, true, 'non-source tools are never charged')
  assert.equal(recordSourceBudgetWireProgress(s), true)
  assert.equal(consumeSourceCallSlot(s, 'grep_source', sig).allowed, true, 'a live wire probe resets the stall window')
  assert.equal(s.totalCalls, 43)
  assert.equal(s.stallRefusals, 1)
})

test('SpendController: no spend-target halt at 95% spend; stops only on operator budgets and records the exact stopReason', () => {
  let now = 0
  const spend = new SpendController({ budgetUsd: 10, requestBudget: 100, deadlineMs: 1_000, startedAtMs: 0, now: () => now })
  spend.recordSpend('tactical', 9.5)
  const frontier = { queuedLeads: 0, inFlightLeads: 0, unresolvedOperations: 3, unresolvedObligations: 0 }
  assert.equal(spend.evaluateStop(frontier).shouldStop, false, 'the retired 0.65 spend-target ratio must not halt the run')
  assert.equal(spend.shouldEnterClosedLoop(frontier), true, 'remaining operator budget keeps the closed loop working')
  spend.recordRequests(100)
  const stop = spend.evaluateStop(frontier)
  assert.equal(stop.reason, 'request_budget_reached')
  assert.equal(spend.snapshot().stopReason, 'request_budget_reached')
  now = 2_000
  spend.evaluateStop(frontier)
  assert.equal(spend.snapshot().stopReason, 'request_budget_reached', 'first terminal reason wins')

  const empty = new SpendController({ budgetUsd: 10 })
  assert.equal(empty.evaluateStop({ queuedLeads: 0, inFlightLeads: 0, unresolvedOperations: 0, unresolvedObligations: 0 }).reason, 'frontier_provably_empty')
  empty.noteStop('host_stop', 'operator cancel')
  assert.equal(empty.snapshot().stopReason, 'host_stop', 'frontier exhaustion may be superseded by a later terminal stop')
  assert.equal(empty.snapshot().stopDetail, 'operator cancel')
})

test('5 class-agnostic hunters run in parallel on the tactical pool: a deep trace runs uncapped, repeats stall, every lens settles', async () => {
  const routes = [route('GET', '/api/projects/:id'), route('POST', '/api/import')]
  const executed: string[] = [], reqs: Option7TurnRequest[] = []
  const res = await runMultiLensHunters({
    routes, principals: PRINCIPALS, allowedOrigins: [ORIGIN],
    sourceToolNames: ['read_source', 'grep_source', 'repo_bash', 'code_graph'],
    executeSourceTool: async (sessionId, action) => {
      executed.push(`${sessionId}:${action.tool}`)
      return (action as unknown as { path?: string }).path === 'src/huge.ts' ? 'x'.repeat(MAX_HUNTER_TOOL_RESULT_CHARS * 2) : '{"ok":true}'
    },
    turnDriver: async req => {
      reqs.push(req)
      const lens = req.asset.assetId.replace('asset_hunter_', '')
      if (lens === 'sinks_parsers_injection') {
        if (req.turn <= 30) return [act({ tool: 'read_source', path: req.turn === 1 ? 'src/huge.ts' : `src/file${req.turn}.ts` })]
        return [
          act({ tool: 'submit_specialist_leads', leads: [{ operationKey: 'POST /api/import', vulnClass: 'xxe', targetOracle: 'oob', handlerFileLine: 'src/import.ts:12', confidence: 0.85 }] }),
          act({ tool: 'complete', summary: 'traced' }),
        ]
      }
      if (lens === 'business_logic_crypto_races') return [act({ tool: 'grep_source', pattern: 'balance', path: 'src' })]
      return [act({ tool: 'complete', summary: 'nothing' })]
    },
  })
  assert.deepEqual(res.summaries.map(s => s.lensId).sort(), HUNTER_LENSES.map(l => l.id).sort())
  assert.ok(reqs.every(r => r.role === 'tactical'), 'hunters are Flash-native')
  assert.ok(reqs.every(r => r.asset.assetId.startsWith('asset_hunter_')))
  const sinks = res.summaries.find(s => s.lensId === 'sinks_parsers_injection')!
  assert.equal(sinks.stopReason, 'settled')
  assert.equal(sinks.turns, 31, 'no 4/8-turn cap: the hunter traced 30 distinct source reads before settling')
  assert.equal(sinks.sourceCalls, 30)
  const tooBig = reqs.filter(r => r.asset.assetId === 'asset_hunter_sinks_parsers_injection' && r.turn === 2)[0]!
  const toolMsg = tooBig.messages.find(m => m.role === 'tool')!
  assert.ok(toolMsg.content.length < MAX_HUNTER_TOOL_RESULT_CHARS + 200 && toolMsg.content.includes('byte guard'), 'tool results are byte-truncated (OOM guard), never refused')
  const races = res.summaries.find(s => s.lensId === 'business_logic_crypto_races')!
  assert.equal(races.stopReason, 'identical_call_stall')
  assert.equal(races.stallRefusals >= 1, true)
  assert.equal(res.leads.length, 1)
  assert.equal(res.leads[0]!.id, 'hunt_sinks_parsers_injection_1')
  assert.equal(res.leads[0]!.targetOracle, 'oob')
  assert.equal(res.leads[0]!.pathTemplate, '/api/import')
  for (const lens of ['authz_tenancy_sessions', 'client_browser_edge', 'wildcard_free_cook']) {
    assert.equal(res.summaries.find(s => s.lensId === lens)!.stopReason, 'settled')
  }
})

test('hunters stop on the operator budget, abort, or host stop (never a turn ceiling)', async () => {
  const spend = new SpendController({ budgetUsd: 1 })
  spend.recordSpend('tactical', 1)
  let calls = 0
  const budget = await runMultiLensHunters({ routes: [], principals: PRINCIPALS, allowedOrigins: [ORIGIN], spendController: spend, turnDriver: async () => { calls += 1; return [] } })
  assert.equal(calls, 0)
  assert.ok(budget.summaries.every(s => s.stopReason === 'budget'))
  const host = await runMultiLensHunters({ routes: [], principals: PRINCIPALS, allowedOrigins: [ORIGIN], shouldStop: () => 'operator stop', turnDriver: async () => [] })
  assert.ok(host.summaries.every(s => s.stopReason === 'host_stop'))
  const none = await runMultiLensHunters({ routes: [], principals: PRINCIPALS, allowedOrigins: [ORIGIN] })
  assert.ok(none.summaries.every(s => s.stopReason === 'no_driver'))
})

test('reachability skeptic drops ONLY test-only unbound leads and rebinds loose origins', () => {
  const routes = [route('GET', '/api/projects/:id')]
  const res = applyReachabilitySkeptic([
    { id: 'dead', operationKey: 'POST /internal/seed', method: 'POST', pathTemplate: '/internal/seed', vulnClass: 'bola', targetOracle: 'authz', handlerFileLine: 'tests/fixtures/seed.ts:4' },
    { id: 'live_test_handler', operationKey: 'GET /api/projects/{projectId}', method: 'GET', pathTemplate: '/api/projects/{projectId}', vulnClass: 'bola', targetOracle: 'authz', handlerFileLine: 'src/__tests__/projects.spec.ts:9' },
    { id: 'unbound_prod', operationKey: 'POST /api/unknown', method: 'POST', pathTemplate: '/api/unknown', vulnClass: 'ssrf', targetOracle: 'oob', handlerFileLine: 'src/unknown.ts:3' },
    { id: 'trpc_test', operationKey: 'trpc:team.delete', vulnClass: 'bfla', targetOracle: 'authz', handlerFileLine: 'test/team.test.ts:1' },
  ], routes)
  assert.deepEqual(res.dropped, [{ id: 'dead', reason: 'test_only_unreachable' }])
  assert.deepEqual(res.kept.map(l => l.id), ['live_test_handler', 'unbound_prod', 'trpc_test'])
  assert.equal(res.kept[0]!.origin, ORIGIN)
  assert.equal(res.rebound, 1)
})

test('sibling re-hunter: a confirm enqueues same-method same-shape siblings, then a focused source session extends them', async () => {
  const routes = [route('GET', '/api/projects/:id'), route('GET', '/api/invoices/:id'), route('GET', '/api/reports/:id'), route('POST', '/api/invoices/:id'), route('GET', '/api/me')]
  const det = await reHuntSiblings({ routes, principals: PRINCIPALS, allowedOrigins: [ORIGIN], knownOperationKeys: new Set(['GET /api/reports/:id']),
    trigger: { kind: 'confirmed', operationKey: 'GET /api/projects/:id', method: 'GET', pathTemplate: '/api/projects/:id', vulnClass: 'bola', targetOracle: 'authz' } })
  assert.deepEqual(det.leads.map(l => l.operationKey), ['GET /api/invoices/:id'], 'same shape + method only; known keys skipped')
  assert.equal(det.summary, undefined, 'no model session without source tools')

  const reqs: Option7TurnRequest[] = []
  const withModel = await reHuntSiblings({
    routes, principals: PRINCIPALS, allowedOrigins: [ORIGIN], sourceToolNames: ['grep_source'], executeSourceTool: async () => '{"matches":2}',
    trigger: { kind: 'confirmed', operationKey: 'GET /api/projects/:id', method: 'GET', pathTemplate: '/api/projects/:id', vulnClass: 'bola', targetOracle: 'authz', antipattern: 'findById without tenant filter' },
    turnDriver: async req => {
      reqs.push(req)
      if (req.turn === 1) return [act({ tool: 'grep_source', pattern: 'findById', path: 'src' })]
      return [act({ tool: 'submit_specialist_leads', leads: [{ operationKey: 'POST /api/invoices/:id', confidence: 0.8 }, { operationKey: 'GET /api/invoices/:id' }] }), act({ tool: 'complete', summary: 'done' })]
    },
  })
  assert.deepEqual(withModel.leads.map(l => l.operationKey), ['GET /api/invoices/:id', 'GET /api/reports/:id', 'POST /api/invoices/:id'], 'model-found sibling appended; duplicate of a deterministic sibling dropped')
  assert.equal(withModel.summary?.lensId, 'sibling_rehunt')
  assert.equal(withModel.summary?.stopReason, 'settled')
  assert.ok(reqs.every(r => r.role === 'tactical' && r.asset.assetId === 'asset_hunter_sibling_rehunt'))
})

test('domain topology manifest: roles, auth factors, entity DAG, and credential-minting endpoints', () => {
  const m = buildDomainTopologyManifest({
    principals: PRINCIPALS,
    routes: [route('POST', '/api/auth/login'), route('POST', '/api/auth/2fa/verify'), route('GET', '/api/orgs/:orgId/projects/:projectId'), route('POST', '/api/orgs/:orgId/api-keys'), route('GET', '/api/orgs/:orgId/api-keys')],
  })
  assert.deepEqual(m.roles, ['member', 'owner'])
  assert.deepEqual(m.authFactors, ['api_key', 'password', 'totp_2fa'])
  assert.deepEqual(m.entities, [{ name: 'orgs' }, { name: 'projects', parent: 'orgs' }])
  assert.deepEqual(m.derivedCredentialEndpoints, ['POST /api/orgs/:orgId/api-keys'])
  assert.equal(m.source, 'deterministic')
})

const dossier = (over: Partial<CodeGuidedHypothesis> & { summary: string }): CodeGuidedHypothesis => ({
  priority: 60, evidenceSource: 'llm_audit', ...over,
} as CodeGuidedHypothesis)

test('code-traced model dossiers rank above static_matrix and are reserved, never buried by the untraced LLM share', () => {
  const traced = dossier({ summary: 'traced bola', method: 'GET', pathTemplate: '/api/a/:id', file: 'src/a.ts', line: 12, priority: 50 })
  assert.equal(isCodeTracedDossier(traced), true)
  assert.equal(isCodeTracedDossier({ ...traced, line: undefined }), false)
  assert.equal(isCodeTracedDossier({ ...traced, method: undefined }), false)
  assert.ok(dossierEvidenceTier(traced) > dossierEvidenceTier(dossier({ summary: 's', evidenceSource: 'static_matrix' })))
  assert.ok(dossierEvidenceTier(traced) < dossierEvidenceTier(dossier({ summary: 'o', evidenceSource: 'sibling_diff' })))
  const untraced = Array.from({ length: 20 }, (_, i) => dossier({ summary: `speculative ${i}`, method: 'GET', pathTemplate: `/api/s${i}`, priority: 99 }))
  const obligations = Array.from({ length: 20 }, (_, i) => dossier({ summary: `obligation ${i}`, evidenceSource: 'data_access_obligation', method: 'GET', pathTemplate: `/api/o${i}`, priority: 90 }))
  const tracedSet = Array.from({ length: 4 }, (_, i) => dossier({ summary: `traced ${i}`, method: 'POST', pathTemplate: `/api/t${i}`, file: `src/t${i}.ts`, line: 3, priority: 40 }))
  const sel = deduplicateAndSelectDossiers([...untraced, ...obligations, ...tracedSet], 12, false, 0)
  const picked = new Set(sel.hypotheses.map(h => h.summary))
  for (const t of tracedSet) assert.ok(picked.has(t.summary), `code-traced dossier '${t.summary}' must survive selection: ${[...picked].join(', ')}`)
})

test('obligation-scaled hypothesis cap has no USD bound: $0.50 and $50 runs resolve the same cap (OOM ceiling only)', () => {
  const cheap = resolveObligationScaledHypothesisCap({ baseCap: 20, obligationCount: 100, budgetUsd: 0.5, env: {} })
  const rich = resolveObligationScaledHypothesisCap({ baseCap: 20, obligationCount: 100, budgetUsd: 50, env: {} })
  assert.equal(cheap.cap, 120)
  assert.equal(rich.cap, 120)
  assert.equal(cheap.truncated, false)
  const huge = resolveObligationScaledHypothesisCap({ baseCap: 20, obligationCount: 500, env: {} })
  assert.equal(huge.cap, 150, 'finite OOM ceiling')
  assert.equal(huge.truncated, true, 'structured truncation telemetry')
})

function policyModelOf(files: Readonly<Record<string, string>>): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-m3a-policy-'))
  try {
    for (const [rel, text] of Object.entries(files)) { mkdirSync(dirname(join(root, rel)), { recursive: true }); writeFileSync(join(root, rel), text, 'utf8') }
    return extractPolicyModel({ repoRoot: root, env: {} })
  } finally { rmSync(root, { recursive: true, force: true }) }
}

const billingViews = [
  `from rest_framework import viewsets`,
  `from rest_framework.decorators import action`,
  `from rest_framework.permissions import BasePermission, IsAuthenticated`,
  ``,
  `class IsOrgAdmin(BasePermission):`,
  `    def has_permission(self, request, view):`,
  `        return request.user.membership.role in ('owner', 'admin')`,
  ``,
  `class BillingViewSet(viewsets.ModelViewSet):`,
  `    permission_classes = [IsAuthenticated]`,
  ``,
  `    @action(detail=True, methods=['get'], permission_classes=[IsAuthenticated])`,
  `    def get_billing_overview(self, request, pk=None):`,
  `        return Response([])`,
  ``,
  `    @action(detail=True, methods=['post'], permission_classes=[IsAuthenticated])`,
  `    def update_invoice_address(self, request, pk=None):`,
  `        return Response(status=204)`,
  ``,
  `    @action(detail=True, methods=['post'], permission_classes=[IsOrgAdmin])`,
  `    def change_plan(self, request, pk=None):`,
  `        return Response(status=204)`,
].join('\n')

test('policy extractor: every handler gets a guardStrengthTier; weakly guarded privileged reads become recall leads, kernel premises unchanged', () => {
  const m = policyModelOf({ 'app/billing/views.py': billingViews })
  assert.deepEqual(m.guardTierCounts, { none: 0, authn_only: 2, weak_perm: 0, role_perm: 1, owner_only: 0 })
  const byName = new Map(m.guardLevelLeads.map(l => [l.enclosingSymbol, l]))
  assert.equal(byName.get('get_billing_overview')?.sensitivity, 'privileged_read')
  assert.equal(byName.get('get_billing_overview')?.guardStrengthTier, 'authn_only')
  assert.equal(byName.get('update_invoice_address')?.sensitivity, 'mutation')
  assert.equal(byName.has('change_plan'), false, 'role-guarded handlers are not recall leads')
  // Kernel-facing outputs are untouched by the recall tiering: role premises only come from real role guards.
  assert.deepEqual(m.rolePremises.map(p => [p.kind, p.operationHint]), [['whitebox_guard_premise', 'change_plan']])
  assert.ok(m.missingGuardLeads.every(l => l.guardStrengthTier === 'none'))

  const dossiers = guardLevelRecallDossiers(m.guardLevelLeads, [ORIGIN])
  assert.equal(dossiers.length, 2)
  assert.ok(dossiers.every(d => d.evidenceSource === 'static_matrix' && !(d as { rolePremise?: unknown }).rolePremise), 'recall dossiers never carry a kernel role premise')
})

test('white-box app auditor: follow-ups are uncapped by default and end on an identical zero-progress repeat', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-m3a-wb-'))
  try {
    mkdirSync(join(root, 'app/src'), { recursive: true })
    writeFileSync(join(root, 'app/src/index.ts'), `import { helper } from './helper'\nexport const handler = (req: unknown) => helper(req)\n`, 'utf8')
    writeFileSync(join(root, 'app/src/helper.ts'), `export const helper = (x: unknown) => x\n`, 'utf8')
    const toolNamesPerTurn: string[][] = []
    const res = await runShardedAppAudit({
      repoDir: root,
      appUnits: [{ appId: 'app', relRoot: 'app', framework: 'express', origins: [ORIGIN], entryFiles: ['app/src/index.ts'] }],
      allowedOrigins: [ORIGIN],
      allowedPersonas: ['anon', 'member_a'],
      maxFilesPerApp: 1,
      turnDriver: async req => {
        toolNamesPerTurn.push([...req.toolNames])
        if (req.toolNames.length > 1) return [act({ tool: 'read_app_files', files: ['src/helper.ts'] })]
        return [act({ tool: 'submit_whitebox_hypotheses', hypotheses: [] })]
      },
    })
    assert.equal(toolNamesPerTurn.length, 3, 'initial turn answered + one identical repeat (stall) + forced finalize')
    assert.ok(toolNamesPerTurn[0]!.length > 1 && toolNamesPerTurn[1]!.length > 1, 'follow-up tools stay offered (no 4-turn default cap)')
    assert.deepEqual(toolNamesPerTurn[2], ['submit_whitebox_hypotheses'])
    assert.equal(res.shardResults[0]!.followUpTurns, 1)
  } finally { rmSync(root, { recursive: true, force: true }) }
})

// Origin-coverage frontier exhaustion (classic path). Regression class: with Wave-2 retired, a sibling-vhost asset got ONE
// root branch, so vhosts 2..N went unprobed whenever no browser-discovered per-origin card happened to exist.
const VHOSTS = ['http://a.notes.test:4521', 'http://b.notes.test:4521', 'http://c.notes.test:4521']
const vhostRoutes = (): GridRoute[] => VHOSTS.map(origin => ({
  routeKey: `${origin} GET /api/notes/:id`, origin, method: 'GET', pathTemplate: '/api/notes/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true,
}))
async function runVhostCoverage(onBranch: (branchIdx: number, turn: number, sent: ReadonlySet<string>, origins: readonly string[]) => InvestigatorAction[]) {
  const branches: string[] = [], sent = new Set<string>(), assetOrigins: string[][] = []
  const result = await runOption7V9Engine({
    runId: 'run_m3a_origin_coverage', leadMarketEnabled: false, matrixSweepEnabled: false, routes: vhostRoutes(), principals: PRINCIPALS,
    allowedOrigins: VHOSTS, maxTurnsPerBranch: 4,
    transport: async req => { sent.add(new URL(req.origin).origin); return { status: 200, exchangeId: `host_${sent.size}`, bodyText: '{"ok":true}' } },
    verifier: async () => ({ verified: false, reason: 'not reproduced' }),
    turnDriver: async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
      if (!branches.includes(req.branchId)) { branches.push(req.branchId); assetOrigins.push([...req.asset.origins]) }
      return onBranch(branches.indexOf(req.branchId), req.turn, sent, req.asset.origins)
    },
  })
  return { result, branches, sent, assetOrigins }
}
const probe = (origin: string): InvestigatorAction => act({ tool: 'http_send', principalId: 'org_a_member', origin, method: 'GET', path: '/api/notes/n1' })

test('origin coverage: a sibling-vhost asset probes EVERY origin even when each branch probes only one (focus-agnostic model)', async () => {
  const { result, branches, sent, assetOrigins } = await runVhostCoverage((_b, turn, probed, origins) => {
    if (turn > 1) return [act({ tool: 'complete', summary: 'settled' })]
    const target = origins.find(o => !probed.has(o))
    return target ? [probe(target)] : [act({ tool: 'complete', summary: 'nothing left' })]
  })
  assert.deepEqual(assetOrigins[0]?.length, 3, 'triage groups the sibling vhosts into one multi-origin asset')
  assert.deepEqual([...sent].sort(), [...VHOSTS].sort(), 'every in-scope vhost must be probed')
  assert.equal(branches.length, 3, 'root + one continuation per remaining unprobed origin')
  assert.equal(result.notes.filter(n => n.startsWith('origin coverage:')).length, 2)
})

test('origin coverage: zero-progress continuations exhaust their target (bounded by the origin set, no loop)', async () => {
  const { branches, sent } = await runVhostCoverage((b, turn) => (b === 0 && turn === 1 ? [probe(VHOSTS[0]!)] : [act({ tool: 'complete', summary: 'refuted' })]))
  assert.deepEqual([...sent], [VHOSTS[0]])
  assert.equal(branches.length, 3, 'each unprobed origin gets exactly one focused continuation, then the frontier is closed')
})

test('origin coverage: an unengaged asset (0 exchanges) gets no continuation', async () => {
  const { branches, sent } = await runVhostCoverage(() => [act({ tool: 'complete', summary: 'out of scope' })])
  assert.equal(sent.size, 0)
  assert.equal(branches.length, 1)
})

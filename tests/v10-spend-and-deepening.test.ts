/**
 * v10 Phase 2 funnel fix A — Flash-only SpendController + multi-round LeadMarket deepening + WhiteBox obligations
 * export + `code_graph` / tenancy-RBAC differential prompting.
 *
 * Hermetic and structural: scripted turn drivers, fake clocks, a synthetic route catalog, and the mechanism-kit
 * twins for the white-box obligations export. No network, no live LLM.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { LeadMarket, MAX_LEAD_DEEPENINGS } from '../src/server/engine/lead-market.ts'
import type { InvestigatorAction, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import { escalateStuckLead } from '../src/server/engine/proof-synthesizer.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { buildClosedLoopSweepLeads, executeLeadMarketSweep, runSpecialistAuditors } from '../src/server/engine/specialist-auditors.ts'
import { MAX_CLOSED_LOOP_PASSES, SpendController } from '../src/server/engine/spend-controller.ts'
import { runWhiteBoxPipeline } from '../src/server/engine/whitebox-pipeline.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const KIT = join(import.meta.dirname, '..', 'benchmarks', 'mechanism-kit', 'apps')
const PRINCIPALS: GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org_a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'org_a_member', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
  { id: 'org_b_owner', tenantId: 'org_b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
]
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['cookie'],
  isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
/** 40 distinct routes: reads + mutations, two with SSRF-ish path hints. */
const ROUTES: GridRoute[] = Array.from({ length: 40 }, (_, i) => route(i % 2 === 0 ? 'GET' : 'POST', `/api/res${i}/:id${i === 7 ? '/webhook' : ''}`))
const noOutcome = { confirmedDelta: 0, kernelRejectReasons: [] as string[], failedTrace: [] }

test('Flash-only: reasoning draws on (and is charged to) the tactical pool; hybrid reasoning pool stays isolated', () => {
  const flash = new SpendController({ budgetUsd: 8, hasReasoningPool: false })
  assert.equal(flash.poolShares().reasoning, 0, 'Flash-only keeps the 0/90/10 share table')
  assert.equal(flash.canSpendFromPool('reasoning', 0.02), true, 'Flash-only specialists / Tier-2 must not be starved by a $0 reasoning ceiling')
  assert.equal(flash.fundingPool('reasoning'), 'tactical')
  flash.recordSpend('reasoning', 1.5, 3)
  const snap = flash.snapshot()
  assert.equal(snap.poolSpendUsd.reasoning, 0, 'no spend lands on the 0-USD reasoning pool')
  assert.equal(snap.poolSpendUsd.tactical, 1.5)
  assert.equal(flash.poolRemainingUsd('tactical'), 7.2 - 1.5)
  // Exhaust the tactical pool: reasoning now fails closed too (it never eats the closed-loop share).
  flash.recordSpend('tactical', 5.7)
  assert.equal(flash.canSpendFromPool('reasoning', 0.02), false)
  assert.equal(flash.canSpendFromPool('closed_loop', 0.02), true)

  const hybrid = new SpendController({ budgetUsd: 10, hasReasoningPool: true })
  assert.equal(hybrid.fundingPool('reasoning'), 'reasoning')
  hybrid.recordSpend('reasoning', 3.5)
  assert.equal(hybrid.canSpendFromPool('reasoning', 0.02), false, 'hybrid reasoning pool (35%) is still a hard ceiling')
  assert.equal(hybrid.canSpendFromPool('tactical', 0.02), true)
  assert.equal(hybrid.snapshot().poolSpendUsd.reasoning, 3.5)
})

test('Flash-only: all 4 specialist auditors and Tier-2 ProofSynthesizer invoke the LLM (no 0-call starvation)', async () => {
  const roles: string[] = []
  const turnDriver = async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
    roles.push(req.role ?? 'unset')
    return [{ tool: 'complete', summary: 'none' } as InvestigatorAction]
  }
  const spend = new SpendController({ budgetUsd: 8, hasReasoningPool: false })
  const res = await runSpecialistAuditors({ routes: ROUTES.slice(0, 4), principals: PRINCIPALS, allowedOrigins: [ORIGIN], turnDriver, spendController: spend })
  assert.equal(res.summaries.length, 4)
  assert.ok(res.summaries.every(s => s.llmInvoked), `every specialist must invoke the LLM on Flash-only, got ${JSON.stringify(res.summaries)}`)

  const market = new LeadMarket()
  const lead = market.enqueue({ operationKey: 'GET /api/res0/:id', vulnClass: 'bola', targetOracle: 'authz' }).lead!
  const synth = await escalateStuckLead({
    lead, asset: market.toFocusedAsset(lead, ROUTES, PRINCIPALS), failedTrace: [], turnDriver, spendController: spend,
    submitVerifyScript: async () => ({ confirmed: false, reason: 'n/a' }),
  })
  assert.notEqual(synth.reason, 'reasoning spend pool exhausted')
  assert.equal(roles.length, 5, 'four specialist turns + one Tier-2 turn')
})

test('LeadMarket Wave-2 deepening: only high-signal unconfirmed leads reopen, at most MAX_LEAD_DEEPENINGS times', () => {
  assert.equal(MAX_LEAD_DEEPENINGS, 1)
  const market = new LeadMarket()
  const ids = ['GET /a/:id', 'GET /b/:id', 'GET /c/:id', 'GET /d/:id'].map(op => market.enqueue({ operationKey: op, vulnClass: 'bola', targetOracle: 'authz' }).lead!.id)
  const [probed, rejected, quiet, confirmed] = ids as [string, string, string, string]
  for (const _ of ids) market.popNext()
  market.recordProbeSignal(probed, 3)
  market.recordRefute(probed)
  market.recordKernelReject(rejected, 'missing control exchange')
  market.recordRefute(rejected)
  market.recordRefute(quiet)
  market.recordProbeSignal(confirmed, 2)
  market.recordConfirm(confirmed)

  assert.deepEqual(market.listDeepeningCandidates().map(l => l.id), [rejected, probed], 'kernel-rejected first, then probed; quiet/confirmed never')
  assert.equal(market.reopenForDeepening(quiet), null)
  assert.equal(market.reopenForDeepening(confirmed), null)
  const reopened = market.reopenForDeepening(rejected)!
  assert.equal(reopened.status, 'queued')
  assert.match(reopened.summary ?? '', /Wave-2 deepening.*prior kernel gap: missing control exchange/)
  assert.equal(market.frontierState().queuedLeads, 1)
  assert.equal(market.popNext()?.id, rejected)
  market.recordRefute(rejected)
  assert.equal(market.reopenForDeepening(rejected), null, 'per-lead deepening cap (no infinite re-queue)')
  // A deduped re-enqueue of a refuted lead stays a no-op (deepening is the only explicit reopen path).
  const dup = market.enqueue({ operationKey: 'GET /c/:id', vulnClass: 'bola', targetOracle: 'authz' })
  assert.equal(dup.deduplicated, true)
  assert.equal(market.getLead(quiet)?.status, 'refuted')
})

test('closed-loop sweep frontier covers ALL routes across tenancy / RBAC / SSRF / injection / stateful classes', () => {
  const leads = buildClosedLoopSweepLeads({ routes: [...ROUTES, ROUTES[0]!], principals: PRINCIPALS })
  const ops = new Set(leads.map(l => l.operationKey))
  assert.equal(ops.size, 40, 'every distinct route is swept (no slice(0, 16) micro-cap), duplicates collapsed')
  const classes = new Set(leads.map(l => l.vulnClass))
  for (const c of ['cross_tenant_data_access', 'bfla', 'privilege_escalation', 'ssrf', 'mass_assignment', 'injection']) assert.ok(classes.has(c), `missing ${c}`)
  // Tier order: every tenancy lead precedes every RBAC / sink lead.
  const lastTenancy = leads.map(l => l.vulnClass).lastIndexOf('cross_tenant_data_access')
  const firstOther = leads.findIndex(l => l.vulnClass !== 'cross_tenant_data_access')
  assert.ok(lastTenancy < firstOther)
})

test('executeLeadMarketSweep runs bounded multi-round closed loops, sweeps past 16 routes, and deepens each signal lead once', async () => {
  let nowMs = 0
  const runs = new Map<string, number>()
  const notes: string[] = []
  const sweep = await executeLeadMarketSweep({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], budgetUsd: 8, hasReasoningPool: false,
    startedAtMs: 0, deadlineMs: 60 * 60_000, now: () => nowMs, onNote: n => notes.push(n),
    runFocusedAsset: async (_asset, lead) => {
      nowMs += 1_000
      runs.set(lead.id, (runs.get(lead.id) ?? 0) + 1)
      const probed = lead.operationKey.startsWith('GET')
      return { ...noOutcome, failedTrace: probed ? [{ exchangeId: `ex_${lead.id}`, method: 'GET', origin: ORIGIN, path: '/x', status: 200 }] : [] }
    },
  })
  assert.ok(sweep.spend.closedLoopPasses >= 2, `expected multiple closed-loop passes, got ${sweep.spend.closedLoopPasses}`)
  assert.ok(sweep.spend.closedLoopPasses <= MAX_CLOSED_LOOP_PASSES)
  const executedOps = new Set(sweep.assets.map(a => a.routes[0]!.pathTemplate))
  assert.ok(executedOps.size > 16, `closed loop must sweep beyond the old 16-route cap, got ${executedOps.size}`)
  assert.ok([...runs.values()].every(n => n <= 1 + MAX_LEAD_DEEPENINGS), 'no lead runs more than once + one deepening')
  assert.ok([...runs.values()].some(n => n === 2), 'at least one high-signal lead got a Wave-2 deepening pass')
  assert.ok(notes.some(n => n.includes('deepened')), JSON.stringify(notes.slice(-3)))
})

test('closed loop exits cleanly when a pass would add 0 leads, and honors the unbudgeted 2-pass default and abort', async () => {
  const notes: string[] = []
  let executed = 0
  await executeLeadMarketSweep({
    routes: [route('GET', '/api/only/:id')], principals: PRINCIPALS, allowedOrigins: [ORIGIN], onNote: n => notes.push(n),
    runFocusedAsset: async () => { executed += 1; return noOutcome },
  })
  assert.ok(executed >= 1 && executed <= 4, `tiny catalog drains then stops, executed ${executed}`)
  assert.ok(notes.some(n => n.includes('closed loop exhausted')), `0-new-lead pass must exit, got ${JSON.stringify(notes)}`)

  assert.equal(new SpendController({}).maxClosedLoopPasses, 2, 'unbudgeted runs keep the conservative 2-pass default')
  assert.equal(new SpendController({ budgetUsd: 8 }).maxClosedLoopPasses, 16, 'budgeted runs deepen across maxDynamicRounds()')
  assert.equal(new SpendController({ budgetUsd: 500, maxClosedLoopPasses: 99 }).maxClosedLoopPasses, MAX_CLOSED_LOOP_PASSES)

  const unbudgeted = await executeLeadMarketSweep({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], onNote: n => notes.push(n), runFocusedAsset: async () => noOutcome,
  })
  assert.equal(unbudgeted.spend.closedLoopPasses, 2)
  assert.ok(notes.some(n => n.includes('closed loop truncated at 2 pass(es)')), 'truncation is surfaced, never silent')

  const ctrl = new AbortController()
  let afterAbort = 0
  const aborted = await executeLeadMarketSweep({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], budgetUsd: 8, signal: ctrl.signal,
    runFocusedAsset: async () => { afterAbort += 1; ctrl.abort(); return noOutcome },
  })
  assert.equal(aborted.spend.closedLoopPasses, 0)
  assert.ok(afterAbort <= 12, `abort stops the drain promptly (in-flight workers only), got ${afterAbort}`)

  let spent = 0
  const capped = await executeLeadMarketSweep({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], budgetUsd: 8, spentUsd: () => spent,
    runFocusedAsset: async () => { spent += 0.5; return noOutcome },
  })
  assert.ok(spent <= 8 * 0.65 + 12 * 0.5, `USD target stops the loop (spent ${spent})`)
  assert.equal(capped.spend.closedLoopPasses, 0)
})

test('WhiteBox pipeline returns data-access obligations only when non-empty', { skip: !existsSync(KIT) }, async () => {
  const turnDriver = async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> =>
    req.toolNames.includes('submit_whitebox_hypotheses')
      ? [{ tool: 'submit_whitebox_hypotheses', hypotheses: [] } as unknown as InvestigatorAction]
      : [{ tool: 'complete', summary: 'none' } as InvestigatorAction]
  const vuln = await runWhiteBoxPipeline({ repoDir: join(KIT, 'edgekit', 'vulnerable'), allowedOrigins: [ORIGIN], allowedPersonas: ['org_a_owner'], turnDriver, trivy: 'off', env: {} })
  assert.ok((vuln.obligations?.length ?? 0) > 0, 'vulnerable twin exports its obligations')
  assert.equal(vuln.obligations!.length, vuln.matrixStats.dataAccessObligations)

  const empty = mkdtempSync(join(tmpdir(), 'kovo-wb-empty-'))
  try {
    writeFileSync(join(empty, 'README.md'), '# empty\n')
    const none = await runWhiteBoxPipeline({ repoDir: empty, allowedOrigins: [ORIGIN], allowedPersonas: ['org_a_owner'], turnDriver, trivy: 'off', env: {} })
    assert.ok(!('obligations' in none), 'no obligations key when none were found (byte-identical shape)')
  } finally { rmSync(empty, { recursive: true, force: true }) }
})

test('asset-owner system prompt teaches code_graph tracing (white-box) and tenancy / RBAC differential exchanges', () => {
  const asset = { assetId: 'a1', category: 'bola', title: 't', origins: [ORIGIN], routes: ROUTES.slice(0, 2), principals: PRINCIPALS, invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 1 }
  const wb = renderAssetOwnerSystemPrompt({ asset, principals: PRINCIPALS, allowedOrigins: [ORIGIN], hasSourceTools: true })
  assert.match(wb, /code_graph is available, trace route -> middleware -> handler -> DB\/ORM sink/)
  assert.match(wb, /tenancy_canary/)
  assert.match(wb, /intra_tenant_rbac_bfla/)
  assert.match(wb, /baseline exchange.*denied control exchange.*attacker\/member persona.*verify_chain/)
  const bb = renderAssetOwnerSystemPrompt({ asset, principals: PRINCIPALS, allowedOrigins: [ORIGIN] })
  assert.doesNotMatch(bb, /code_graph/, 'black-box prompts never advertise code_graph')
  assert.match(bb, /tenancy_canary/)
  assert.equal(renderAssetOwnerSystemPrompt({ asset, principals: PRINCIPALS, allowedOrigins: [ORIGIN], hasSourceTools: true }), wb, 'prompt stays byte-stable')
})

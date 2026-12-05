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
import { PROVE_HYPOTHESIS_PROMPT_RULE } from '../src/server/engine/option7-prove-hypothesis.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { buildUncoveredFrontierLeads, executeLeadMarketSweep, runSpecialistAuditors } from '../src/server/engine/specialist-auditors.ts'
import { SpendController } from '../src/server/engine/spend-controller.ts'
import { runWhiteBoxPipeline } from '../src/server/engine/whitebox-pipeline.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const KIT = join(import.meta.dirname, 'fixtures', 'mechanism-kit-twins')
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

test('v11: pool shares are attribution telemetry only — any pool may spend while the run-wide USD budget has headroom', () => {
  const flash = new SpendController({ budgetUsd: 8, hasReasoningPool: false })
  assert.equal(flash.poolShares().reasoning, 0, 'Flash-only keeps the 0/90/10 attribution table')
  assert.equal(flash.canSpendFromPool('reasoning', 0.02), true, 'Flash-only hunters / Tier-2 are never starved by a $0 reasoning share')
  assert.equal(flash.fundingPool('reasoning'), 'tactical')
  flash.recordSpend('reasoning', 1.5, 3)
  const snap = flash.snapshot()
  assert.equal(snap.poolSpendUsd.reasoning, 0, 'no spend lands on the 0-USD reasoning pool')
  assert.equal(snap.poolSpendUsd.tactical, 1.5)
  // Over the tactical attribution share (7.2) but under the $8 operator budget: still allowed.
  flash.recordSpend('tactical', 5.9)
  assert.equal(flash.canSpendFromPool('reasoning', 0.02), true)
  assert.equal(flash.canSpendFromPool('closed_loop', 0.02), true)
  flash.recordSpend('tactical', 0.6)
  assert.equal(flash.canSpendFromPool('tactical', 0.02), false, 'only the run-wide operator budget is a hard ceiling')

  const hybrid = new SpendController({ budgetUsd: 10, hasReasoningPool: true })
  assert.equal(hybrid.fundingPool('reasoning'), 'reasoning')
  hybrid.recordSpend('reasoning', 3.5)
  assert.equal(hybrid.canSpendFromPool('reasoning', 0.02), true, 'the 35% reasoning share is no longer a premature halt')
  assert.equal(hybrid.snapshot().poolSpendUsd.reasoning, 3.5)
})

test('Flash-only: all 5 hunters and Tier-2 ProofSynthesizer invoke the LLM on the tactical pool (no 0-call starvation)', async () => {
  const roles: string[] = []
  const turnDriver = async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
    roles.push(req.role ?? 'unset')
    return [{ tool: 'complete', summary: 'none' } as InvestigatorAction]
  }
  const spend = new SpendController({ budgetUsd: 8, hasReasoningPool: false })
  const res = await runSpecialistAuditors({ routes: ROUTES.slice(0, 4), principals: PRINCIPALS, allowedOrigins: [ORIGIN], turnDriver, spendController: spend })
  assert.equal(res.summaries.length, 4, 'deterministic specialist seeds stay (zero-LLM floor)')
  assert.equal(res.hunterSummaries.length, 5)
  assert.ok(res.hunterSummaries.every(s => s.turns === 1 && s.stopReason === 'settled'), JSON.stringify(res.hunterSummaries))
  assert.ok(roles.every(r => r === 'tactical'), `hunters are Flash-native, got ${JSON.stringify(roles)}`)

  const market = new LeadMarket()
  const lead = market.enqueue({ operationKey: 'GET /api/res0/:id', vulnClass: 'bola', targetOracle: 'script_proof' }).lead! // authz hands off to prove_hypothesis (0 turns)
  const synth = await escalateStuckLead({
    lead, asset: market.toFocusedAsset(lead, ROUTES, PRINCIPALS), failedTrace: [], turnDriver, spendController: spend,
    submitVerifyScript: async () => ({ confirmed: false, reason: 'n/a' }),
  })
  assert.notEqual(synth.reason, 'reasoning spend pool exhausted')
  assert.equal(roles.length, 6, 'five hunter turns + one Tier-2 turn')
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

test('uncovered-operation frontier: exactly one class-agnostic lead per untouched live operation (no Cartesian spray)', () => {
  const leads = buildUncoveredFrontierLeads({ routes: [...ROUTES, ROUTES[0]!], principals: PRINCIPALS }, new Set())
  const ops = new Set(leads.map(l => l.operationKey))
  assert.equal(ops.size, 40, 'every distinct route is on the frontier, duplicates collapsed')
  assert.equal(leads.length, 40, 'one lead per operation (the retired sweep emitted up to 5 per route)')
  assert.ok(leads.every(l => l.specialistId === 'wildcard_free_cook' && l.vulnClass === 'unclassified'))
  const attempted = new Set(['GET /api/res0/:id', 'POST /api/res1/:id'])
  assert.equal(buildUncoveredFrontierLeads({ routes: ROUTES, principals: PRINCIPALS }, attempted).length, 38, 'attempted operations leave the frontier')
})

test('executeLeadMarketSweep works the frontier until exhausted, sweeps past 16 routes, and deepens each signal lead once', async () => {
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
  assert.ok(sweep.spend.closedLoopPasses >= 1, `expected closed-loop passes, got ${sweep.spend.closedLoopPasses}`)
  assert.equal(sweep.spend.stopReason, 'frontier_provably_empty', 'v11 stops only on provable frontier exhaustion (budget left)')
  const executedOps = new Set(sweep.assets.map(a => a.routes[0]!.pathTemplate))
  assert.ok(executedOps.size > 16, `closed loop must sweep beyond the old 16-route cap, got ${executedOps.size}`)
  assert.ok([...runs.values()].every(n => n <= 1 + MAX_LEAD_DEEPENINGS), 'no lead runs more than once + one deepening')
  assert.ok([...runs.values()].some(n => n === 2), 'at least one high-signal lead got a Wave-2 deepening pass')
  assert.ok(notes.some(n => n.includes('deepened')), JSON.stringify(notes.slice(-3)))
})

test('closed loop exits only on provable frontier exhaustion, budget, or abort (no pass cap, no spend-target halt)', async () => {
  const notes: string[] = []
  let executed = 0
  const tiny = await executeLeadMarketSweep({
    routes: [route('GET', '/api/only/:id')], principals: PRINCIPALS, allowedOrigins: [ORIGIN], onNote: n => notes.push(n),
    runFocusedAsset: async () => { executed += 1; return noOutcome },
  })
  assert.ok(executed >= 1 && executed <= 4, `tiny catalog drains then stops, executed ${executed}`)
  assert.ok(notes.some(n => n.includes('frontier exhausted')), `0-new-work pass must exit, got ${JSON.stringify(notes)}`)
  assert.equal(tiny.spend.stopReason, 'frontier_provably_empty')

  const unbudgeted = await executeLeadMarketSweep({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], onNote: n => notes.push(n), runFocusedAsset: async () => noOutcome,
  })
  assert.equal(new Set(unbudgeted.assets.map(a => a.routes[0]?.pathTemplate)).size, 40, 'every live operation is worked (retired 2-pass truncation)')
  assert.equal(unbudgeted.spend.stopReason, 'frontier_provably_empty')

  const ctrl = new AbortController()
  let afterAbort = 0
  const aborted = await executeLeadMarketSweep({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], budgetUsd: 8, signal: ctrl.signal,
    runFocusedAsset: async () => { afterAbort += 1; ctrl.abort(); return noOutcome },
  })
  assert.equal(aborted.spend.closedLoopPasses, 0)
  assert.equal(aborted.spend.stopReason, 'aborted')
  assert.ok(afterAbort <= 12, `abort stops the drain promptly (in-flight workers only), got ${afterAbort}`)

  let spent = 0
  const capped = await executeLeadMarketSweep({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], budgetUsd: 8, spentUsd: () => spent,
    runFocusedAsset: async () => { spent += 0.5; return noOutcome },
  })
  assert.ok(spent > 8 * 0.65, `no premature 65% spend-target halt (spent ${spent})`)
  assert.ok(spent <= 8 + 12 * 0.5, `the operator USD budget stops the loop (spent ${spent})`)
  assert.equal(capped.spend.stopReason, 'budget_exhausted')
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

test('asset-owner system prompt teaches code_graph tracing (white-box) and routes tenancy / RBAC differentials to prove_hypothesis', () => {
  const asset = { assetId: 'a1', category: 'bola', title: 't', origins: [ORIGIN], routes: ROUTES.slice(0, 2), principals: PRINCIPALS, invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 1 }
  const wb = renderAssetOwnerSystemPrompt({ asset, principals: PRINCIPALS, allowedOrigins: [ORIGIN], hasSourceTools: true })
  assert.match(wb, /code_graph is available, trace route -> middleware -> handler -> DB\/ORM sink/)
  assert.ok(wb.includes(PROVE_HYPOTHESIS_PROMPT_RULE), 'tenancy / RBAC hypotheses are compiled by the host via prove_hypothesis')
  assert.match(wb, /tenancy_read/)
  assert.match(wb, /intra_tenant_rbac/)
  assert.doesNotMatch(wb, /"oracle":"tenancy_canary"/, 'no hand-stitched authz verify_chain recipe beside prove_hypothesis')
  const bb = renderAssetOwnerSystemPrompt({ asset, principals: PRINCIPALS, allowedOrigins: [ORIGIN] })
  assert.doesNotMatch(bb, /code_graph/, 'black-box prompts never advertise code_graph')
  assert.ok(bb.includes(PROVE_HYPOTHESIS_PROMPT_RULE))
  assert.equal(renderAssetOwnerSystemPrompt({ asset, principals: PRINCIPALS, allowedOrigins: [ORIGIN], hasSourceTools: true }), wb, 'prompt stays byte-stable')
})

/**
 * V10 Phase 2 — Budget-Driven Lead Market, SpendController, 4 Reasoning Specialists,
 * Tier-2 ProofSynthesizer, Stall-Governed Source Budgets, and Multi-Oracle Tool Wiring.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { DataAccessObligation } from '../src/server/discovery/audit/data-access-obligations.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { DEEP_RUN_MAX_ASSETS, resolveDeepRunMaxAssets, resolveLeadMarketBreadth } from '../src/server/engine/deep-run-breadth.ts'
import { HIGH_CONFIDENCE_LEAD_EVIDENCE, LeadMarket, leadEscalationRejectThreshold } from '../src/server/engine/lead-market.ts'
import { OPTION7_PI_TOOLS } from '../src/server/engine/live-turn-driver.ts'
import { runOption7V9Engine, type InvestigatorAction, type Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import { escalateStuckLead, isLeadEligibleForEscalation, validateSynthesizedVerifyScript } from '../src/server/engine/proof-synthesizer.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import {
  consumeSourceCallSlot, createSourceCallBudgetState, FOCUSED_LEAD_ASSET_ID_PREFIX, IDENTICAL_SOURCE_CALL_REPEAT_LIMIT,
  isSourceCallTool, MAX_SOURCE_CALLS_PER_ASSET, recordSourceBudgetWireProgress, SOURCE_CALL_TOOLS,
} from '../src/server/engine/source-call-budgets.ts'
import {
  detectLeadSetupWall, EMPTY_BRANCH_EXHAUSTION_STREAK, executeLeadMarketSweep, resolveSpecialistModelPool, runSpecialistAuditors, SPECIALIST_AUDITORS,
} from '../src/server/engine/specialist-auditors.ts'
import { isV10LeadMarketEnabled, SpendController } from '../src/server/engine/spend-controller.ts'

const ORIGIN = 'http://127.0.0.1:44100'
const PRINCIPALS: GridPrincipal[] = [
  { id: 'anon', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false },
  { id: 'org_a_member', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
  { id: 'org_a_owner', tenantId: 'org_a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'org_b_member', tenantId: 'org_b', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true },
]

function makeProfile(overrides: Partial<ResolvedModelProfile> & { id: string; name: string }): ResolvedModelProfile {
  return {
    provider: 'openrouter',
    model: 'deepseek/deepseek-v4.1-flash',
    endpoint: 'https://openrouter.ai/api/v1',
    protocol: 'responses',
    apiKey: 'test-key',
    enabled: true,
    priority: 100,
    roleAffinity: 'any',
    maxRetries: 1,
    timeoutMs: 30_000,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
    ...overrides,
  } as ResolvedModelProfile
}

test('1: SpendController enforces 35/55/10 pool allocation, Flash-only concurrency widening (8-12), and >=65% spend vs provably-empty-frontier stop conditions', () => {
  assert.equal(isV10LeadMarketEnabled({}), true, 'KOVO_V10_LEAD_MARKET defaults ON (certified by Layer 1 + Layer 2 + OSS KVM)')
  assert.equal(isV10LeadMarketEnabled({ KOVO_V10_LEAD_MARKET: '1' }), true)
  assert.equal(isV10LeadMarketEnabled({ KOVO_V10_LEAD_MARKET: 'true' }), true)
  for (const optOut of ['0', 'false', 'off']) assert.equal(isV10LeadMarketEnabled({ KOVO_V10_LEAD_MARKET: optOut }), false, `explicit opt-out ${optOut}`)

  let nowMs = 1_000_000
  const hybrid = new SpendController({
    budgetUsd: 20,
    deadlineMs: nowMs + 60 * 60_000,
    startedAtMs: nowMs,
    now: () => nowMs,
    hasReasoningPool: true,
  })
  const alloc = hybrid.allocationsUsd()
  assert.equal(alloc.reasoning, 7)
  assert.equal(alloc.tactical, 11)
  assert.equal(alloc.closed_loop, 2)
  assert.equal(hybrid.recommendedConcurrency(12), 4)

  // At $0.25 spent of $20 with active frontier, must NOT stop early
  hybrid.recordSpend('tactical', 0.25, 4)
  const early = hybrid.evaluateStop({ queuedLeads: 20, inFlightLeads: 0, unresolvedOperations: 20, unresolvedObligations: 5 })
  assert.equal(early.shouldStop, false)

  // v11: no premature spend-target halt — 65% ($13.00 of $20) keeps going; only the full operator budget stops the run
  hybrid.recordSpend('tactical', 10.75, 50)
  hybrid.recordSpend('reasoning', 2.0, 10)
  const midRun = hybrid.evaluateStop({ queuedLeads: 5, inFlightLeads: 0, unresolvedOperations: 5, unresolvedObligations: 1 })
  assert.equal(midRun.shouldStop, false)
  hybrid.recordSpend('tactical', 7.0, 1)
  const budgetHit = hybrid.evaluateStop({ queuedLeads: 5, inFlightLeads: 0, unresolvedOperations: 5, unresolvedObligations: 1 })
  assert.equal(budgetHit.shouldStop, true)
  assert.equal(budgetHit.reason, 'budget_exhausted')

  // Provably-empty frontier stops cleanly even when well below 65% spend
  const emptyRun = new SpendController({ budgetUsd: 10, deadlineMs: nowMs + 30 * 60_000, startedAtMs: nowMs, now: () => nowMs })
  emptyRun.recordSpend('tactical', 1.0, 12)
  const emptyStop = emptyRun.evaluateStop({ queuedLeads: 0, inFlightLeads: 0, unresolvedOperations: 0, unresolvedObligations: 0 })
  assert.equal(emptyStop.shouldStop, true)
  assert.equal(emptyStop.reason, 'frontier_provably_empty')
  assert.equal(emptyRun.snapshot(0).truncated, false)

  // Closed-loop trigger fires when the primary queue drained and operator budget remains (no remaining-fraction floor)
  assert.equal(
    emptyRun.shouldEnterClosedLoop({ queuedLeads: 0, inFlightLeads: 0, unresolvedOperations: 2, unresolvedObligations: 0 }),
    true,
  )
  nowMs += 24 * 60_000 // only 20% wall-clock remaining -> v11 still works the frontier until the deadline itself
  assert.equal(
    emptyRun.shouldEnterClosedLoop({ queuedLeads: 0, inFlightLeads: 0, unresolvedOperations: 2, unresolvedObligations: 0 }),
    true,
  )
  nowMs += 7 * 60_000 // past the operator deadline -> stop
  assert.equal(
    emptyRun.shouldEnterClosedLoop({ queuedLeads: 0, inFlightLeads: 0, unresolvedOperations: 2, unresolvedObligations: 0 }),
    false,
  )

  // Single-profile (Flash-only) fallback widens concurrency to 8-12 and reallocates reasoning share into tactical
  const flashOnly = new SpendController({ budgetUsd: 12, hasReasoningPool: false })
  assert.equal(flashOnly.poolShares().reasoning, 0)
  assert.equal(flashOnly.poolShares().tactical, 0.9)
  const cSmall = flashOnly.recommendedConcurrency(4)
  const cLarge = flashOnly.recommendedConcurrency(40)
  assert.ok(cSmall >= 8 && cSmall <= 12, `Flash-only small queue concurrency must be in [8,12], got ${cSmall}`)
  assert.ok(cLarge >= 8 && cLarge <= 12, `Flash-only large queue concurrency must be in [8,12], got ${cLarge}`)
})

test('2: LeadMarket orders leads by Beta-posterior value/dollar, admits losslessly (zero eviction), retains unmapped observations, and triggers escalation after 2 kernel rejects', () => {
  const market = new LeadMarket()
  assert.equal(market.capacity, Number.POSITIVE_INFINITY, 'C7: the market is unbounded (spill, never evict)')

  // Unmapped lead (no operationKey) becomes a CodeObservation, never enqueued
  const obsRes = market.enqueue({ vulnClass: 'cross_tenant_data_access', targetOracle: 'authz', handlerFileLine: 'src/db.ts:42', summary: 'unmapped helper' })
  assert.equal(obsRes.accepted, false)
  assert.ok(obsRes.observation)
  assert.equal(market.listObservations().length, 1)
  assert.equal(market.size(), 0)

  // Enqueue two classes with different severity/cost ratios
  const cheapHigh = market.enqueue({
    id: 'lead_bola_1', operationKey: 'GET /api/projects/:id', origin: ORIGIN, method: 'GET', pathTemplate: '/api/projects/:id',
    vulnClass: 'cross_tenant_data_access', targetOracle: 'authz', expectedCostUsd: 0.05, evidenceStrength: 0.9,
  })
  const expensiveLow = market.enqueue({
    id: 'lead_redirect_1', operationKey: 'GET /auth/next', origin: ORIGIN, method: 'GET', pathTemplate: '/auth/next',
    vulnClass: 'open_redirect', targetOracle: 'redirect', expectedCostUsd: 0.25, evidenceStrength: 0.4,
  })
  assert.equal(cheapHigh.accepted, true)
  assert.equal(expensiveLow.accepted, true)

  const first = market.popNext()
  assert.equal(first?.id, 'lead_bola_1', 'higher value-per-dollar lead must pop first')

  // Online Beta posterior update: confirming cross_tenant_data_access lifts subsequent same-class priority
  const bola2 = market.enqueue({
    id: 'lead_bola_2', operationKey: 'PATCH /api/projects/:id', origin: ORIGIN, method: 'PATCH', pathTemplate: '/api/projects/:id',
    vulnClass: 'cross_tenant_data_access', targetOracle: 'authz', expectedCostUsd: 0.08, evidenceStrength: 0.65,
  }).lead!
  const beforeScore = bola2.priorityScore
  market.recordConfirm('lead_bola_1')
  assert.ok(market.getLead('lead_bola_2')!.priorityScore > beforeScore, 'confirming same class must raise Beta posterior alpha and priorityScore')

  // Refuting open_redirect lowers open_redirect posterior
  const redirect2 = market.enqueue({
    id: 'lead_redirect_2', operationKey: 'GET /go', origin: ORIGIN, method: 'GET', pathTemplate: '/go',
    vulnClass: 'open_redirect', targetOracle: 'redirect', expectedCostUsd: 0.08, evidenceStrength: 0.6,
  }).lead!
  const redBefore = redirect2.priorityScore
  market.popNext() // pops lead_bola_2
  market.recordRefute('lead_redirect_1')
  assert.ok(market.getLead('lead_redirect_2')!.priorityScore < redBefore, 'refuting same class must raise Beta posterior beta and lower priorityScore')

  // Kernel rejection escalation trigger after 2 rejects with missingEvidence (low-confidence lead, evidenceStrength < 0.7)
  const rej1 = market.recordKernelReject('lead_bola_2', 'missing clean denied control')
  assert.equal(rej1.shouldEscalate, false)
  assert.equal(rej1.kernelRejects, 1)
  const rej2 = market.recordKernelReject('lead_bola_2', 'missing cross-tenant readback proof')
  assert.equal(rej2.shouldEscalate, true)
  assert.equal(rej2.kernelRejects, 2)
  assert.equal(isLeadEligibleForEscalation(market.getLead('lead_bola_2')!), true)

  // Lossless admission: every distinct lead is retained (no 250-lead cap, zero eviction)
  const bulk = new LeadMarket()
  for (let i = 0; i < 265; i += 1) {
    bulk.enqueue({
      operationKey: `POST /api/items/${i}`,
      vulnClass: 'broken_access_control',
      targetOracle: 'authz',
      evidenceStrength: 0.5 + (i % 40) * 0.01,
    })
  }
  assert.equal(bulk.size(), 265)
  assert.equal(bulk.snapshot().truncatedCount, 0)
})

test('2b: LeadMarket admits leads losslessly past the legacy 250 active / 1000 hard ceilings and never evicts (C7 zero-drop frontier)', () => {
  // The deprecated `capacity` option is ignored: the frontier spills, it never rejects or evicts.
  const market = new LeadMarket({ capacity: 3 })
  assert.equal(market.capacity, Number.POSITIVE_INFINITY)
  assert.equal(market.hardCapacity, Number.POSITIVE_INFINITY)
  assert.equal(new LeadMarket().hardCapacity, Number.POSITIVE_INFINITY)
  const enqueueRoute = (i: number) => market.enqueue({ operationKey: `GET /api/route/${i}`, vulnClass: 'broken_access_control', targetOracle: 'authz' })
  const total = 1200
  for (let i = 0; i < total; i += 1) assert.equal(enqueueRoute(i).accepted, true, `lead ${i} must be admitted (no active cap)`)
  assert.equal(market.size(), total)
  let snap = market.snapshot()
  assert.equal(snap.totalQueued, total, 'all admitted leads stay queued (more than the legacy 3 / 250 active caps)')
  assert.equal(snap.truncatedCount, 0)
  // Resolve some leads and keep enqueueing: resolved leads are retained, new routes are still admitted.
  for (let k = 0; k < 300; k += 1) {
    const lead = market.popNext()!
    if (k % 3 === 0) market.recordConfirm(lead.id)
    else market.recordRefute(lead.id)
  }
  for (let i = total; i < total + 100; i += 1) assert.equal(enqueueRoute(i).accepted, true)
  assert.equal(market.size(), total + 100, 'zero eviction: resolved and queued leads are all retained')
  snap = market.snapshot()
  assert.equal(snap.totalQueued, total + 100 - 300)
  assert.equal(snap.truncatedCount, 0)
  // Every queued lead drains exactly once (no lost or duplicate pulls).
  const seen = new Set<string>()
  for (let lead = market.popNext(); lead; lead = market.popNext()) {
    assert.ok(!seen.has(lead.id), `duplicate pull ${lead.id}`)
    seen.add(lead.id)
    market.recordRefute(lead.id)
  }
  assert.equal(seen.size, total + 100 - 300)
})

test('2c: LeadMarket snapshot reports conservation-asserted FrontierLedger coverage and a byte-bounded topLeads window', () => {
  const market = new LeadMarket()
  const total = 400
  for (let i = 0; i < total; i += 1) {
    market.enqueue({ operationKey: i % 4 === 0 ? `trpc:items.get${i}` : `GET /api/cov/${i}`, vulnClass: 'broken_access_control', targetOracle: 'authz' })
  }
  let snap = market.snapshot()
  assert.equal(snap.coverage.discoveredTotal, total)
  assert.equal(snap.coverage.totals.queued, total)
  assert.equal(snap.coverage.stopReason, null, 'queued leads remain: the frontier is still running')
  assert.ok(snap.topLeads.length > 0 && snap.topLeads.length < total, 'topLeads is a bounded render window')
  assert.equal(snap.topLeads.length + snap.topLeadsOmitted, total, 'omitted leads are counted, never silently dropped')
  assert.ok(snap.topLeads.reduce((n, l) => n + Buffer.byteLength(JSON.stringify(l)), 0) <= 2_048, 'physical byte bound, not a count cap')

  const confirmed = market.popNext()!, refuted = market.popNext()!, escalated = market.popNext()!
  market.popNext() // left in flight
  market.recordConfirm(confirmed.id)
  market.recordKernelReject(refuted.id, 'missing victim readback')
  market.recordRefute(refuted.id)
  market.resolveEscalation(escalated.id, false)
  assert.ok(market.reopenForDeepening(refuted.id), 'a refuted lead with a kernel reject is Wave-2 deepenable')
  snap = market.snapshot()
  const t = snap.coverage.totals
  assert.equal(t.discovered, total)
  assert.equal(t.discovered, t.queued + t.inFlight + t.probed + t.physicallyTruncated + t.droppedByArbitraryCap, 'conservation law')
  assert.equal(t.queued, snap.totalQueued)
  assert.equal(t.inFlight, snap.totalInFlight)
  assert.deepEqual([t.queued, t.inFlight, t.probed, t.verdicted, t.confirmed], [total - 3, 1, 2, 1, 1])
  assert.equal(t.droppedByArbitraryCap, 0)
  assert.equal(snap.truncatedCount, t.physicallyTruncated)
  assert.deepEqual(Object.keys(snap.coverage.byProtocol), ['rest', 'trpc'])
  assert.equal(snap.coverage.byProtocol.rest!.discovered + snap.coverage.byProtocol.trpc!.discovered, total)
})

test('3: deterministic specialist seeds + 5 Flash-native hunters on the tactical pool, and ProofSynthesizer escalates stuck leads', async () => {
  assert.equal(SPECIALIST_AUDITORS.length, 4)
  const reasoningProfile = makeProfile({ id: 'p-reason', name: 'Reasoner', roleAffinity: 'reasoning', priority: 90 })
  const tacticalProfile = makeProfile({ id: 'p-flash', name: 'Flash', roleAffinity: 'tactical', priority: 100 })

  const routedHybrid = resolveSpecialistModelPool([tacticalProfile, reasoningProfile])
  assert.equal(routedHybrid.role, 'reasoning')
  assert.equal(routedHybrid.hasDedicatedReasoning, true)
  assert.equal(routedHybrid.pool[0]!.id, 'p-reason')

  const routedFallback = resolveSpecialistModelPool([tacticalProfile])
  assert.equal(routedFallback.role, 'tactical')
  assert.equal(routedFallback.hasDedicatedReasoning, false)
  assert.equal(routedFallback.pool[0]!.id, 'p-flash')

  const routes: GridRoute[] = [
    { routeKey: `${ORIGIN} GET /api/surveys/:id`, origin: ORIGIN, method: 'GET', pathTemplate: '/api/surveys/:id', authSchemes: ['cookie'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${ORIGIN} POST /api/webhooks/test`, origin: ORIGIN, method: 'POST', pathTemplate: '/api/webhooks/test', authSchemes: ['cookie'], isMutation: true, isAuthInfra: false, authoritative: true },
  ]
  const obligations: DataAccessObligation[] = [
    {
      id: 'ob_1', language: 'typescript', kind: 'unscoped_entity_lookup', model: 'survey', file: 'src/surveys.ts', line: 18,
      enclosingSymbol: 'getSurvey', missingPredicates: ['organizationId'], secondaryFkFields: [], severityHint: 'high',
      summary: 'survey lookup lacks organizationId predicate',
    },
    {
      id: 'ob_2', language: 'python', kind: 'permissive_schema_mass_assignment', model: 'orphanModel', file: 'app/views.py', line: 77,
      enclosingSymbol: 'update_orphan', missingPredicates: [], secondaryFkFields: [], severityHint: 'high',
      summary: 'extra="allow" model has no bound live route',
    },
  ]

  const rolesSeen: string[] = []
  const specOut = await runSpecialistAuditors({
    routes,
    principals: PRINCIPALS,
    allowedOrigins: [ORIGIN],
    obligations,
    turnDriver: async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
      rolesSeen.push(req.role ?? 'unset')
      if (req.asset.assetId === 'asset_hunter_sinks_parsers_injection') {
        return [{
          tool: 'submit_specialist_leads',
          leads: [
            { operationKey: 'POST /api/webhooks/test', vulnClass: 'ssrf', targetOracle: 'oob', summary: 'webhook fetcher accepts arbitrary callback URL' },
            { vulnClass: 'ssrf', targetOracle: 'oob', summary: 'internal helper without operationKey' },
          ],
        }]
      }
      return [{ tool: 'complete', summary: 'no extra leads' }]
    },
  })

  // v11: 5 parallel hunters; the sinks hunter submits then is asked again (zero new leads twice => stall), the rest settle.
  assert.ok(rolesSeen.length >= 5, `every hunter lens runs at least one turn, got ${rolesSeen.length}`)
  assert.ok(rolesSeen.every(r => r === 'tactical'), `hunters run Flash-native on the tactical pool, got ${JSON.stringify(rolesSeen)}`)
  assert.equal(specOut.hunterSummaries.length, 5)
  assert.ok(specOut.leads.some(l => l.operationKey === 'GET /api/surveys/:id' && l.obligationKind === 'unscoped_entity_lookup'))
  assert.ok(specOut.leads.some(l => l.operationKey === 'POST /api/webhooks/test' && l.targetOracle === 'oob'))
  assert.ok(specOut.observations.length >= 2, 'unmapped obligation + unmapped LLM finding must be retained as CodeObservations')

  // ProofSynthesizer structural fail-closed validation + Tier-2 escalation
  assert.equal(validateSynthesizedVerifyScript('').ok, false)
  assert.equal(validateSynthesizedVerifyScript('console.log(1)').ok, false)
  const validScript = 'export default async function (ctx) { const ch = ctx.chain("c1", "ssrf"); const s = await ch.step("/api/webhooks/test", { method: "POST" }); await ch.prove({ terminalExchange: s, claimedImpact: "SSRF verified" }); return ctx.result({ title: "t", severity: "high", description: "d" }) }'
  assert.equal(validateSynthesizedVerifyScript(validScript).ok, true)

  const market = new LeadMarket()
  const lead = market.enqueue({ operationKey: 'POST /api/webhooks/test', origin: ORIGIN, method: 'POST', pathTemplate: '/api/webhooks/test', vulnClass: 'ssrf', targetOracle: 'oob' }).lead!
  market.recordKernelReject(lead.id, 'missing oob callback receipt')
  market.recordKernelReject(lead.id, 'missing control comparison')
  let escalatedRole = ''
  const synth = await escalateStuckLead({
    lead,
    asset: market.toFocusedAsset(lead, routes, PRINCIPALS),
    failedTrace: [{ exchangeId: 'ex_1', method: 'POST', origin: ORIGIN, path: '/api/webhooks/test', status: 200, principalId: 'org_a_member' }],
    turnDriver: async req => {
      escalatedRole = req.role ?? ''
      return [{ tool: 'submit_verify_script', script: validScript, vulnClass: 'ssrf', leadId: lead.id }]
    },
    submitVerifyScript: async () => ({ confirmed: true, reason: 'OOB canary receipt confirmed', findingId: 'f_oob_1' }),
  })
  assert.equal(escalatedRole, 'reasoning')
  assert.equal(synth.escalated, true)
  assert.equal(synth.submitted, true)
  assert.equal(synth.confirmed, true)
  assert.equal(synth.findingId, 'f_oob_1')
})

test('4: OPTION7_PI_TOOLS exposes mint_canary, check_canary, browser_verify, and submit_verify_script and wires them end-to-end in Option 7', async () => {
  const registered = new Set(OPTION7_PI_TOOLS.map(t => t.name))
  for (const required of ['mint_canary', 'check_canary', 'browser_verify', 'submit_verify_script', 'submit_specialist_leads']) {
    assert.ok(registered.has(required), `${required} must be registered in OPTION7_PI_TOOLS`)
  }

  const canaryBroker = new CanaryBroker()
  const routes: GridRoute[] = [
    { routeKey: `${ORIGIN} POST /api/webhooks/test`, origin: ORIGIN, method: 'POST', pathTemplate: '/api/webhooks/test', authSchemes: ['cookie'], isMutation: true, isAuthInfra: false, authoritative: true },
  ]

  let mintedToken = ''
  const observedToolPayloads: Array<Record<string, unknown>> = []
  const result = await runOption7V9Engine({
    runId: 'run_v10_oracle_tools',
    leadMarketEnabled: false, // pins the classic investigator flow this scripted turn driver drives
    routes,
    principals: PRINCIPALS,
    allowedOrigins: [ORIGIN],
    maxTurnsPerBranch: 8,
    assetConcurrency: 1,
    transport: async () => ({ status: 202, exchangeId: 'ex_wh_1', bodyText: '{"queued":true}' }),
    verifier: async () => ({ verified: false, reason: 'n/a' }),
    oracleHandlers: {
      mintCanary: async args => {
        const m = canaryBroker.mintCanary('run_v10_oracle_tools', args.label ?? 'ssrf', args.origin)
        mintedToken = m.token
        return m
      },
      checkCanary: async args => {
        canaryBroker.recordCallback(args.token, { method: 'GET', path: `/c/${args.token}`, remoteIp: '127.0.0.1' })
        const res = canaryBroker.checkCanary(args.token, { runId: 'run_v10_oracle_tools' })
        return { token: args.token, found: res.found, hit: res.hit, triggered: res.triggered, hitCount: res.hits.length, hits: res.hits.map(h => ({ protocol: h.protocol, method: h.method, path: h.path, remoteIp: h.remoteIp, receivedAt: h.receivedAt })), detail: res.detail }
      },
      browserVerify: async args => ({
        ok: true, wireSent: true, url: args.url ?? ORIGIN, finalUrl: args.url ?? ORIGIN, status: 200,
        executedSentinels: ['kovo_xss_sentinel_1'], expectedSentinelMatched: true, redirectedOffOrigin: false, domPreview: '<div>rendered</div>',
      }),
      submitVerifyScript: async () => ({ confirmed: true, reason: 'HostFactLog + TerminalOracleRegistry confirmed OOB SSRF', findingId: 'finding_v10_oob' }),
    },
    turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
      const last = req.messages.findLast(m => m.role === 'tool') // the live run context (confirmed digest) rides in a trailing ephemeral user message
      if (last?.role === 'tool') {
        try { observedToolPayloads.push(JSON.parse(last.content) as Record<string, unknown>) } catch { /* ignore */ }
      }
      if (req.turn === 1) {
        assert.ok(req.toolNames.includes('mint_canary'))
        assert.ok(req.toolNames.includes('check_canary'))
        assert.ok(req.toolNames.includes('browser_verify'))
        assert.ok(req.toolNames.includes('submit_verify_script'))
        return [{ tool: 'mint_canary', label: 'webhook-ssrf', origin: ORIGIN }]
      }
      if (req.turn === 2) return [{ tool: 'check_canary', token: mintedToken }]
      if (req.turn === 3) return [{ tool: 'browser_verify', url: `${ORIGIN}/preview`, expectedSentinel: 'kovo_xss_sentinel_1' }]
      if (req.turn === 4) {
        return [{ tool: 'submit_verify_script', vulnClass: 'ssrf', script: 'export default async function (ctx) { const h = await ctx.oob.mint("ssrf"); ctx.expect.oob(h, true); return ctx.result({ title: "ssrf", severity: "high", description: h.token }) }' }]
      }
      return [{ tool: 'complete', summary: 'done' }]
    },
  })

  assert.equal(observedToolPayloads.find(p => p.tool === 'mint_canary')?.ok, true)
  assert.equal(observedToolPayloads.find(p => p.tool === 'check_canary')?.hit, true)
  assert.equal(observedToolPayloads.find(p => p.tool === 'browser_verify')?.expectedSentinelMatched, true)
  assert.equal(observedToolPayloads.find(p => p.tool === 'submit_verify_script')?.confirmed, true)
  assert.equal(result.confirmedFindings.length, 1)
  assert.equal(result.confirmedFindings[0]!.findingId, 'finding_v10_oob')
})

test('5: source tools carry no consecutive/total cap; only identical zero-progress repeats are refused', async () => {
  // Unit level: 40 distinct consecutive source calls all succeed (retired 8/12/24 caps); an identical repeat past the
  // stall limit is refused until live wire progress resets the repeat window.
  const budget = createSourceCallBudgetState()
  for (let i = 0; i < 40; i += 1) assert.equal(consumeSourceCallSlot(budget, 'read_source', `read_source|path=f${i}.ts`).allowed, true)
  for (let i = 0; i < IDENTICAL_SOURCE_CALL_REPEAT_LIMIT; i += 1) assert.equal(consumeSourceCallSlot(budget, 'grep_source', 'grep_source|query=x').allowed, true)
  const refused = consumeSourceCallSlot(budget, 'grep_source', 'grep_source|query=x')
  assert.equal(refused.allowed, false)
  assert.equal(refused.cappedBy, 'identical_call_stall')
  assert.equal(budget.stallRefusals, 1)
  assert.equal(recordSourceBudgetWireProgress(budget), true)
  assert.equal(consumeSourceCallSlot(budget, 'grep_source', 'grep_source|query=x').allowed, true, 'wire progress resets the repeat window')
  assert.equal(consumeSourceCallSlot(budget, 'http_send', 'x').allowed, true, 'non-source tools are never charged')
  assert.equal(MAX_SOURCE_CALLS_PER_ASSET, 12, 'prompt pacing figure only (not enforced)')

  // Coordinator integration: 6 distinct source reads -> 1 live http_send -> 4 more distinct reads (10 total, all succeed)
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-v10-src-budget-'))
  try {
    writeFileSync(join(repoDir, 'handler.ts'), 'export function pay() { return 1 }\n', 'utf8')
    const toolResults: Array<Record<string, unknown>> = []
    await runOption7V9Engine({
      runId: 'run_v10_src_budget_reset',
      leadMarketEnabled: false, worldBuilderEnabled: false, // pins the classic investigator flow this scripted turn driver drives
      routes: [{ routeKey: `${ORIGIN} POST /api/pay`, origin: ORIGIN, method: 'POST', pathTemplate: '/api/pay', authSchemes: ['cookie'], isMutation: true, isAuthInfra: false, authoritative: true }],
      principals: PRINCIPALS,
      allowedOrigins: [ORIGIN],
      repoDir,
      codeAuditHypotheses: [{ id: 'h1', origin: ORIGIN, method: 'POST', pathTemplate: '/api/pay', summary: 'unscoped payment handler', priority: 90 }],
      maxAssets: 1,
      maxTurnsPerBranch: 14,
      assetConcurrency: 1,
      transport: async () => ({ status: 200, exchangeId: 'ex_pay_1', bodyText: '{"ok":true}' }),
      verifier: async () => ({ verified: false, reason: 'n/a' }),
      turnDriver: async req => {
        const last = req.messages[req.messages.length - 1]
        if (last?.role === 'tool') {
          try { toolResults.push(JSON.parse(last.content) as Record<string, unknown>) } catch { /* ignore */ }
        }
        if (req.turn <= 6) return [{ tool: 'read_source', path: 'handler.ts', startLine: 1, endLine: req.turn + 1 }]
        if (req.turn === 7) return [{ tool: 'http_send', principalId: 'org_a_member', origin: ORIGIN, method: 'POST', path: '/api/pay', body: '{}' }]
        if (req.turn <= 11) return [{ tool: 'read_source', path: 'handler.ts', startLine: 1, endLine: req.turn + 1 }]
        return [{ tool: 'complete', summary: 'done' }]
      },
    })
    const blocked = toolResults.filter(r => r.errorCode === 'SOURCE_READ_BUDGET_REACHED' || r.errorCode === 'SOURCE_CALL_IDENTICAL_REPEAT')
    const okReads = toolResults.filter(r => r.ok === true && r.tool === 'read_source')
    assert.equal(blocked.length, 0, 'interleaved wire progress must prevent SOURCE_READ_BUDGET_REACHED on calls #9..#10')
    assert.equal(okReads.length, 10, `expected all 10 read_source calls to succeed, got ${okReads.length}`)
  } finally {
    rmSync(repoDir, { recursive: true, force: true })
  }
})

test('6: deep-run-breadth retires the 12-card cap when Lead Market is enabled while keeping defaults unchanged', async () => {
  assert.equal(DEEP_RUN_MAX_ASSETS, 12)
  assert.equal(resolveDeepRunMaxAssets({ endpoints: 50, origins: 1, budgetUsd: 10, deadlineMinutes: 30 }), 12)
  assert.equal(resolveLeadMarketBreadth({ endpoints: 50, origins: 1, budgetUsd: 10, deadlineMinutes: 30, leadMarketEnabled: false }), 12)
  const widened = resolveLeadMarketBreadth({ endpoints: 50, origins: 1, budgetUsd: 10, deadlineMinutes: 30, leadCount: 80, leadMarketEnabled: true })
  assert.ok(typeof widened === 'number' && widened >= 80 && widened <= 250, `expected widened breadth in [80,250], got ${widened}`)

  // Full Lead Market coordinator run (gated on via leadMarketEnabled: true)
  const res = await runOption7V9Engine({
    runId: 'run_v10_lead_market_e2e',
    routes: [{ routeKey: `${ORIGIN} GET /api/projects/:id`, origin: ORIGIN, method: 'GET', pathTemplate: '/api/projects/:id', authSchemes: ['cookie'], isMutation: false, isAuthInfra: false, authoritative: true }],
    principals: PRINCIPALS,
    allowedOrigins: [ORIGIN],
    leadMarketEnabled: true,
    hasReasoningPool: true,
    budgetUsd: 10,
    maxTurnsPerBranch: 4,
    transport: async () => ({ status: 200, exchangeId: 'ex_proj_1', bodyText: '{"id":"p1"}' }),
    verifier: async () => ({ verified: true, reason: 'confirmed' }),
    turnDriver: async req => {
      if (req.role === 'reasoning' && req.asset.assetId.startsWith('asset_specialist_')) {
        return [{ tool: 'complete', summary: 'checked' }]
      }
      return [{ tool: 'complete', summary: 'lead swept' }]
    },
  })
  assert.ok(res.leadMarket, 'Lead Market run must emit leadMarket telemetry')
  assert.ok(res.spendController, 'Lead Market run must emit spendController telemetry')
  assert.equal(res.spendController!.allocationsUsd.reasoning, 3.5)
  assert.equal(res.spendController!.allocationsUsd.tactical, 5.5)
  assert.equal(res.spendController!.allocationsUsd.closed_loop, 1)
})

const W3_ROUTE = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['cookie'],
  isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const W3_ROUTES: GridRoute[] = Array.from({ length: 24 }, (_, i) => W3_ROUTE(i % 2 === 0 ? 'GET' : 'POST', `/api/w3res${i}/:id`))
const W3_VALID_SCRIPT = 'export default async function (ctx) { const ch = ctx.chain("c1", "authz"); const s = await ch.step("/x", { method: "POST" }); await ch.prove({ terminalExchange: s, claimedImpact: "verified" }); return ctx.result({ title: "t", severity: "high", description: "d" }) }'

test('W3-4: high-confidence leads escalate to Tier-2 after ONE kernel reject; low-confidence leads keep the 2-reject threshold', () => {
  assert.equal(HIGH_CONFIDENCE_LEAD_EVIDENCE, 0.7)
  assert.equal(leadEscalationRejectThreshold(0.9), 1)
  assert.equal(leadEscalationRejectThreshold(0.7), 1)
  assert.equal(leadEscalationRejectThreshold(0.69), 2)
  const market = new LeadMarket()
  const high = market.enqueue({ id: 'lead_hi', operationKey: 'POST /api/invites', vulnClass: 'privilege_escalation', targetOracle: 'authz', evidenceStrength: 0.9 }).lead!
  const low = market.enqueue({ id: 'lead_lo', operationKey: 'GET /api/files/:id', vulnClass: 'bola', targetOracle: 'authz', evidenceStrength: 0.4 }).lead!
  const hi1 = market.recordKernelReject(high.id, 'missing owner readback control')
  assert.equal(hi1.shouldEscalate, true, 'a compiled reject on a high-confidence lead must reach ProofSynthesizer')
  assert.match(hi1.escalationReason ?? '', /1 kernel rejection/)
  assert.equal(market.recordKernelReject(low.id, 'missing denied control').shouldEscalate, false)
  assert.equal(market.recordKernelReject(low.id, 'missing cross-tenant proof').shouldEscalate, true)
  // An empty reject reason never escalates (missingEvidence is required on the reject path).
  const bare = market.enqueue({ id: 'lead_bare', operationKey: 'PATCH /api/x', vulnClass: 'mass_assignment', targetOracle: 'state_conservation', evidenceStrength: 0.95 }).lead!
  assert.equal(market.recordKernelReject(bare.id, '   ').shouldEscalate, false)
})

test('W3-2: releaseUnattempted returns a never-run in-flight lead to the queue uncharged and is a no-op otherwise', () => {
  const market = new LeadMarket()
  market.enqueue({ id: 'lead_rel', operationKey: 'GET /api/a/:id', vulnClass: 'bola', targetOracle: 'authz', evidenceStrength: 0.6 })
  const popped = market.popNext()!
  assert.equal(popped.status, 'in_flight')
  assert.equal(popped.attempts, 1)
  assert.equal(market.releaseUnattempted(popped.id)?.status, 'queued')
  assert.equal(market.getLead(popped.id)!.attempts, 0)
  assert.equal(market.releaseUnattempted(popped.id), null, 'queued leads are not released twice')
  market.popNext(); market.recordRefute(popped.id)
  assert.equal(market.releaseUnattempted(popped.id), null, 'resolved leads are never reopened by release')
})

test('W3-3: canonical source-call classification includes code_graph and focused lead branches are no longer gagged', () => {
  for (const tool of ['read_source', 'grep_source', 'repo_bash', 'code_graph']) assert.equal(isSourceCallTool(tool), true, tool)
  for (const tool of ['http_send', 'verify_chain', 'race_burst', 'complete']) assert.equal(isSourceCallTool(tool), false, tool)
  assert.equal(SOURCE_CALL_TOOLS.size, 4)

  // v11: a focused `asset_lead_*` branch interleaves code_graph + read_source freely (the retired 4 / 8 gag is gone).
  const market = new LeadMarket()
  const lead = market.enqueue({ operationKey: 'GET /api/projects/:id', vulnClass: 'bola', targetOracle: 'authz' }).lead!
  assert.ok(market.toFocusedAsset(lead, [], PRINCIPALS).assetId.startsWith(FOCUSED_LEAD_ASSET_ID_PREFIX))
  const state = createSourceCallBudgetState()
  let allowed = 0
  for (let i = 0; i < 20; i += 1) {
    const tool = i % 2 === 0 ? 'code_graph' : 'read_source'
    if (consumeSourceCallSlot(state, tool, `${tool}|i=${i}`).allowed) allowed += 1
  }
  assert.equal(allowed, 20, 'distinct code_graph + read_source calls are never capped')
  assert.equal(state.totalCalls, 20)
  assert.equal(consumeSourceCallSlot(state, 'http_send', 'http').allowed, true)
  assert.equal(state.totalCalls, 20, 'non-source tools never consume a slot')
})

test('W3-4: detectLeadSetupWall fires only for high-confidence, no-confirm leads with >= 2 live attempts and a reject or all-failing probes', () => {
  const tr = (status: number, i: number) => ({ exchangeId: `ex_${i}`, method: 'POST', origin: ORIGIN, path: '/api/invites', status })
  const hi = { evidenceStrength: 0.9 }
  assert.equal(detectLeadSetupWall(hi, { confirmedDelta: 0, kernelRejectReasons: [], failedTrace: [tr(403, 1), tr(422, 2)] }), true)
  assert.equal(detectLeadSetupWall(hi, { confirmedDelta: 0, kernelRejectReasons: ['missing control'], failedTrace: [tr(200, 1), tr(200, 2)] }), true)
  assert.equal(detectLeadSetupWall(hi, { confirmedDelta: 0, kernelRejectReasons: [], failedTrace: [tr(403, 1), tr(200, 2)] }), false, 'a 2xx means setup succeeded')
  assert.equal(detectLeadSetupWall(hi, { confirmedDelta: 0, kernelRejectReasons: ['x'], failedTrace: [tr(403, 1)] }), false, 'one attempt is not a wall')
  assert.equal(detectLeadSetupWall(hi, { confirmedDelta: 1, kernelRejectReasons: [], failedTrace: [tr(403, 1), tr(403, 2)] }), false)
  assert.equal(detectLeadSetupWall({ evidenceStrength: 0.5 }, { confirmedDelta: 0, kernelRejectReasons: ['x'], failedTrace: [tr(403, 1), tr(403, 2)] }), false)
})

test('W3-4: Tier-2 ProofSynthesizer is reachable from the sweep via a detected setup wall AND a single high-confidence reject', async () => {
  const submitted: string[] = []
  const notes: string[] = []
  const sweep = await executeLeadMarketSweep({
    routes: [W3_ROUTE('POST', '/api/w3/invites'), W3_ROUTE('PATCH', '/api/w3/roles/:id')], principals: PRINCIPALS, allowedOrigins: [ORIGIN],
    seedLeads: [
      // script_proof: authz leads hand off to prove_hypothesis; Tier-2 script synthesis reachability is oracle-agnostic.
      { operationKey: 'POST /api/w3/invites', vulnClass: 'w3_setup_wall', targetOracle: 'script_proof', evidenceStrength: 0.9 },
      { operationKey: 'PATCH /api/w3/roles/:id', vulnClass: 'w3_single_reject', targetOracle: 'script_proof', evidenceStrength: 0.8 },
    ],
    turnDriver: async req => {
      if (req.toolNames.includes('submit_verify_script')) return [{ tool: 'submit_verify_script', script: W3_VALID_SCRIPT, vulnClass: 'authz', leadId: req.asset.assetId }]
      return [{ tool: 'complete', summary: 'none' }]
    },
    submitVerifyScript: async req => { submitted.push(req.leadId); return { confirmed: false, reason: 'kernel: no differential' } },
    onNote: n => notes.push(n),
    runFocusedAsset: async (_asset, lead) => {
      const trace = (status: number, i: number) => ({ exchangeId: `ex_${lead.id}_${i}`, method: 'POST', origin: ORIGIN, path: '/x', status })
      if (lead.vulnClass === 'w3_setup_wall') return { confirmedDelta: 0, kernelRejectReasons: [], failedTrace: [trace(403, 1), trace(403, 2)] }
      if (lead.vulnClass === 'w3_single_reject') return { confirmedDelta: 0, kernelRejectReasons: ['missing owner readback'], failedTrace: [trace(200, 1)] }
      return { confirmedDelta: 0, kernelRejectReasons: [], failedTrace: [trace(404, 1)] }
    },
  })
  const proofNotes = notes.filter(n => n.startsWith('tier-2 proof-synthesizer'))
  assert.equal(submitted.length, 2, `both high-confidence leads must reach submit_verify_script, notes=${JSON.stringify(proofNotes)}`)
  assert.equal(sweep.market.totalEscalated, 2)
})

test('W3-2: the drain stops popping once the turn driver is exhausted; never-run leads stay queued instead of refuted', async () => {
  let exhausted = false, calls = 0, callsAfterExhaustion = 0
  const notes: string[] = []
  const sweep = await executeLeadMarketSweep({
    routes: W3_ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], budgetUsd: 8, hasReasoningPool: false,
    shouldStop: () => (exhausted ? 'turn_driver_budget_exhausted' : null), onNote: n => notes.push(n),
    runFocusedAsset: async (_asset, lead) => {
      calls += 1
      if (exhausted) { callsAfterExhaustion += 1; return { confirmedDelta: 0, kernelRejectReasons: [], failedTrace: [] } }
      if (calls >= 6) exhausted = true
      return { confirmedDelta: 0, kernelRejectReasons: [], failedTrace: [{ exchangeId: `ex_${lead.id}`, method: 'GET', origin: ORIGIN, path: '/x', status: 404 }] }
    },
  })
  assert.ok(callsAfterExhaustion <= 12, `only in-flight branches may finish after exhaustion, got ${callsAfterExhaustion}`)
  assert.ok(sweep.market.totalRefuted <= 6, `never-run leads must not be refuted, refuted=${sweep.market.totalRefuted}`)
  assert.ok(sweep.market.totalQueued >= 12, `unpopped + released leads stay cleanly queued, queued=${sweep.market.totalQueued}`)
  assert.equal(sweep.market.totalInFlight, 0, 'released leads never linger in_flight')
  assert.equal(sweep.spend.closedLoopPasses, 0, 'no closed-loop pass after the driver stopped')
  assert.ok(notes.some(n => n.includes('turn_driver_budget_exhausted')), JSON.stringify(notes.slice(-3)))
})

test('W3-2: consecutive zero-turn branches halt the drain without a host stop (driver exhaustion streak)', async () => {
  let calls = 0
  const notes: string[] = []
  const sweep = await executeLeadMarketSweep({
    routes: W3_ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], budgetUsd: 8, hasReasoningPool: false, onNote: n => notes.push(n),
    runFocusedAsset: async () => { calls += 1; return { confirmedDelta: 0, kernelRejectReasons: [], failedTrace: [], turnsUsed: 0 } },
  })
  assert.equal(EMPTY_BRANCH_EXHAUSTION_STREAK, 2)
  // Flash-only concurrency is 12: every worker pops once, the first zero-turn result re-pops once, the second halts.
  assert.ok(calls <= 12 + EMPTY_BRANCH_EXHAUSTION_STREAK - 1, `zero-turn streak must stop popping (in-flight only), got ${calls} branch(es)`)
  assert.equal(sweep.market.totalRefuted, 0, 'zero-turn branches never refute their leads')
  assert.equal(sweep.assets.length, 0, 'released branches are not reported as executed assets')
  assert.equal(sweep.spend.closedLoopPasses, 0)
  assert.ok(notes.some(n => n.includes('consecutive zero-turn branches')), JSON.stringify(notes.slice(-3)))
})

/**
 * Tool / schema / prompt / hunter / Tier-2 seam contracts (defensive QA verification, control vs. variant).
 *
 *   1. A Tier-2 `use_prove_hypothesis` redirect runs the lead through the real `prove_hypothesis` path: the kernel
 *      verdict (confirmed / refuted) settles the lead; a missing compiler keeps it inconclusive (never refuted).
 *   2. Tier-2 proof synthesis requests `expand: false`, so the reasoning turn offers ONLY `submit_verify_script` + `complete`.
 *   3. The Lead Market is backed by the durable SQLite `FrontierStore` when the sweep gets `frontierStore`.
 *   4. Hunters offer `prove_hypothesis` only with its host, request their exact tool set, and answer unoffered calls with
 *      a typed `TOOL_NOT_OFFERED` result (an all-unoffered turn ends the session, counted in `notOfferedCalls`).
 *   5. `read_source` / `grep_source` schemas carry the paging / window args `source-tools.ts` accepts.
 *   6. The prompt never advertises the authz `verify_chain` recipe beside `prove_hypothesis`, carries the verdict-gate rule,
 *      and `prove_hypothesis` calls / rejects emit structured telemetry.
 */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import type { CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import type { ContextMessage } from '../src/server/engine/context-fork.ts'
import { LeadMarket, type ExecutableLead } from '../src/server/engine/lead-market.ts'
import { OPTION7_PI_TOOLS, option7ActiveTools, type Option7SurfaceTurnRequest } from '../src/server/engine/live-turn-driver.ts'
import { offeredHunterLiveTools, runMultiLensHunters } from '../src/server/engine/multi-lens-hunters.ts'
import type { Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import {
  executeProveHypothesis, PROVE_HYPOTHESIS_CALLED_EVENT, PROVE_HYPOTHESIS_REJECTED_EVENT, proveHypothesisArgsForLead,
  type ProveHypothesisHost, type ProveHypothesisRunner,
} from '../src/server/engine/option7-prove-hypothesis.ts'
import { escalateStuckLead, TIER2_SYNTHESIS_TOOL_NAMES } from '../src/server/engine/proof-synthesizer.ts'
import { renderAssetOwnerSystemPrompt, VERDICT_GATE_PROMPT_RULE } from '../src/server/engine/prompt-views.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { executeLeadMarketSweep } from '../src/server/engine/specialist-auditors.ts'

const ORIGIN = 'https://items.kovo-fixture.test'
const ON = { KOVO_PROVE_HYPOTHESIS_V1: '1' } as const
const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org_a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN] },
  { id: 'org_b_owner', tenantId: 'org_b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false, originAllowlist: [ORIGIN] },
]
const ROUTES: readonly GridRoute[] = [
  { routeKey: `${ORIGIN} GET /api/items/:id`, origin: ORIGIN, method: 'GET', pathTemplate: '/api/items/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
]
const asset: CrownJewelAsset = {
  assetId: 'asset_seam', category: 'tenancy', title: 'Items', origins: [ORIGIN], routes: [], principals: [],
  invariants: [{ id: 'inv_t', kind: 'tenant_isolation', targetRouteKeys: [], requiredEvidence: [], priority: 100 }],
  crossServiceSecretFlows: [], asymmetryCount: 0, score: 1,
}

/** Run `fn` with the prove_hypothesis flag set on `process.env` (the production gate reads it), then restore it. */
async function withFlag<T>(value: string | undefined, fn: () => Promise<T> | T): Promise<T> {
  const prev = process.env.KOVO_PROVE_HYPOTHESIS_V1
  if (value === undefined) delete process.env.KOVO_PROVE_HYPOTHESIS_V1
  else process.env.KOVO_PROVE_HYPOTHESIS_V1 = value
  try { return await fn() } finally { if (prev === undefined) delete process.env.KOVO_PROVE_HYPOTHESIS_V1; else process.env.KOVO_PROVE_HYPOTHESIS_V1 = prev }
}

function stubHost(status: 'confirmed' | 'refuted', events: string[] = []): { host: ProveHypothesisHost; specs: Parameters<ProveHypothesisRunner>[0][] } {
  const specs: Parameters<ProveHypothesisRunner>[0][] = []
  const run: ProveHypothesisRunner = async (spec, env) => {
    specs.push(spec)
    return { planId: env.planId, hypothesisClass: spec.hypothesisClass, status, reasonCode: status === 'confirmed' ? 'kernel_confirmed' : 'attacker_denied', steps: [], ledger: { planId: env.planId, handles: [], baselines: [], referencedWorldSeeds: [] }, ...(status === 'confirmed' ? { findingId: 'f_ph_1' } : {}) }
  }
  return { host: { run, onEvent: kind => { events.push(kind) } }, specs }
}

/** One authz lead whose Tier-1 attempt always ends in a kernel reject, so the sweep escalates it to Tier-2. */
async function sweepStuckLead(opts: { readonly host?: ProveHypothesisHost; readonly tier2Calls?: string[]; readonly frontierStore?: { db: DatabaseSync; runId: string } }) {
  const notes: string[] = []
  const sweep = await executeLeadMarketSweep({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], budgetUsd: 5, hasReasoningPool: false,
    seedLeads: [{ id: 'lead_seam', operationKey: 'GET /api/items/:id', origin: ORIGIN, method: 'GET', pathTemplate: '/api/items/:id', vulnClass: 'cross_tenant_data_access', targetOracle: 'authz', requiredPersonas: ['org_a_owner', 'org_b_owner'], evidenceStrength: 0.95 }],
    turnDriver: async req => { if (req.branchId.startsWith('tier2_synth_')) opts.tier2Calls?.push(req.branchId); return [{ tool: 'complete', summary: 'done' }] },
    runFocusedAsset: async () => ({ confirmedDelta: 0, kernelRejectReasons: ['missing_denied_control'], failedTrace: [{ exchangeId: 'ex_1', method: 'GET', origin: ORIGIN, path: '/api/items/7', status: 200, principalId: 'org_b_owner' }], turnsUsed: 1 }),
    submitVerifyScript: async () => ({ confirmed: false, reason: 'unused' }),
    ...(opts.host ? { proveHypothesis: opts.host } : {}), ...(opts.frontierStore ? { frontierStore: opts.frontierStore } : {}),
    onNote: n => { notes.push(n) },
  })
  return { sweep, notes }
}

test('1. Tier-2 use_prove_hypothesis redirect settles the lead on the compiler verdict (never a blind refute)', async () => {
  await withFlag('1', async () => {
    const tier2Calls: string[] = [], events: string[] = []
    const confirmed = stubHost('confirmed', events)
    const ok = await sweepStuckLead({ host: confirmed.host, tier2Calls })
    assert.ok(confirmed.specs.length >= 1)
    assert.equal(ok.sweep.market.totalConfirmed, confirmed.specs.length, 'every kernel-confirmed prove_hypothesis hand-off confirms its lead (seeded + discovery-seeded twin)')
    assert.equal(tier2Calls.length, 0, 'authz leads never spend a reasoning script-synthesis turn')
    assert.deepEqual({ cls: confirmed.specs[0]!.hypothesisClass, path: confirmed.specs[0]!.target.path, victim: confirmed.specs[0]!.victimPersona, attacker: confirmed.specs[0]!.attackerPersona },
      { cls: 'tenancy_read', path: '/api/items/{id}', victim: 'org_a_owner', attacker: 'org_b_owner' })
    assert.ok(ok.notes.some(n => n.includes('tier-2 prove_hypothesis on lead_seam: confirmed')))
    assert.ok(events.includes(PROVE_HYPOTHESIS_CALLED_EVENT), 'the hand-off emits the adapter call event')

    const refuted = await sweepStuckLead({ host: stubHost('refuted').host })
    assert.equal(refuted.sweep.market.totalConfirmed, 0)
    assert.ok(refuted.notes.some(n => n.includes('tier-2 prove_hypothesis on lead_seam: refuted (attacker_denied)')))

    const noHost = await sweepStuckLead({})
    assert.equal(noHost.sweep.market.totalConfirmed, 0)
    assert.ok(noHost.notes.some(n => n.includes('inconclusive (compiler_unavailable)')), 'no compiler => inconclusive, never refuted')
    assert.ok(!noHost.notes.some(n => n.includes('confirmed=false (use_prove_hypothesis')), 'the redirect is never collapsed into a refute')
  })
  // Unprovable shapes are typed, never coerced.
  const base = { id: 'l', origin: ORIGIN, method: 'GET', vulnClass: 'bola', requiredPersonas: ['org_a_owner', 'org_b_owner'] }
  assert.deepEqual(proveHypothesisArgsForLead({ ...base, pathTemplate: '/orgs/:org/items/:id' }, ['org_a_owner', 'org_b_owner']), { ok: false, reasonCode: 'path_not_single_entity' })
  assert.deepEqual(proveHypothesisArgsForLead({ ...base, vulnClass: 'sqli', pathTemplate: '/items/:id' }, ['org_a_owner']), { ok: false, reasonCode: 'unmapped_vuln_class' })
  assert.deepEqual(proveHypothesisArgsForLead({ ...base, pathTemplate: '/items/:id', requiredPersonas: ['anon'] }, ['anon', 'org_a_owner']), { ok: false, reasonCode: 'personas_unavailable' })
})

test('2. Tier-2 synthesis offers exactly submit_verify_script + complete (expand: false)', async () => {
  const seen: Option7SurfaceTurnRequest[] = []
  const lead = { id: 'lead_x', operationKey: 'POST /api/run', origin: ORIGIN, method: 'POST', pathTemplate: '/api/run', vulnClass: 'command_injection', targetOracle: 'injection', requiredPersonas: [], expectedCostUsd: 0.1, severityWeight: 9, evidenceStrength: 0.9, priorityScore: 1, attempts: 1, kernelRejects: 2, escalated: false, status: 'in_flight', missingEvidenceHistory: [] } as unknown as ExecutableLead
  await escalateStuckLead({ lead, asset, failedTrace: [], turnDriver: async (req: Option7TurnRequest) => { seen.push(req); return [{ tool: 'complete', summary: 'declined' }] }, submitVerifyScript: async () => ({ confirmed: false, reason: 'x' }), env: ON })
  assert.equal(seen.length, 1)
  assert.equal(seen[0]!.expand, false)
  assert.deepEqual([...seen[0]!.toolNames], [...TIER2_SYNTHESIS_TOOL_NAMES])
  assert.deepEqual(option7ActiveTools(seen[0]!.toolNames, ON, false).map(t => t.name).sort(), ['complete', 'submit_verify_script'])
  assert.ok(option7ActiveTools(seen[0]!.toolNames, ON).some(t => t.name === 'prove_boundary'), 'default (expand) turns keep the companion surface')
})

test('3. Lead Market sweep writes through the durable FrontierStore when frontierStore is passed', async () => {
  const db = new DatabaseSync(':memory:')
  try {
    await withFlag(undefined, () => sweepStuckLead({ frontierStore: { db, runId: 'run_seam' } }))
    const reopened = new LeadMarket({ store: { db, runId: 'run_seam' } })
    const snap = reopened.snapshot()
    assert.ok(snap.totalQueued + snap.totalInFlight + snap.totalConfirmed + snap.totalRefuted + snap.totalEscalated > 0, 'the reopened durable frontier hydrates the swept lead')
  } finally { db.close() }
})

test('4. hunters: prove_hypothesis offered only with its host, exact tool set, unoffered calls answered TOOL_NOT_OFFERED', async () => {
  assert.ok(!offeredHunterLiveTools(['http_send', 'verify_chain'], {}, ON).includes('prove_hypothesis'))
  assert.ok(!offeredHunterLiveTools(['http_send', 'verify_chain'], { proveHypothesis: true }, {}).includes('prove_hypothesis'))
  assert.ok(offeredHunterLiveTools(['http_send', 'verify_chain'], { proveHypothesis: true }, ON).includes('prove_hypothesis'))

  const requests: Option7SurfaceTurnRequest[] = []
  let liveCalls = 0
  const hunt = (turnOne: readonly unknown[]) => runMultiLensHunters({
    routes: ROUTES, principals: PRINCIPALS, allowedOrigins: [ORIGIN], lenses: ['authz_tenancy_sessions'],
    executeLiveTool: async () => { liveCalls += 1; return JSON.stringify({ ok: true }) }, liveToolNames: ['http_send'],
    turnDriver: async (req: Option7TurnRequest) => { requests.push(req); return (req.turn === 1 ? turnOne : [{ tool: 'complete', summary: 'done' }]) as never },
  })
  const send = { tool: 'http_send', callId: 'c2', principalId: 'org_b_owner', origin: ORIGIN, method: 'GET', path: '/api/items/7' }
  const mixed = await hunt([{ tool: 'prove_boundary', callId: 'c1' }, send])
  assert.ok(requests.every(r => r.expand === false), 'hunter turns request their exact executable tool set')
  assert.ok(!requests[0]!.toolNames.includes('prove_boundary'))
  const reply = requests[1]!.messages.find((m: ContextMessage) => m.role === 'tool' && m.name === 'c1')
  assert.ok(reply && JSON.parse(reply.content).errorCode === 'TOOL_NOT_OFFERED', 'an unoffered call in a mixed turn gets a typed refusal, never a silent drop')
  assert.equal(liveCalls, 1, 'the offered sibling call still executes')
  assert.deepEqual({ stop: mixed.summaries[0]!.stopReason, notOffered: mixed.summaries[0]!.notOfferedCalls }, { stop: 'settled', notOffered: 1 })
  const onlyUnoffered = await hunt([{ tool: 'prove_boundary', callId: 'c3' }])
  assert.deepEqual({ stop: onlyUnoffered.summaries[0]!.stopReason, notOffered: onlyUnoffered.summaries[0]!.notOfferedCalls }, { stop: 'no_tool_calls', notOffered: 1 }, 'an all-unoffered turn ends the session (counted) without burning another turn')
})

test('5. read_source / grep_source schemas expose the source-tools paging + window args', () => {
  const props = (name: string): string[] => Object.keys((OPTION7_PI_TOOLS.find(t => t.name === name)!.parameters as unknown as { properties: Record<string, unknown> }).properties)
  for (const k of ['maxLines', 'offset', 'cursor', 'pageSize']) assert.ok(props('read_source').includes(k), `read_source.${k}`)
  for (const k of ['offset', 'cursor', 'pageSize', 'maxMatches']) assert.ok(props('grep_source').includes(k), `grep_source.${k}`)
  assert.ok(OPTION7_PI_TOOLS.find(t => t.name === 'read_source')!.description.includes('250'))
  assert.ok(OPTION7_PI_TOOLS.find(t => t.name === 'grep_source')!.description.includes('nextCursor'))
})

test('6. prompt gates the authz verify_chain recipe on prove_hypothesis, carries the verdict-gate rule; calls emit telemetry', async () => {
  const render = (): string => renderAssetOwnerSystemPrompt({ asset, principals: PRINCIPALS, allowedOrigins: [ORIGIN] } as unknown as Parameters<typeof renderAssetOwnerSystemPrompt>[0])
  const off = await withFlag(undefined, render), on = await withFlag('1', render)
  assert.ok(off.includes('"oracle":"tenancy_canary"') && off.includes('"oracle":"intra_tenant_rbac_bfla"'))
  assert.ok(!on.includes('"oracle":"tenancy_canary"') && !on.includes('"oracle":"intra_tenant_rbac_bfla"'), 'no contradictory authz verify_chain recipe beside prove_hypothesis')
  assert.ok(on.includes('prove_hypothesis({') && on.includes('revoked-token access'))
  for (const p of [on, off]) {
    assert.ok(p.includes(VERDICT_GATE_PROMPT_RULE))
    assert.ok(!p.includes('principalId to http_send / race_burst / verify_chain'))
  }
  for (const action of ['repair_then_retry', 'advance_frontier', 'await_world_ready']) assert.ok(VERDICT_GATE_PROMPT_RULE.includes(action))

  const events: Array<{ kind: string; detail: Readonly<Record<string, string | number | boolean>> }> = []
  const onEvent = (kind: string, _m: string, detail: Readonly<Record<string, string | number | boolean>>): void => { events.push({ kind, detail }) }
  const ctx = { allowedOrigins: [ORIGIN], personaIds: ['org_a_owner', 'org_b_owner'], env: ON, onEvent }
  await executeProveHypothesis({ ...ctx, host: null }, asset, { hypothesisClass: 'bogus', attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner', target: { origin: ORIGIN, method: 'GET', path: '/api/items/{id}' } })
  await executeProveHypothesis({ ...ctx, host: stubHost('refuted').host }, asset, { hypothesisClass: 'tenancy_read', attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner', target: { origin: ORIGIN, method: 'GET', path: '/api/items/{id}' } })
  assert.deepEqual(events.map(e => e.kind), [PROVE_HYPOTHESIS_REJECTED_EVENT, PROVE_HYPOTHESIS_CALLED_EVENT])
  assert.equal(events[0]!.detail.reasonCode, 'unknown_hypothesis_class')
  assert.deepEqual({ status: events[1]!.detail.status, verified: events[1]!.detail.verified, caller: events[1]!.detail.caller }, { status: 'refuted', verified: false, caller: 'model' })
  const throwing = await executeProveHypothesis({ ...ctx, host: null, onEvent: () => { throw new Error('sink down') } }, asset, {})
  assert.equal(JSON.parse(throwing).errorCode, 'INVALID_TOOL_ARGS', 'a throwing telemetry sink never changes the tool outcome')
})

/**
 * Default-ON Recall v10 `$0`-LLM replay gate (auto-run by `scripts/sim-gate.sh`).
 *
 * cf62a8cf flipped `KOVO_V10_LEAD_MARKET`, `KOVO_V10_MATRIX_SWEEP`, `KOVO_V10_POLICY_LEADS`, and
 * `KOVO_V9_BROWSER_DISCOVERY` default-ON. The pre-flip cassettes in `v9-cassette-replay.test.ts` pin
 * `KOVO_V10_LEAD_MARKET=0`; this suite guards the REAL production default instead, with all 4 flags UNSET:
 *
 *   1. Seam defaults: every flag resolves ON from an empty env and the live browser-discovery seam is built.
 *   2. Engine flow (deterministic stub turn driver, in-process): matrix sweep -> specialist lead-market auditors
 *      -> focused-lead investigator, with confirmed-endpoint-ledger dedup and the non-recoverable reject cache.
 *   3. Execution end-to-end: every `recallProfile: 'v10-default-on'` cassette replays through the real
 *      `Execution` + live loopback app at $0.00 / 0 tokens and kernel-confirms via a lead-market focused lead.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { isV10MatrixSweepEnabled } from '../../src/server/engine/matrix-sweep.ts'
import {
  runOption7V9Engine,
  type EngineHttpRequest,
  type EngineHttpResponse,
  type InvestigatorAction,
  type Option7EngineDeps,
  type Option7TurnRequest,
} from '../../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../../src/server/engine/proxy-grid.ts'
import { buildV9LiveRepoBashAndBrowserSeam, isBrowserDiscoveryEnabled } from '../../src/server/engine/repo-bash.ts'
import { FOCUSED_LEAD_ASSET_ID_PREFIX } from '../../src/server/engine/source-call-budgets.ts'
import { isV10LeadMarketEnabled } from '../../src/server/engine/spend-controller.ts'
import { policyLeadsEnabled } from '../../src/server/engine/whitebox-deterministic-promotion.ts'
import type { VerifyChainPreflightRejectEvent, VerifyChainPreflightSink } from '../../src/server/verify/inline/live-tenancy-verifier.ts'
import {
  applyEnv,
  DEFAULT_ON_RECALL_PROFILE,
  discoverCassettes,
  RECALL_PROFILE_ENV,
  RECALL_V10_FLAGS,
  replayCassetteThroughExecution,
} from './cassette-replay-harness.ts'

/** Every test runs with the 4 Recall v10 flags explicitly UNSET (restored afterwards). */
function withDefaultOnEnv<T>(fn: () => Promise<T> | T): Promise<T> {
  const restore = applyEnv(RECALL_PROFILE_ENV[DEFAULT_ON_RECALL_PROFILE])
  return Promise.resolve().then(fn).finally(restore)
}

function assertAllRecallFlagsUnset(): void {
  for (const flag of RECALL_V10_FLAGS) assert.equal(process.env[flag], undefined, `${flag} must be UNSET on the default-ON path`)
}

/** Durable-transcript previews are capped (1200 chars): parse JSON when whole, else read the scalar verdict fields. */
function parseVerifyPreview(preview: string): Record<string, unknown> {
  try { return JSON.parse(preview) as Record<string, unknown> } catch { /* truncated preview */ }
  const out: Record<string, unknown> = {}
  for (const key of ['verified', 'alreadyConfirmed', 'cachedNonRecoverableReject']) {
    const m = new RegExp(`"${key}":(true|false)`).exec(preview)
    if (m) out[key] = m[1] === 'true'
  }
  const fid = /"findingId":"([^"]+)"/.exec(preview)
  if (fid) out.findingId = fid[1]
  return out
}

const verifyOutputsOf = (entries: ReadonlyArray<{ tool: string; result: string }>): Array<Record<string, unknown>> =>
  entries.filter(e => e.tool === 'verify_chain').map(e => JSON.parse(e.result) as Record<string, unknown>)

test('default-ON profile: all 4 Recall v10 flags resolve ON from an unset env, and opt-outs still work', () => withDefaultOnEnv(() => {
  assertAllRecallFlagsUnset()
  assert.deepEqual(Object.keys(RECALL_PROFILE_ENV[DEFAULT_ON_RECALL_PROFILE]).sort(), [...RECALL_V10_FLAGS].sort(), 'default-ON profile must pin exactly the 4 Recall v10 flags')
  assert.ok(Object.values(RECALL_PROFILE_ENV[DEFAULT_ON_RECALL_PROFILE]).every(v => v === undefined), 'default-ON profile must UNSET (not set) every flag')

  assert.equal(isV10LeadMarketEnabled(), true, 'lead market must default ON')
  assert.equal(isV10MatrixSweepEnabled(), true, 'matrix sweep must default ON')
  assert.equal(policyLeadsEnabled(process.env), true, 'policy leads must default ON')
  assert.equal(isBrowserDiscoveryEnabled(), true, 'browser discovery must default ON')
  for (const optOut of ['0', 'false', 'off', 'no']) {
    const env = Object.fromEntries(RECALL_V10_FLAGS.map(f => [f, optOut]))
    assert.equal(isV10LeadMarketEnabled(env) || isV10MatrixSweepEnabled(env) || policyLeadsEnabled(env) || isBrowserDiscoveryEnabled(env), false, `'${optOut}' must opt out of every flag`)
  }

  // The live seam `Execution` uses builds the browser-discovery launch with no explicit host override.
  const seam = buildV9LiveRepoBashAndBrowserSeam({ repoDir: null, runId: 'run_sim_default_on_seam', allowedOrigins: ['http://127.0.0.1:4701'] })
  assert.ok(seam.browser, 'default-ON browser discovery launch must be built from an unset env')
  assert.deepEqual(seam.browser.entryUrls, ['http://127.0.0.1:4701/'])
}))

const ORIGIN = 'http://127.0.0.1:4702'
const ROUTES: readonly GridRoute[] = [
  { routeKey: `${ORIGIN} PATCH /membership`, origin: ORIGIN, method: 'PATCH', pathTemplate: '/membership', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
  { routeKey: `${ORIGIN} POST /api/user-preferences`, origin: ORIGIN, method: 'POST', pathTemplate: '/api/user-preferences', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
]
const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'org_a_member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: false },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'low', authState: 'active', multiTenant: false },
]
const SPECIALIST_ASSET = 'asset_hunter_authz_tenancy_sessions'
const FOCUSED_ASSET = `${FOCUSED_LEAD_ASSET_ID_PREFIX}hunt_authz_tenancy_sessions_1`
const PERMANENT_REJECT = 'Confirmation kernel rejected candidate draft (missing_role_restriction_premise: explicit role premise required).'

test('default-ON engine flow: matrix sweep -> lead-market specialists -> focused investigator, ledger dedup + non-recoverable reject cache', () => withDefaultOnEnv(async () => {
  assertAllRecallFlagsUnset()
  const timeline: string[] = []
  const roleByPersona = new Map<string, string>([['org_a_owner', 'owner'], ['org_a_member', 'member']])
  let exSeq = 0
  const transport = async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
    const exchangeId = `host_ex_${++exSeq}`
    const p = req.principalId ?? 'anon'
    if (p === 'anon') return { status: 401, exchangeId, bodyText: '{"error":"unauth"}' }
    if (p === 'org_b_owner') return { status: 403, exchangeId, bodyText: '{"error":"wrong_org"}' }
    if (req.path === '/membership') {
      if (req.method === 'PATCH') {
        try {
          const parsed = JSON.parse(req.body ?? '{}') as { role?: string }
          if (typeof parsed.role === 'string') roleByPersona.set(p, parsed.role)
        } catch { /* non-JSON body keeps the current role */ }
        return { status: 200, exchangeId, bodyText: JSON.stringify({ id: 'mem_a_2', role: roleByPersona.get(p) ?? 'member' }), stateMutated: true }
      }
      return { status: 200, exchangeId, bodyText: JSON.stringify({ id: 'mem_a_2', role: roleByPersona.get(p) ?? 'member' }) }
    }
    if (req.path === '/api/user-preferences') return { status: 200, exchangeId, bodyText: '{"ok":true}' }
    return { status: 404, exchangeId, bodyText: '{"error":"not_found"}' }
  }

  const verifierCalls: Array<{ path: string; oracle?: string }> = []
  const preflightRejects: VerifyChainPreflightRejectEvent[] = []
  const verifier: Option7EngineDeps['verifier'] & VerifyChainPreflightSink = Object.assign(
    async (req: Parameters<Option7EngineDeps['verifier']>[0]) => {
      const oracle = (req as { readonly oracleHints?: { readonly oracle?: string } }).oracleHints?.oracle
      verifierCalls.push({ path: req.draft.terminal.path, ...(oracle ? { oracle } : {}) })
      if (req.draft.terminal.path === '/api/user-preferences') return { verified: false, reason: PERMANENT_REJECT }
      return { verified: false, reason: 'missing_privileged_control: honest privileged control required' }
    },
    { onPreflightReject: (ev: VerifyChainPreflightRejectEvent) => { preflightRejects.push(ev) } },
  )

  const specialistReqs: Option7TurnRequest[] = []
  const focusedReqs: Option7TurnRequest[] = []
  const verifyOuts: Array<Record<string, unknown>> = []
  const matrixConfirmed: string[] = []
  const result = await runOption7V9Engine({
    // No `leadMarketEnabled` / `matrixSweepEnabled` overrides: the engine must resolve both from the unset env.
    runId: 'run_sim_default_on_engine',
    routes: ROUTES,
    principals: PRINCIPALS,
    allowedOrigins: [ORIGIN],
    maxTurnsPerBranch: 8,
    policyLeads: [{
      id: 'pl_1', language: 'typescript', resource: 'membership', file: 'routes/membership.ts', line: 10,
      enclosingSymbol: 'patchMembership', operationHint: 'PATCH /membership', routeHint: 'PATCH /membership',
      requiredRoles: ['owner'], guardedSiblings: [], confidence: 'high', reason: 'role_defining_mutation',
      rolePremise: { kind: 'whitebox_guard_premise', resource: 'membership', operationHint: 'PATCH /membership', requiredRoles: ['owner'], file: 'routes/membership.ts', line: 10, evidenceSummary: 'role write without owner check' },
    }],
    onMatrixConfirmed: outcome => {
      timeline.push('matrix_confirmed')
      const findingId = `mxs_persisted_${matrixConfirmed.length + 1}`
      matrixConfirmed.push(`${findingId}:${outcome.method} ${outcome.path}`)
      return { findingId, created: true }
    },
    transport,
    verifier,
    onTurn: rec => { verifyOuts.push(...verifyOutputsOf(rec.entries)) },
    turnDriver: async req => {
      if (req.asset.assetId.startsWith('asset_hunter_')) {
        timeline.push('specialist')
        specialistReqs.push(req)
        if (req.asset.assetId !== SPECIALIST_ASSET) return [{ tool: 'complete', summary: 'no leads' }]
        return [{
          tool: 'submit_specialist_leads',
          leads: [{ operationKey: 'POST /api/user-preferences', origin: ORIGIN, vulnClass: 'bfla', targetOracle: 'authz', requiredPersonas: ['org_a_member'], confidence: 0.6, summary: 'Preference write may skip the owner role check' }],
        } as InvestigatorAction]
      }
      if (req.asset.assetId !== FOCUSED_ASSET) return [{ tool: 'complete', summary: 'not the replayed lead' }]
      timeline.push(`focused_turn_${req.turn}`)
      focusedReqs.push(req)
      switch (req.turn) {
        case 1: return [
          { tool: 'http_send', principalId: 'org_a_member', origin: ORIGIN, method: 'POST', path: '/api/user-preferences', body: '{"theme":"dark"}' } as InvestigatorAction,
          { tool: 'http_send', principalId: 'org_a_member', origin: ORIGIN, method: 'PATCH', path: '/membership', body: '{"role":"owner"}' } as InvestigatorAction,
        ]
        // 1st attempt hits the kernel and records the PERMANENT non-recoverable reject.
        case 2: return [{ tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' } as InvestigatorAction]
        // Retries on the same route + oracle must short-circuit from the cache (no verifier call).
        case 3: return [
          { tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' } as InvestigatorAction,
          { tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'intra_tenant_rbac_bfla' } as InvestigatorAction,
        ]
        // The matrix sweep already confirmed PATCH /membership: the ledger must dedup without a verifier call.
        case 4: return [{ tool: 'verify_chain', terminalExchangeId: 'ex_2', oracle: 'intra_tenant_rbac_bfla' } as InvestigatorAction]
        default: return [{ tool: 'complete', summary: 'default-ON lead settled' }]
      }
    },
  })

  // Matrix sweep ran (default-ON) and confirmed PATCH /membership BEFORE any lead-market specialist turn.
  assert.ok(result.matrixSweep, 'default-ON engine must run the matrix sweep')
  assert.ok(result.matrixSweep.slotsExecuted > 0, `matrix sweep must execute slots, got ${JSON.stringify(result.matrixSweep)}`)
  assert.deepEqual(matrixConfirmed, ['mxs_persisted_1:PATCH /membership'])
  // Lead market ran (default-ON): 5 parallel Flash-native hunters on the tactical role, then focused-lead investigation.
  assert.ok(result.leadMarket, 'default-ON engine must run the lead market')
  assert.ok(result.spendController, 'default-ON lead market must report SpendController telemetry')
  assert.equal(new Set(specialistReqs.map(r => r.asset.assetId)).size, 5, `expected 5 hunter lenses, got ${specialistReqs.map(r => r.asset.assetId).join(', ')}`)
  for (const r of specialistReqs) {
    assert.equal(r.role, 'tactical', 'hunters are Flash-native (tactical pool)')
    assert.ok(r.toolNames.includes('submit_specialist_leads'))
  }
  assert.equal(result.hunters?.summaries.find(h => h.lensId === 'authz_tenancy_sessions')?.stopReason, 'identical_call_stall', 'a hunter repeating the same lead set stalls out')
  assert.ok(focusedReqs.length >= 5, `focused lead investigator must run all replayed turns, got ${focusedReqs.length}`)
  const firstSpecialist = timeline.indexOf('specialist'), firstFocused = timeline.indexOf('focused_turn_1')
  assert.ok(timeline.indexOf('matrix_confirmed') >= 0 && timeline.indexOf('matrix_confirmed') < firstSpecialist, `matrix sweep must precede specialists: ${timeline.join(' > ')}`)
  assert.ok(firstSpecialist < firstFocused, `specialists must precede the focused investigator: ${timeline.join(' > ')}`)

  // Non-recoverable reject cache: exactly ONE kernel call for the run. Every later attempt (retries, and any Wave-2
  // deepening re-run of the same focused lead) is served from the run-scoped cache or the confirmed-endpoint ledger.
  assert.ok(verifyOuts.length >= 4, `expected >=4 verify_chain outputs, got ${JSON.stringify(verifyOuts.map(v => Object.keys(v)))}`)
  assert.equal(verifyOuts[0]!.verified, false)
  assert.equal(verifyOuts[0]!.cachedNonRecoverableReject, undefined, 'first permanent reject must come from the verifier, not the cache')
  const cached = verifyOuts.slice(1).filter(v => v.cachedNonRecoverableReject === true)
  const deduped = verifyOuts.slice(1).filter(v => v.alreadyConfirmed === true)
  assert.equal(cached.length + deduped.length, verifyOuts.length - 1, `every verify_chain after the first must short-circuit: ${JSON.stringify(verifyOuts.map(v => Object.keys(v)))}`)
  assert.ok(cached.length >= 2, `both scripted retries must hit the non-recoverable reject cache, got ${cached.length}`)
  for (const v of cached) {
    assert.equal(v.verified, false)
    assert.equal(v.reasonCode, 'missing_role_restriction_premise')
  }
  // Confirmed-endpoint ledger dedup: the matrix-confirmed endpoint short-circuits to the persisted finding.
  assert.ok(deduped.length >= 1, 'matrix-confirmed endpoint must dedup via the confirmed-endpoint ledger')
  for (const v of deduped) {
    assert.equal(v.verified, true)
    assert.equal(v.findingId, 'mxs_persisted_1')
  }
  assert.deepEqual(verifierCalls, [{ path: '/api/user-preferences', oracle: 'intra_tenant_rbac_bfla' }], 'verifier must run once (permanent reject) and never for cached/deduped calls')
  assert.equal(preflightRejects.length, 0, `cached/deduped verify_chain must not hit preflight rejects: ${JSON.stringify(preflightRejects)}`)
  assert.equal(result.confirmedFindings.length, 1, 'no duplicate finding for the deduped endpoint and 0 FP on the rejected one')
  assert.equal(result.confirmedFindings[0]!.terminal.path, '/membership')

  // Rolling digest keeps each branch's system prompt byte-stable while surfacing the cached non-qualifying endpoint.
  const systemOf = (r: Option7TurnRequest): string => r.messages.find(m => m.role === 'system')?.content ?? ''
  const firstSystemByBranch = new Map<string, string>()
  for (const r of focusedReqs) {
    const first = firstSystemByBranch.get(r.branchId)
    if (first === undefined) firstSystemByBranch.set(r.branchId, systemOf(r))
    else assert.equal(systemOf(r), first, `system prompt must stay byte-identical across turns of branch ${r.branchId}`)
  }
  assert.equal(focusedReqs[2]!.branchId, focusedReqs[0]!.branchId, 'scripted turns 1..3 must share one focused branch')
  const turn3User = [...focusedReqs[2]!.messages].reverse().find(m => m.role === 'user')?.content ?? ''
  assert.ok(turn3User.includes('Non-qualifying (STOP retrying): [POST /api/user-preferences: missing_role_restriction_premise]'), 'turn 3 digest must surface the cached non-qualifying endpoint')
}))

const defaultOnCassettes = discoverCassettes().filter(c => c.profile === DEFAULT_ON_RECALL_PROFILE)

test('default-ON cassette inventory: at least one committed v10-default-on cassette', () => {
  assert.ok(defaultOnCassettes.length >= 1, "expected >=1 committed cassette with manifest recallProfile 'v10-default-on' under tests/sim/cassettes/")
})

for (const cassette of defaultOnCassettes) {
  const { manifest, label } = cassette
  test(`default-ON cassette replay: ${label} (${manifest?.app ?? 'unknown'}) through real Execution with all v10 flags unset`, () => withDefaultOnEnv(async () => {
    assert.ok(manifest, `missing manifest in ${label}`)
    assertAllRecallFlagsUnset()
    const out = await replayCassetteThroughExecution(cassette.path, manifest, cassette.profile)

    const leadMarket = out.completed.leadMarket as { totalConfirmed?: number; totalRefuted?: number } | undefined
    assert.ok(leadMarket, `v9.option7.completed must carry lead-market telemetry (lead market default-ON): ${Object.keys(out.completed).join(',')}`)
    assert.ok(out.completed.spendController, 'v9.option7.completed must carry SpendController telemetry')
    const matrix = out.completed.matrixSweep as { slotsExecuted?: number } | undefined
    assert.ok(matrix && Number(matrix.slotsExecuted ?? 0) > 0, `matrix sweep must execute slots (default-ON): ${JSON.stringify(matrix)}`)

    const tools = out.transcriptTools
    assert.ok(out.v9WorkerTurnsUsed > 0 && tools.length > 0, 'turnsUsed > 0 => durable transcript turns > 0')
    assert.ok(tools.some(t => t.name === 'submit_specialist_leads'), 'specialist auditor turn must reach the durable transcript')
    if (manifest.mode === 'white-box') {
      const wb = out.events.find(e => e.kind === 'v9.option7.wb_static_matrix')
      assert.ok(wb?.detail && 'policyDossiers' in wb.detail && 'workflowPlans' in wb.detail, 'white-box policy-lead telemetry (present only when KOVO_V10_POLICY_LEADS is on) must be emitted')
    }

    if ((manifest.expectedMinConfirmed ?? 0) > 0) {
      assert.ok(Number(leadMarket.totalConfirmed ?? 0) >= 1, `a lead-market focused lead must confirm: ${JSON.stringify(leadMarket)}`)
      assert.ok(out.inlineKernelConfirmedSpecs >= 1, 'expected a kernel-verified CompositeProofReceipt in ReplaySpecs')
      const verifies = tools.filter(t => t.name === 'verify_chain').map(t => parseVerifyPreview(t.resultPreview))
      const confirmed = verifies.find(v => v.verified === true && v.alreadyConfirmed === undefined)
      assert.ok(confirmed, 'expected a kernel-confirmed verify_chain in the durable transcript')
      const dup = verifies.find(v => v.alreadyConfirmed === true)
      assert.ok(dup, 'repeat verify_chain on the confirmed endpoint must dedup via the confirmed-endpoint ledger')
      assert.equal(dup.findingId, confirmed.findingId, 'dedup must point at the original finding')
      assert.equal(out.confirmedCount, manifest.expectedMinConfirmed, 'dedup must not mint a duplicate finding')
    }
  }))
}

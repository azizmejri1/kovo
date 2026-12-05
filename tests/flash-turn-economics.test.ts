/**
 * Council 12 Wave 1B — Option 7 coordinator turn economics wired end to end (`option7-c12-runtime.ts`).
 *
 * Fast (<2s), loopback-free: a scripted turn driver replays an identical verify reject and the engine halts the branch at
 * reject #2 (`branch_circuit_tripped`) instead of looping to its turn cap; a budgeted run (deadline set, no operator
 * per-branch cap) ends its branch at the finite workload-scaled `resolveBranchMaxTurns` ceiling instead of `Infinity`;
 * and `CodeMemo` + `WorldEscrow` + `startStartupLanes` run together through the runtime in both startup modes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Option7C12Runtime, verdictRejectSignal, WORLD_READY_REQUIREMENT } from '../src/server/engine/option7-c12-runtime.ts'
import { runOption7V9Engine, type InvestigatorAction, type Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { BRANCH_ECONOMY_HARD_CEILINGS, resolveBranchMaxTurns } from '../src/server/run-safety-budgets.ts'

const ORIGIN = 'http://app.c12-economics.test'
const EMPTY_ENV: Readonly<Record<string, string | undefined>> = {}
const act = (a: Record<string, unknown>): InvestigatorAction => a as unknown as InvestigatorAction
const principal = (id: string, tenantId: string): GridPrincipal => ({ id, tenantId, role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false })
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['bearer'], isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const baseDeps = (runId: string) => ({
  runId, leadMarketEnabled: false, matrixSweepEnabled: false, worldBuilderEnabled: false, maxAssets: 1, assetConcurrency: 1,
  routes: [route('GET', '/api/items/{id}')], principals: [principal('alice', 'org-a'), principal('bob', 'org-b')], allowedOrigins: [ORIGIN],
  verifier: async () => ({ verified: false, reason: 'not reproduced' }),
})
async function withEnv<T>(vars: Readonly<Record<string, string | undefined>>, run: () => Promise<T>): Promise<T> {
  const saved = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  for (const [k, v] of Object.entries(vars)) { if (v === undefined) delete process.env[k]; else process.env[k] = v }
  try { return await run() } finally {
    for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v }
  }
}
/** Turn 1 records one exchange; every turn then replays an identical `verified: false` verify (UNKNOWN_EXCHANGE_ID). */
async function identicalRejectLoop(runId: string, halt: string | undefined) {
  const requests: Option7TurnRequest[] = []
  const result = await withEnv({ KOVO_V12_VERDICT_GATE_HALT: halt }, () => runOption7V9Engine({
    ...baseDeps(runId), maxTurnsPerBranch: 20,
    transport: async () => ({ status: 200, exchangeId: 'h1', bodyText: '{}' }),
    turnDriver: async req => {
      requests.push(req)
      const verify = act({ tool: 'verify_chain', terminalExchangeId: 'ex_never_recorded' })
      return requests.length === 1 ? [act({ tool: 'http_send', principalId: 'alice', origin: ORIGIN, method: 'GET', path: '/api/items/1' }), verify] : [verify]
    },
  }))
  return { requests, result }
}
const deferred = <T>() => { let resolve!: (v: T) => void; const promise = new Promise<T>(r => { resolve = r }); return { promise, resolve } }

describe('VerdictGate wired into the Option 7 branch loop', () => {
  it('KOVO_V12_VERDICT_GATE_HALT: halts an identical verify-reject loop at reject #2 and advances (no 26x replay)', async () => {
    const { requests, result } = await identicalRejectLoop('run_c12_verdict_gate_halt', '1')
    assert.equal(requests.length, 2, 'the branch ends right after the second identical reject')
    const trips = result.turnEconomics?.verdictGate.trips ?? []
    assert.equal(trips.length, 1)
    assert.equal(trips[0]?.haltCode, 'branch_circuit_tripped')
    assert.equal(trips[0]?.attempt, 2)
    assert.equal(trips[0]?.reasonCode, 'unknown_exchange_id')
    assert.equal(trips[0]?.failedStage, 'preflight')
    const firstToolResult = requests[1]!.messages.findLast(m => m.role === 'tool')?.content ?? ''
    const annotated = JSON.parse(firstToolResult) as { verified: boolean; verdictGate: { attempt: number; strikesRemaining: number; nextValidAction: string } }
    assert.equal(annotated.verified, false)
    assert.deepEqual([annotated.verdictGate.attempt, annotated.verdictGate.strikesRemaining, annotated.verdictGate.nextValidAction], [1, 1, 'repair_then_retry'])
    assert.ok(result.notes.some(n => n.includes('branch_circuit_tripped')), 'trip is surfaced as a structured note')
  })

  it('default: a tripped verdict never resets the stall guard, so the identical loop ends within the stall window', async () => {
    const { requests, result } = await identicalRejectLoop('run_c12_verdict_gate_default', undefined)
    assert.equal(requests.length, 4, 'reject #1 (progress), #2 trips, then 2 more zero-progress turns hit the 3-turn stall guard (was: all 20 turns)')
    assert.equal(result.turnEconomics?.verdictGate.trips.length, 1)
    assert.ok(result.notes.some(n => n.includes('stall guard')))
  })

  it('a retry after new evidence is a repair (fresh evidence epoch), not an identical strike', () => {
    const rt = new Option7C12Runtime({ runId: 'run_c12_epoch', env: EMPTY_ENV, haltOnTrip: true })
    const summary = JSON.stringify({ verified: false, directOracle: 'intra_tenant_rbac_bfla', reason: 'missing_privileged_control: honest control required' })
    const input = { tool: 'verify_chain', args: { terminalExchangeId: 'ex_1' }, summary, resolveExchangeOp: () => 'POST /api/teams/7' }
    assert.equal(rt.gateVerdict('b', { ...input, evidenceEpoch: 1 })?.tripped, false)
    assert.equal(rt.gateVerdict('b', { ...input, evidenceEpoch: 2 })?.tripped, false, 'new exchange between retries')
    const trip = rt.gateVerdict('b', { ...input, evidenceEpoch: 2 })
    assert.equal(trip?.tripped, true, 'zero-evidence identical retry trips')
    assert.equal(trip?.halt, true)
    assert.equal(JSON.parse(trip!.summary).verdictGate.haltCode, 'branch_circuit_tripped')
  })

  it('extracts a stable secret-free key: snake-case reason head, templated operation, oracle class', () => {
    const summary = JSON.stringify({ verified: false, directOracle: 'tenancy_canary', compiled: false, reason: 'victim_anchor_public_or_shared: anchor ex_7 was readable by 3 principals' })
    const signal = verdictRejectSignal({ tool: 'verify_chain', args: { terminalExchangeId: 'ex_7' }, summary, resolveExchangeOp: () => 'GET /api/orders/42' })
    assert.deepEqual(signal, { opKey: 'GET /api/orders/42', oracleClass: 'tenancy_canary', reasonCode: 'victim_anchor_public_or_shared', failedStage: 'verify' })
    assert.equal(verdictRejectSignal({ tool: 'verify_chain', args: {}, summary: JSON.stringify({ verified: true }) }), null)
    assert.equal(verdictRejectSignal({ tool: 'http_send', args: {}, summary: JSON.stringify({ verified: false }) }), null)
    assert.equal(verdictRejectSignal({ tool: 'verify_chain', args: {}, summary: 'POLICY: refused' }), null)
  })
})

describe('finite branch turns (no Infinity)', () => {
  it('resolveBranchMaxTurns is finite for any workload and never exceeds the hard ceiling', () => {
    for (const w of [Number.POSITIVE_INFINITY, Number.NaN, -1, 0, 1, 5, 1e9]) {
      const turns = resolveBranchMaxTurns({ workload: w, env: EMPTY_ENV })
      assert.ok(Number.isFinite(turns) && turns >= 1 && turns <= BRANCH_ECONOMY_HARD_CEILINGS.maxTurns, `workload ${w} -> ${turns}`)
    }
    const rt = new Option7C12Runtime({ runId: 'run_c12_turns_unit', env: EMPTY_ENV })
    assert.equal(rt.branchMaxTurns({ explicit: Number.POSITIVE_INFINITY, workload: 1 }), resolveBranchMaxTurns({ workload: 1, env: EMPTY_ENV }))
    assert.equal(rt.branchMaxTurns({ explicit: 7, workload: 1 }), 7)
  })

  it('a budgeted run (deadline, no per-branch cap) ends its branch at the finite workload-scaled ceiling', async () => {
    const saved = process.env.KOVO_BRANCH_MAX_TURNS
    delete process.env.KOVO_BRANCH_MAX_TURNS
    try {
      let turns = 0
      const result = await runOption7V9Engine({
        ...baseDeps('run_c12_finite_turns'), deadlineMs: Date.now() + 60_000,
        transport: async () => ({ status: 200, exchangeId: `h${turns}`, bodyText: '{}' }),
        // Every turn is a NEW distinct wire probe (real progress), so only the branch turn ceiling can end it.
        turnDriver: async () => { turns += 1; return [act({ tool: 'http_send', principalId: 'alice', origin: ORIGIN, method: 'GET', path: `/api/items/${turns}` })] },
      })
      const expected = resolveBranchMaxTurns({ workload: 1, env: EMPTY_ENV })
      assert.ok(Number.isFinite(expected))
      assert.equal(turns, expected)
      assert.equal(result.turnEconomics?.verdictGate.countedRejects, 0)
    } finally {
      if (saved === undefined) delete process.env.KOVO_BRANCH_MAX_TURNS
      else process.env.KOVO_BRANCH_MAX_TURNS = saved
    }
  })
})

describe('CodeMemo + WorldEscrow + startStartupLanes run together', () => {
  it('2-lane startup returns at Lane A, parks a branch on the escrow, and releases it when Lane B publishes the world', async () => {
    const rt = new Option7C12Runtime({ runId: 'run_c12_two_lane', env: EMPTY_ENV, twoLaneStartup: true })
    const gate = deferred<void>()
    await rt.startup({ readiness: { origins: 1, principals: 2, seedOps: 3 }, laneB: async () => { await gate.promise; return { personas: [{ personaId: 'p_alice' }], appTenants: [{ tenantId: 'org-a', appTenantId: 't1' }] } } })
    assert.equal(rt.snapshot().startup?.laneBStatus, 'running', 'Turn 1 is not blocked on Lane B')
    assert.equal(rt.escrow.isReady(WORLD_READY_REQUIREMENT), false)
    const parked = rt.awaitWorld()
    gate.resolve()
    const outcome = await parked
    assert.equal(outcome?.ready, true)
    assert.equal(outcome?.penaltyTurns, 0)
    assert.ok(rt.escrow.isReady({ kind: 'persona', id: 'p_alice' }))
    assert.ok(rt.escrow.isReady({ kind: 'tenant', id: 'org-a:t1' }))
    let reads = 0
    const read = () => { reads += 1; return { relPath: 'src/routes/items.ts', startLine: 1, endLine: 3, content: 'handler body' } }
    const first = rt.sourceWindow('src/routes/items.ts', 2, read, 'authz-tenancy'), second = rt.sourceWindow('src/routes/items.ts', 2, read, 'authz-tenancy')
    assert.deepEqual(second, first)
    assert.equal(reads, 1, 'the second Lead Market pass reuses the memoized handler window')
    assert.equal(rt.snapshot().codeMemo.hits, 1)
    await rt.dispose()
    assert.equal(rt.escrow.stats().state, 'disposed')
  })

  it('sequential startup (default) awaits Lane B and rethrows its error; the engine reports startup metrics', async () => {
    const rt = new Option7C12Runtime({ runId: 'run_c12_sequential', env: EMPTY_ENV })
    assert.equal(rt.twoLaneStartup, false)
    await assert.rejects(rt.startup({ readiness: { origins: 1, principals: 1, seedOps: 1 }, laneB: async () => { throw new Error('run stop') } }), /run stop/)
    assert.equal(rt.snapshot().startup?.laneBStatus, 'failed')
    assert.equal(await rt.awaitWorld(), null, 'sequential mode never parks branches')
    await rt.dispose()
    const result = await runOption7V9Engine({
      ...baseDeps('run_c12_engine_startup'), maxTurnsPerBranch: 1,
      transport: async () => ({ status: 200, exchangeId: 'h1', bodyText: '{}' }),
      turnDriver: async () => [act({ tool: 'complete', summary: 'done' })],
    })
    assert.equal(result.turnEconomics?.startup?.laneBStatus, 'completed')
    assert.equal(result.turnEconomics?.startup?.twoLane, false)
    assert.notEqual(result.turnEconomics?.startup?.timeToFirstTurnReadyMs, null)
  })
})

/**
 * Council 12 Wave 1B — Option 7 coordinator turn economics wired end to end (`option7-c12-runtime.ts`).
 *
 * Fast (<2s), loopback-free: a scripted turn driver replays an identical verify reject and the engine cools the
 * `(opKey, claim)` key at reject #2 (`key_cooldown`, a pivot hint — C17: never a branch halt); a budgeted run (deadline set, no operator
 * per-branch cap) ends its branch at the finite workload-scaled `resolveBranchMaxTurns` ceiling instead of `Infinity`;
 * and `CodeMemo` + `WorldEscrow` + `startStartupLanes` run together through the runtime under 2-lane startup.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Option7C12Runtime, verdictRejectSignal, WORLD_READY_REQUIREMENT } from '../src/server/engine/option7-c12-runtime.ts'
import { runOption7V9Engine, type InvestigatorAction, type Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { BRANCH_ECONOMY_HARD_CEILINGS, MAX_VERDICT_GATE_TRIP_RECORDS_PER_RUN, resolveBranchMaxTurns } from '../src/server/run-safety-budgets.ts'
import { withEnv } from './helpers/with-env.ts'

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
/** Turn 1 records one exchange; every turn then replays an identical `verified: false` verify (UNKNOWN_EXCHANGE_ID). */
async function identicalRejectLoop(runId: string) {
  const requests: Option7TurnRequest[] = []
  const result = await runOption7V9Engine({
    ...baseDeps(runId), maxTurnsPerBranch: 20,
    transport: async () => ({ status: 200, exchangeId: 'h1', bodyText: '{}' }),
    turnDriver: async req => {
      requests.push(req)
      const verify = act({ tool: 'verify_chain', terminalExchangeId: 'ex_never_recorded' })
      return requests.length === 1 ? [act({ tool: 'http_send', principalId: 'alice', origin: ORIGIN, method: 'GET', path: '/api/items/1' }), verify] : [verify]
    },
  })
  return { requests, result }
}
const deferred = <T>() => { let resolve!: (v: T) => void; const promise = new Promise<T>(r => { resolve = r }); return { promise, resolve } }

describe('VerdictGate wired into the Option 7 branch loop', () => {
  it('cools an identical verify-reject loop at reject #2 with a pivot hint and never halts the branch', async () => {
    const { requests, result } = await identicalRejectLoop('run_c12_verdict_gate_halt')
    assert.equal(requests.length, 20, 'the branch is never killed by the gate; the finite per-branch turn cap bounds it')
    const trips = result.turnEconomics?.verdictGate.trips ?? []
    assert.equal(trips.length, 1)
    assert.equal(trips[0]?.haltCode, 'key_cooldown')
    assert.equal(trips[0]?.attempt, 2)
    assert.equal(trips[0]?.reasonCode, 'unknown_exchange_id')
    assert.equal(trips[0]?.failedStage, 'preflight')
    const firstToolResult = requests[1]!.messages.findLast(m => m.role === 'tool')?.content ?? ''
    const annotated = JSON.parse(firstToolResult) as { verified: boolean; verdictGate: { attempt: number; strikesRemaining: number; nextValidAction: string } }
    assert.equal(annotated.verified, false)
    assert.deepEqual([annotated.verdictGate.attempt, annotated.verdictGate.strikesRemaining, annotated.verdictGate.nextValidAction], [1, 1, 'repair_then_retry'])
    const cooledText = requests[2]!.messages.findLast(m => m.role === 'tool')?.content ?? '{}'
    const cooledResult = JSON.parse(cooledText) as { verdictGate?: { nextValidAction?: string } }
    assert.equal(cooledResult.verdictGate?.nextValidAction, 'pivot_to_new_evidence')
    assert.ok(result.notes.some(n => n.includes('key_cooldown')), 'cooldown is surfaced as a structured note')
  })

  it('cooldown records are bounded run-wide: the newest are kept and evicted ones are counted', () => {
    const notes: string[] = []
    const rt = new Option7C12Runtime({ runId: 'run_c12_trip_cap', env: EMPTY_ENV, onNote: n => notes.push(n) })
    const summary = JSON.stringify({ verified: false, directOracle: 'tenancy_canary', reason: 'victim_anchor_public_or_shared' })
    const input = { tool: 'verify_chain', args: { terminalExchangeId: 'ex_1' }, summary, resolveExchangeOp: () => 'GET /api/docs/7' }
    const branches = MAX_VERDICT_GATE_TRIP_RECORDS_PER_RUN + 5
    for (let b = 0; b < branches; b += 1) for (let i = 0; i < 2; i += 1) rt.gateVerdict(`b${b}`, input)
    const gate = rt.snapshot().verdictGate
    assert.equal(gate.trips.length, MAX_VERDICT_GATE_TRIP_RECORDS_PER_RUN)
    assert.equal(gate.tripsDropped, 5)
    assert.equal(gate.trips.at(-1)?.branchId, `b${branches - 1}`, 'newest record kept')
    assert.equal(notes.filter(n => n.includes('tripsDropped')).length, 1, 'the overflow is noted once')
  })

  it('a retry after new evidence is a repair (fresh evidence epoch), not an identical strike', () => {
    const rt = new Option7C12Runtime({ runId: 'run_c12_epoch', env: EMPTY_ENV })
    const summary = JSON.stringify({ verified: false, directOracle: 'intra_tenant_rbac_bfla', reason: 'missing_privileged_control: honest control required' })
    const input = { tool: 'verify_chain', args: { terminalExchangeId: 'ex_1' }, summary, resolveExchangeOp: () => 'POST /api/teams/7' }
    assert.equal(rt.gateVerdict('b', { ...input, evidenceEpoch: 1 })?.decision.cooldown, false)
    assert.equal(rt.gateVerdict('b', { ...input, evidenceEpoch: 2 })?.decision.cooldown, false, 'new exchange between retries')
    const trip = rt.gateVerdict('b', { ...input, evidenceEpoch: 2 })
    assert.equal(trip?.decision.cooldown, true, 'a zero-evidence identical retry is a non-fatal cooldown (C17), never a halt')
    assert.equal(JSON.parse(trip!.summary).verdictGate.nextValidAction, 'pivot_to_new_evidence', 'zero-evidence identical retry cools down')
    assert.equal(JSON.parse(trip!.summary).verdictGate.cooldown, true, 'the model sees the cooldown on the result')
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
    using _env = withEnv({ KOVO_BRANCH_MAX_TURNS: undefined })
    let turns = 0
    const result = await runOption7V9Engine({
      ...baseDeps('run_c12_finite_turns'), deadlineMs: Date.now() + 60_000,
      transport: async () => ({ status: 200, exchangeId: `h${turns}`, bodyText: '{}' }),
      // Every turn is a NEW distinct wire probe (real progress), so only the branch turn ceiling can end it.
      turnDriver: async () => {
        turns += 1
        return [act({ tool: 'http_send', principalId: 'alice', origin: ORIGIN, method: 'GET', path: `/api/items/${turns}` })]
      },
    })
    const expected = resolveBranchMaxTurns({ workload: 1, env: EMPTY_ENV })
    assert.ok(Number.isFinite(expected))
    assert.equal(turns, expected)
    assert.equal(result.turnEconomics?.verdictGate.countedRejects, 0)
  })
})

describe('CodeMemo + WorldEscrow + startStartupLanes run together', () => {
  it('2-lane startup returns at Lane A, parks a branch on the escrow, and releases it when Lane B publishes the world', async () => {
    const rt = new Option7C12Runtime({ runId: 'run_c12_two_lane', env: EMPTY_ENV })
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

  it('a failed Lane B never throws into Turn 1: it fails the escrow (parked branches released) and the engine reports startup metrics', async () => {
    const notes: string[] = []
    const rt = new Option7C12Runtime({ runId: 'run_c12_lane_b_failed', env: EMPTY_ENV, onNote: n => notes.push(n) })
    const gate = deferred<void>()
    await rt.startup({
      readiness: { origins: 1, principals: 1, seedOps: 1 },
      laneB: async () => { await gate.promise; throw new Error('run stop') },
    })
    const parked = rt.awaitWorld()
    gate.resolve()
    const outcome = await parked
    assert.equal(outcome?.ready, false, 'a failed World Builder releases the parked branch (not ready) instead of stalling it')
    assert.equal(rt.snapshot().startup?.laneBStatus, 'failed')
    assert.ok(notes.some(n => n.startsWith('startup:') && n.includes('status=failed')), `Lane B failure is a structured note: ${JSON.stringify(notes)}`)
    await rt.dispose()
    const result = await runOption7V9Engine({
      ...baseDeps('run_c12_engine_startup'), maxTurnsPerBranch: 1,
      transport: async () => ({ status: 200, exchangeId: 'h1', bodyText: '{}' }),
      turnDriver: async () => [act({ tool: 'complete', summary: 'done' })],
    })
    assert.equal(result.turnEconomics?.startup?.laneBStatus, 'completed')
    assert.notEqual(result.turnEconomics?.startup?.timeToFirstTurnReadyMs, null)
  })
})

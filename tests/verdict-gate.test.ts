/**
 * Council 12 Wave 1A — branch-local VerdictGate circuit breaker + finite branch-economy budgets.
 *
 * Pure behavioral suite (no I/O, no source-text reads, <2s): identical-reject loops cool down at strike #2 (C17: a soft
 * pivot hint, never a branch halt), keys get independent strike budgets, `world_not_ready` escrow never costs a strike,
 * the branch total-reject ceiling cools a branch cycling through distinct broken attempts until new evidence arrives, and
 * `resolveBranchMaxTurns` is always finite.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { VerdictGate, isZeroPenaltyEscrow, normalizeVerdictOpKey } from '../src/server/engine/verdict-gate.ts'
import type { VerdictGateTripRecord } from '../src/server/engine/verdict-gate.ts'
import {
  BRANCH_ECONOMY_HARD_CEILINGS,
  MAX_IDENTICAL_REJECTS_PER_BRANCH,
  MAX_PROOF_MINTS_PER_RUN,
  MAX_TOTAL_REJECTS_PER_BRANCH,
  resolveBranchEconomyBudgets,
  resolveBranchMaxTurns,
} from '../src/server/run-safety-budgets.ts'

const EMPTY_ENV: Readonly<Record<string, string | undefined>> = {}
const REJECT = { branchId: 'b1', opKey: 'GET /api/surveys/{id}', oracleClass: 'tenancy_canary', reasonCode: 'victim_anchor_public_or_shared', failedStage: 'oracle' }

function gate(onTrip?: (r: VerdictGateTripRecord) => void): VerdictGate {
  return new VerdictGate({ env: EMPTY_ENV, onTrip })
}

describe('VerdictGate soft per-(opKey, claim) cooldown (C17: never fatal)', () => {
  it('cools a 26x identical reject loop at attempt #2 with a pivot hint, emits one record, and never trips', () => {
    const trips: VerdictGateTripRecord[] = []
    const g = gate((r) => trips.push(r))
    const first = g.recordReject(REJECT)
    assert.equal(first.allowed, true)
    assert.equal(first.attempt, 1)
    assert.deepEqual(first.diagnostic, { failedStage: 'oracle', reasonCode: 'victim_anchor_public_or_shared', nextValidAction: 'repair_then_retry' })
    const second = g.recordReject(REJECT)
    assert.ok(second.allowed && !second.tripped && second.cooldown)
    assert.equal(second.attempt, 2)
    assert.equal(second.allowed && second.strikesRemaining, 0)
    assert.equal(second.diagnostic.nextValidAction, 'pivot_to_new_evidence')
    for (let i = 3; i <= 26; i++) {
      const d = g.recordReject(REJECT)
      assert.equal(d.tripped, false, `attempt ${i} never halts the branch`)
      assert.ok(d.allowed && d.cooldown && d.attempt === 2)
    }
    assert.equal(trips.length, 1)
    assert.deepEqual(trips[0], {
      event: 'verdict_gate_cooldown', branchId: 'b1', haltCode: 'key_cooldown', opKey: 'GET /api/surveys/{id}',
      oracleClass: 'tenancy_canary', reasonCode: 'victim_anchor_public_or_shared', failedStage: 'oracle', evidenceEpoch: 0, attempt: 2,
      totalRejects: 2, maxIdenticalRejects: 2, maxTotalRejects: MAX_TOTAL_REJECTS_PER_BRANCH,
    })
    const s = g.stats()
    assert.equal(s.countedRejects, 2)
    assert.equal(s.suppressedRepeats, 24)
    assert.equal(s.trippedKeys, 1)
  })

  it('new evidence (a newer epoch) lifts the cooldown and refills the budget; stale epochs keep the current state', () => {
    const g = gate()
    assert.equal(g.recordReject({ ...REJECT, evidenceEpoch: 0 }).allowed, true)
    assert.ok(g.recordReject({ ...REJECT, evidenceEpoch: 0 }).cooldown)
    const repaired = g.recordReject({ ...REJECT, evidenceEpoch: 1 })
    assert.ok(repaired.allowed && !repaired.cooldown)
    assert.equal(repaired.attempt, 1, 'fresh identical-strike budget after new evidence')
    assert.equal(repaired.totalRejects, 1, 'the branch budget refills with new evidence')
    const identical = g.recordReject({ ...REJECT, evidenceEpoch: 1 })
    assert.ok(identical.allowed && identical.cooldown && identical.attempt === 2)
    const stale = g.recordReject({ ...REJECT, evidenceEpoch: Number.NaN })
    assert.ok(stale.allowed && stale.cooldown, 'non-finite epoch normalizes to 0 (not newer): the current cooldown holds')
  })

  it('treats concrete-ID / casing / query variants of one operation as the same key', () => {
    const g = gate()
    g.recordReject({ ...REJECT, opKey: 'get /api/Surveys/42?expand=1' })
    const d = g.recordReject({ ...REJECT, opKey: 'GET /api/surveys/7f3e2a10-1b2c-4d5e-8f90-a1b2c3d4e5f6', reasonCode: ' Victim_Anchor_Public_Or_Shared ' })
    assert.ok(d.allowed && d.cooldown)
    assert.equal(normalizeVerdictOpKey('get /api/Surveys/42?expand=1'), 'GET /api/surveys/{id}')
    assert.equal(normalizeVerdictOpKey('POST /graphql#UpdateSurvey'), 'POST /graphql#updatesurvey')
    assert.equal(normalizeVerdictOpKey('  '), 'unknown')
  })

  it('gives a different opKey, oracleClass, reasonCode, or branch its own independent 2-strike budget', () => {
    const g = gate()
    assert.ok(g.recordReject(REJECT).allowed)
    const variants = [
      { ...REJECT, opKey: 'GET /api/responses/{id}' },
      { ...REJECT, oracleClass: 'tenancy_secondary_fk' },
      { ...REJECT, reasonCode: 'victim_readback_missing' },
      { ...REJECT, branchId: 'b2' },
    ]
    for (const v of variants) {
      const d = g.recordReject(v)
      assert.ok(d.allowed && !d.cooldown)
      assert.equal(d.attempt, 1)
      assert.equal(d.allowed && d.strikesRemaining, 1)
    }
    assert.ok(g.recordReject(REJECT).cooldown)
    const fresh = g.recordReject({ ...REJECT, branchId: 'b2', opKey: 'GET /api/other' })
    assert.ok(fresh.allowed && !fresh.cooldown)
  })

  it('never counts world_not_ready escrow waits toward strikes or the branch total', () => {
    const trips: VerdictGateTripRecord[] = []
    const g = gate((r) => trips.push(r))
    for (let i = 0; i < 50; i++) {
      const d = g.recordReject({ ...REJECT, reasonCode: i % 2 ? 'world_not_ready' : 'WORLD_NOT_READY:seed_pending' })
      assert.ok(d.allowed && d.escrow && !d.cooldown)
      assert.equal(d.attempt, 0)
      assert.equal(d.diagnostic.nextValidAction, 'await_world_ready')
      assert.equal(d.totalRejects, 0)
    }
    assert.equal(trips.length, 0)
    assert.equal(g.recordReject(REJECT).attempt, 1, 'escrow left the real key untouched')
    assert.equal(g.stats().escrowWaits, 50)
    assert.equal(isZeroPenaltyEscrow('world_not_ready'), true)
    assert.equal(isZeroPenaltyEscrow('victim_anchor_public_or_shared'), false)
    assert.equal(isZeroPenaltyEscrow(undefined), false)
  })

  it('cools the whole branch at the total reject ceiling (distinct broken attempts) until new evidence, never halting it', () => {
    const trips: VerdictGateTripRecord[] = []
    const g = gate((r) => trips.push(r))
    let last
    for (let i = 1; i <= MAX_TOTAL_REJECTS_PER_BRANCH; i++) last = g.recordReject({ ...REJECT, opKey: `GET /api/op${'abcdefgh'[i]}` })
    assert.ok(last?.allowed && last.cooldown && !last.tripped)
    assert.equal(trips.length, 1)
    assert.equal(trips[0]?.haltCode, 'branch_reject_budget_cooldown')
    const unseen = g.recordReject({ ...REJECT, opKey: 'GET /api/never-seen' })
    assert.ok(unseen.allowed && unseen.cooldown, 'a spent branch budget cools every key in this epoch')
    assert.ok(g.recordReject({ ...REJECT, opKey: 'GET /api/never-seen', reasonCode: 'world_not_ready' }).allowed, 'escrow is never cooled')
    assert.ok(!g.recordReject({ ...REJECT, branchId: 'b2' }).cooldown, 'other branches are unaffected')
    const repaired = g.recordReject({ ...REJECT, opKey: 'GET /api/never-seen', evidenceEpoch: 1 })
    assert.ok(repaired.allowed && !repaired.cooldown && repaired.totalRejects === 1, 'new evidence lifts the branch cooldown')
    g.releaseBranch('b1')
    assert.equal(g.stats().branches, 1)
  })

  it('honors configurable strike ceilings, clamped to the hard ceiling', () => {
    const g = new VerdictGate({ env: EMPTY_ENV, overrides: { maxIdenticalRejects: 3 } })
    assert.ok(!g.recordReject(REJECT).cooldown)
    assert.ok(!g.recordReject(REJECT).cooldown)
    assert.ok(g.recordReject(REJECT).cooldown)
    const viaEnv = new VerdictGate({ env: { KOVO_MAX_IDENTICAL_REJECTS_PER_BRANCH: '999' } })
    assert.equal(viaEnv.budgets.maxIdenticalRejects, BRANCH_ECONOMY_HARD_CEILINGS.maxIdenticalRejects)
    assert.equal(gate().budgets.maxIdenticalRejects, MAX_IDENTICAL_REJECTS_PER_BRANCH)
  })
})

describe('branch-economy budgets', () => {
  it('resolveBranchMaxTurns is finite, >= 1, monotone, and hard-capped across workloads 1..10000', () => {
    let prev = 0
    for (let w = 1; w <= 10_000; w++) {
      const turns = resolveBranchMaxTurns({ workload: w, env: EMPTY_ENV })
      assert.ok(Number.isFinite(turns) && turns >= 1 && turns <= BRANCH_ECONOMY_HARD_CEILINGS.maxTurns, `workload ${w} -> ${turns}`)
      assert.ok(turns >= prev)
      prev = turns
    }
    for (const w of [Number.POSITIVE_INFINITY, Number.NaN, -5, 0]) assert.ok(Number.isFinite(resolveBranchMaxTurns({ workload: w, env: EMPTY_ENV })))
    const huge = resolveBranchMaxTurns({ workload: 5, env: EMPTY_ENV, overrides: { maxTurns: Number.POSITIVE_INFINITY } })
    assert.ok(Number.isFinite(huge))
    assert.equal(resolveBranchMaxTurns({ workload: 5, env: { KOVO_BRANCH_MAX_TURNS: '100000' } }), BRANCH_ECONOMY_HARD_CEILINGS.maxTurns)
  })

  it('resolves finite proof-compiler ceilings with run-workload-scaled proof mints', () => {
    const base = resolveBranchEconomyBudgets({ env: EMPTY_ENV })
    for (const v of Object.values(base)) assert.ok(Number.isFinite(v) && v >= 1)
    assert.equal(base.maxProofMints, MAX_PROOF_MINTS_PER_RUN)
    const big = resolveBranchEconomyBudgets({ env: EMPTY_ENV, runWorkload: 500 })
    assert.equal(big.maxProofMints, 2_000)
    assert.equal(resolveBranchEconomyBudgets({ env: EMPTY_ENV, runWorkload: 1e9 }).maxProofMints, BRANCH_ECONOMY_HARD_CEILINGS.maxProofMints)
  })
})

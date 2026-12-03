/**
 * Finding Ledger (T3) — one `node:test` case per declarative `mustFind` / `mustNotFind` row in `./ledger.ts`.
 *
 * Exercises the live engine / protocol / audit / SCA primitives end to end over hermetic loopback apps and temp repos
 * ($0 LLM, 127.0.0.1 only, `<10s`). Each of the five escaped v9 bug classes has a vulnerable row and a clean twin.
 * The Bug Museum canary (`scripts/check-test-signal.ts`) proves these rows actually fail when the guarded engine
 * behavior regresses.
 */
import assert from 'node:assert/strict'
import { before, describe, test } from 'node:test'
import { LEDGER_ROWS, runFindingLedger, type LedgerReport, type ScenarioId } from './scenarios/ledger.ts'

const SCENARIOS: readonly ScenarioId[] = ['graphql-multiplexed', 'monorepo-closure', 'orm-obligations', 'sca-subpath', 'trpc-next-action']
const MAX_LEDGER_MS = 10_000

describe('finding ledger: five escaped v9 bug classes, vulnerable + clean twins', () => {
  let report: LedgerReport

  before(async () => {
    report = await runFindingLedger()
  })

  test('ledger shape: every scenario has a vulnerable row and a clean-twin control; row ids are unique', () => {
    assert.equal(new Set(LEDGER_ROWS.map(r => r.id)).size, LEDGER_ROWS.length, 'duplicate ledger row id')
    for (const scenario of SCENARIOS) {
      const rows = LEDGER_ROWS.filter(r => r.scenario === scenario)
      assert.ok(rows.some(r => r.variant === 'vulnerable'), `${scenario}: missing vulnerable row`)
      assert.ok(rows.some(r => r.variant === 'clean' && r.mustNotFind.length > 0), `${scenario}: missing clean-twin mustNotFind control`)
    }
    for (const row of LEDGER_ROWS) assert.ok(row.mustFind.length > 0, `${row.id}: a row with no mustFind signal can never fail on lost recall`)
  })

  test('fixtures ran without primitive crashes and within the <10s budget', () => {
    assert.deepEqual(report.fixtureErrors, {})
    assert.ok(report.elapsedMs < MAX_LEDGER_MS, `ledger took ${report.elapsedMs}ms (budget ${MAX_LEDGER_MS}ms)`)
  })

  for (const row of LEDGER_ROWS) {
    test(`${row.scenario} / ${row.id} (${row.variant})`, () => {
      const res = report.rows.find(r => r.id === row.id)
      assert.ok(res, `row ${row.id} was not evaluated`)
      assert.deepEqual(res.missing, [], `${row.id}: mustFind signals missing; emitted: ${res.signals.join(', ')}`)
      assert.deepEqual(res.unexpected, [], `${row.id}: mustNotFind signals emitted (false positive / suppression)`)
    })
  }
})

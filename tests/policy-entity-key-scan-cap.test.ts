/**
 * Handler-header entity-key scan cap (`acceptsTargetInput` + `POLICY_ENTITY_KEY_SCAN_LINES`): a header whose parameter
 * group closes inside the window is classified normally; a header cut by the cap before its group closes fails closed
 * (no target input) and reports the truncation via `onScanCut`, never silently.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { POLICY_ENTITY_KEY_SCAN_LINES } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import { acceptsTargetInput } from '../src/server/discovery/audit/policy-decorator-spans.ts'

const scan = (lines: readonly string[]): { accepts: boolean; cuts: number } => {
  let cuts = 0
  const accepts = acceptsTargetInput(lines, 1, lines.length, () => (cuts += 1))
  return { accepts, cuts }
}

test('entity-key scan: a short header binds its entity key without a truncation signal', () => {
  assert.deepEqual(scan(['async updateTeam(teamId: string, body: unknown) {', '  return 1', '}']), {
    accepts: true,
    cuts: 0,
  })
})

test('entity-key scan: a long body after a closed header is not a truncation', () => {
  const body = Array.from({ length: POLICY_ENTITY_KEY_SCAN_LINES * 2 }, () => '  work()')
  assert.deepEqual(scan(['async rename(name: string) {', ...body, '}']), {
    accepts: false,
    cuts: 0,
  })
})

test('entity-key scan: a header cut by the cap before its group closes fails closed and reports the cut', () => {
  const params = Array.from(
    { length: POLICY_ENTITY_KEY_SCAN_LINES + 5 },
    (_, i) => `  p${i}: string,`,
  )
  const lines = ['async update(', ...params, '  teamId: string,', ') {', '}']
  assert.deepEqual(scan(lines), { accepts: false, cuts: 1 })
})

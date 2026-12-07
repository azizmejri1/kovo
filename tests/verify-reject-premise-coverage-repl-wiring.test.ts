/**
 * Live seam `premiseCoverage` resolution for REPL-cited `verify_finding` rejections (`settleVerifyFindingRejection`).
 *
 * `ExploreRpcServer` / sandbox-REPL sends land only in the host fact log, never in the seam's `recordedExchanges`; the
 * witness replay's kernel-judged probe (`out.probeExchangeId`) does. Settlement must resolve the terminal kernel-first
 * (`out.probeExchangeId`), then fall back to the cited id via `recordedExchanges` and the fact-log resolver, so Modes
 * A/B/C always classify `op_guarded | op_unguarded | op_unbound`, while preflight failures never compute coverage.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  factLogExchangeResolver,
  settleVerifyFindingRejection,
} from '../src/server/engine/verify-reject-leads.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { RecordedRequestExchange } from '../src/server/verify/compiler/trace-proof-compiler-types.ts'
import { buildPolicyOperationIndex } from '../src/server/verify/inline/role-premise-coverage.ts'
import type { PolicyRolePremiseInput } from '../src/server/verify/inline/role-premise-projection.ts'

const ORIGIN = 'https://app.example.test'
const HDRS = { 'content-type': 'application/json' }
const RBAC = 'intra_tenant_rbac_bfla'
/** A kernel-bindable target guard premise (privileged role named in the handler's own guard evidence). */
const adminPremise = (operationHint: string): PolicyRolePremiseInput => ({
  kind: 'whitebox_guard_premise',
  resource: 'ProjectsController',
  operationHint,
  requiredRoles: ['admin'],
  file: 'src/projects.controller.ts',
  line: 12,
  evidenceSummary: 'requireRole(admin)',
})
const INDEX = buildPolicyOperationIndex({
  rolePremises: [adminPremise('DELETE /api/projects/:id')],
  guardLevelLeads: [{ routeHint: 'GET /api/projects/:id/report', guardStrengthTier: 'authn_only' }],
})

/** REPL fact log holding the cited exchanges (setup, terminal, readback) that never reach `recordedExchanges`. */
function replFactLog(): HostFactLog {
  const log = new HostFactLog({})
  const send = (
    exchangeId: string,
    method: string,
    pathAndQuery: string,
    rawRequestBody: string | null = null,
  ) =>
    log.recordExchange({
      exchangeId,
      method,
      origin: ORIGIN,
      pathAndQuery,
      status: 200,
      requestHeaders: HDRS,
      rawRequestBody,
    })
  send('repl_setup', 'POST', '/api/projects', '{"name":"alpha"}')
  send('repl_unguarded', 'GET', '/api/projects/4021/report?format=csv')
  send('repl_guarded', 'DELETE', '/api/projects/4021')
  send('repl_unbound', 'GET', '/api/teams/77/members')
  send('repl_readback', 'GET', '/api/projects/4021')
  return log
}

const replayed = (
  exchangeId: string,
  method: string,
  pathAndQuery: string,
): RecordedRequestExchange => ({
  exchangeId,
  origin: ORIGIN,
  method,
  pathAndQuery,
  requestHeaders: HDRS,
  status: 200,
  timestampMs: 1,
})

function settle(opts: {
  readonly args?: Parameters<typeof settleVerifyFindingRejection>[2]
  readonly out?: Partial<Parameters<typeof settleVerifyFindingRejection>[3]>
  readonly cited: readonly string[]
  readonly recorded: readonly RecordedRequestExchange[]
  readonly resolve?: boolean
}) {
  const cells: Array<Record<string, unknown>> = []
  const taps: Array<Record<string, unknown>> = []
  const settled = settleVerifyFindingRejection(
    { report: c => void cells.push(c as unknown as Record<string, unknown>) },
    { observe: (o: object) => void taps.push(o as Record<string, unknown>) } as never,
    { oracle: RBAC, ...opts.args },
    {
      verified: false,
      mode: 'A',
      failureCode: 'missing_role_restriction_premise',
      rejectedBy: `kernel:${RBAC}`,
      ...opts.out,
    },
    opts.cited,
    opts.recorded,
    INDEX,
    opts.resolve === false ? undefined : factLogExchangeResolver(replFactLog()),
  )
  return { settled, cells, taps }
}

test('Mode A REPL-cited ids: the replayed kernel probe resolves premiseCoverage and an unguarded op settles final', () => {
  const recorded = [replayed('hx_probe', 'GET', '/api/projects/4021/report?format=csv')]
  // Without the fact-log resolver the cited REPL ids are invisible; the kernel probe alone still resolves.
  for (const resolve of [true, false]) {
    const { settled, cells, taps } = settle({
      out: { probeExchangeId: 'hx_probe' },
      cited: ['repl_setup', 'repl_unguarded'],
      recorded,
      resolve,
    })
    assert.deepEqual(
      [settled?.premiseCoverage, settled?.reason, settled?.rejectClass, settled?.operationKey],
      ['op_unguarded', 'premise_not_applicable', 'refuted', 'GET /api/projects/:id/report'],
    )
    assert.deepEqual([cells[0]?.status, cells[0]?.exchangeIds], ['no_issue_found', ['hx_probe']])
    assert.equal(taps[0]?.probeExchangeId, 'hx_probe')
  }
})

test('Mode A REPL-cited ids with no replayed probe: the fact-log fallback classifies guarded / unbound as premise gaps', () => {
  const guarded = settle({
    args: { terminalExchangeId: 'repl_guarded' },
    cited: ['repl_setup', 'repl_guarded'],
    recorded: [],
  })
  assert.deepEqual(
    [guarded.settled?.premiseCoverage, guarded.settled?.rejectClass, guarded.cells[0]?.status],
    ['op_guarded', 'premise_gap', 'needs_follow_up'],
  )
  assert.equal(guarded.settled?.operationKey, 'DELETE /api/projects/:id')
  const unbound = settle({ cited: ['repl_setup', 'repl_unbound'], recorded: [] })
  assert.deepEqual(
    [unbound.settled?.premiseCoverage, unbound.settled?.reason, unbound.cells[0]?.status],
    ['op_unbound', 'missing_role_restriction_premise', 'needs_follow_up'],
  )
  // Control: no resolver and no recorded terminal -> nothing to classify, never a refutation.
  const blind = settle({ cited: ['repl_setup', 'repl_unbound'], recorded: [], resolve: false })
  assert.equal(blind.settled?.premiseCoverage, undefined)
  assert.equal(blind.settled?.operationKey, null)
  assert.equal(blind.cells.length, 0)
})

test('misordered Mode A / Mode B / Mode C: the kernel-judged probe wins over the last cited id and the reproducer', () => {
  const recorded = [
    replayed('hx_probe', 'DELETE', '/api/projects/4021'),
    replayed('hx_readback', 'GET', '/api/projects/4021/report'),
  ]
  // Misordered cites ([setup, probe, readback], no terminalExchangeId): `.at(-1)` would classify the readback arm.
  const misordered = settle({
    out: { probeExchangeId: 'hx_probe' },
    cited: ['repl_setup', 'repl_guarded', 'repl_readback'],
    recorded,
  })
  assert.deepEqual(
    [misordered.settled?.premiseCoverage, misordered.settled?.operationKey],
    ['op_guarded', 'DELETE /api/projects/:id'],
  )
  // Mode B (`scriptRunId`): cited ids end on a readback recorded by the seam; the probe still wins.
  const modeB = settle({
    out: { mode: 'B', probeExchangeId: 'hx_probe' },
    cited: ['hx_readback'],
    recorded,
  })
  assert.equal(modeB.settled?.premiseCoverage, 'op_guarded')
  // Mode C (`reproducer`, no cited ids): the replayed probe resolves instead of the reproducer's last step.
  const modeC = settle({
    args: { reproducer: [{ origin: ORIGIN, method: 'GET', path: '/api/projects/4021/report' }] },
    out: { mode: 'C', probeExchangeId: 'hx_probe' },
    cited: [],
    recorded,
  })
  assert.deepEqual(
    [modeC.settled?.premiseCoverage, modeC.cells[0]?.route],
    ['op_guarded', 'DELETE /api/projects/4021'],
  )
})

test('preflight rejection on REPL-only ids: target and operationKey resolve, premiseCoverage stays undefined', () => {
  const { settled, cells } = settle({
    out: { failureCode: 'no_victim_setup', rejectedBy: 'witness_replay' },
    cited: ['repl_setup', 'repl_unguarded'],
    recorded: [],
  })
  assert.deepEqual(
    [settled?.premiseCoverage, settled?.reason, settled?.rejectClass, settled?.operationKey],
    [undefined, 'preflight_no_victim_setup', 'glue', 'GET /api/projects/:id/report'],
  )
  assert.deepEqual(
    [cells[0]?.status, cells[0]?.proofGapReason],
    ['needs_follow_up', 'glue:preflight_no_victim_setup'],
  )
})

test('fact-log resolver: request shape only; a null raw body is omitted and unknown ids resolve to undefined', () => {
  const resolve = factLogExchangeResolver(replFactLog())
  assert.deepEqual(resolve('repl_setup'), {
    exchangeId: 'repl_setup',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/projects',
    requestHeaders: HDRS,
    requestBody: '{"name":"alpha"}',
  })
  assert.equal('requestBody' in (resolve('repl_guarded') ?? {}), false)
  assert.equal(resolve('repl_missing'), undefined)
})

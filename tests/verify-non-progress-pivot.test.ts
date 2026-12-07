/**
 * Per-unit `verify_finding` non-progress budget: a swarm worker re-submitting the same rejected `(oracle, endpoint)`
 * with minor trace variations gets a pivot directive at `VERIFY_NON_PROGRESS_PIVOT_THRESHOLD` and is answered
 * unexecuted with `verify_non_progress_budget_exhausted` at `VERIFY_NON_PROGRESS_STOP_THRESHOLD`, with structured seam
 * telemetry; a different pair or a confirmation resets cleanly.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildAppKnowledgeIndex } from '../src/server/engine/app-knowledge-index.ts'
import {
  CONTINUATION_EXHAUSTED_PAIR,
  CONTINUATION_OUTCOME_RECORDED_EVENT,
  CONTINUATION_PAIR_SKIPPED_EVENT,
} from '../src/server/engine/scan-continuation-ledger.ts'
import { SwarmBlackboard } from '../src/server/engine/swarm-blackboard.ts'
import {
  createVerifyNonProgressTracker,
  UNIT_SCOPE_ENDPOINT,
  VERIFY_NON_PROGRESS_BUDGET_EXHAUSTED,
  VERIFY_NON_PROGRESS_CAPPED_EVENT,
  VERIFY_NON_PROGRESS_PIVOT_EVENT,
} from '../src/server/engine/swarm-verify-non-progress.ts'
import { runSwarmWorkerLoop, type SwarmWorkerAction } from '../src/server/engine/swarm-worker.ts'
import {
  VERIFY_NON_PROGRESS_PIVOT_THRESHOLD as PIVOT,
  VERIFY_NON_PROGRESS_STOP_THRESHOLD as STOP,
} from '../src/server/run-safety-budgets.ts'

const ORIGIN = 'http://app.test'

type Verdict = 'reject' | 'confirm'
interface SeamRow {
  readonly kind: string
  readonly detail: Readonly<Record<string, unknown>>
}

const rejectResult = (failureCode: string): string =>
  JSON.stringify({
    tool: 'verify_finding',
    verified: false,
    confirmed: false,
    failureCode,
    rejectedBy: 'kernel',
    nextHint: 'fix the trace shape',
  })
const confirmResult = (): string =>
  JSON.stringify({
    tool: 'verify_finding',
    verified: true,
    confirmed: true,
    findingId: 'f-1',
    oracleId: 'sqli_boolean',
  })

/** A Mode C reproducer whose terminal step varies only in query string + body (same operation shape). */
const reproducerCall = (
  i: number,
  path = '/api/search',
  oracle = 'sqli_boolean',
): SwarmWorkerAction => ({
  tool: 'verify_finding',
  oracle,
  reproducer: [
    {
      principalId: 'alice',
      origin: ORIGIN,
      method: 'POST',
      path: `${path}?variant=${i}`,
      body: `{"q":"term-${i}"}`,
    },
  ],
})
/** A Mode D script whose text differs every attempt (evades any identical-script loop detector). */
const scriptCall = (i: number): SwarmWorkerAction => ({
  tool: 'verify_finding',
  oracle: 'sqli_boolean',
  script: `export default async function (ctx) { /* attempt ${i} */ }`,
})

async function runWorker(
  calls: readonly SwarmWorkerAction[],
  verdictOf: (call: SwarmWorkerAction, n: number) => Verdict,
  blackboard = new SwarmBlackboard(),
) {
  const executed: SwarmWorkerAction[] = []
  const results: string[] = []
  const seams: SeamRow[] = []
  let verifyExecutions = 0
  const summary = await runSwarmWorkerLoop({
    spec: {
      workerId: 'hunter-1',
      role: 'hunter',
      brief: 'Probe search.',
      maxTurns: calls.length + 1,
    },
    driver: async req => ({
      actions:
        req.turn <= calls.length ? [calls[req.turn - 1]!] : [{ tool: 'complete', callId: 'done' }],
    }),
    executeTool: async (_id, action) => {
      executed.push(action)
      if (action.tool !== 'verify_finding') return JSON.stringify({ ok: true })
      verifyExecutions += 1
      return verdictOf(action, verifyExecutions) === 'confirm'
        ? confirmResult()
        : rejectResult(verifyExecutions % 2 ? 'claims_missing' : 'probe_unhealthy')
    },
    host: {
      blackboard,
      knowledge: buildAppKnowledgeIndex({ routes: [] }),
      routeCatalog: '',
      spawnWorker: () => ({ accepted: false, reason: 'test' }),
      isOriginQuarantined: () => false,
      turnBudgetExhausted: () => false,
      onSeamEvent: (kind, detail) => seams.push({ kind, detail }),
      onToolResult: (_tool, result) => results.push(result),
    },
    onTurn: () => {},
  })
  return {
    summary,
    executed,
    results: results.map(r => JSON.parse(r) as Record<string, unknown>),
    seams,
    verifyExecutions,
  }
}

const ofKind = (seams: readonly SeamRow[], kind: string): SeamRow[] =>
  seams.filter(s => s.kind === kind)

test('thresholds are registered, finite and ordered (pivot < stop)', () => {
  assert.ok(Number.isSafeInteger(PIVOT) && PIVOT >= 2)
  assert.ok(Number.isSafeInteger(STOP) && STOP > PIVOT)
})

test('same (oracle, endpoint) with varied reproducers: pivot at the pivot threshold, unexecuted guard at the stop threshold', async () => {
  const total = STOP + 2
  const run = await runWorker(
    Array.from({ length: total }, (_, i) => reproducerCall(i)),
    () => 'reject',
  )
  assert.equal(run.summary.stopReason, 'complete')
  assert.equal(run.verifyExecutions, STOP, 'calls past the stop threshold never reach the executor')
  for (let i = 0; i < PIVOT - 1; i += 1) {
    assert.equal(
      run.results[i]!.pivotRequired,
      undefined,
      `attempt ${i + 1} keeps its full retry chance`,
    )
    assert.equal(run.results[i]!.nextHint, 'fix the trace shape')
  }
  for (let i = PIVOT - 1; i < STOP; i += 1) {
    const r = run.results[i]!
    assert.equal(r.pivotRequired, true)
    assert.equal(r.verified, false, 'the kernel verdict is preserved')
    assert.match(String(r.nextHint), /^PIVOT REQUIRED/)
    assert.match(String(r.nextHint), /fix the trace shape/, 'the original reject hint is kept')
    const np = r.nonProgress as Record<string, unknown>
    assert.equal(np.consecutiveRejections, i + 1)
    assert.equal(np.endpoint, `${ORIGIN} POST /api/search`)
  }
  for (let i = STOP; i < total; i += 1) {
    const r = run.results[i]!
    assert.equal(r.failureCode, VERIFY_NON_PROGRESS_BUDGET_EXHAUSTED)
    assert.equal(r.verified, false)
    assert.equal(r.pivotRequired, true)
  }
  const pivots = ofKind(run.seams, VERIFY_NON_PROGRESS_PIVOT_EVENT)
  assert.equal(pivots.length, STOP - PIVOT + 1)
  assert.deepEqual(
    pivots.map(p => p.detail.consecutiveRejections),
    Array.from({ length: STOP - PIVOT + 1 }, (_, k) => PIVOT + k),
  )
  assert.equal(pivots[0]!.detail.workerId, 'hunter-1')
  assert.equal(pivots[0]!.detail.oracle, 'sqli_boolean')
  assert.equal(typeof pivots[0]!.detail.failureCode, 'string')
  const capped = ofKind(run.seams, VERIFY_NON_PROGRESS_CAPPED_EVENT)
  assert.deepEqual(
    capped.map(c => c.detail.shortCircuits),
    [1, 2],
  )
  assert.equal(capped[0]!.detail.consecutiveRejections, STOP)
  assert.equal(capped[0]!.detail.stopThreshold, STOP)
})

test('varied Mode D scripts with no recorded endpoint are budgeted at the unit scope', async () => {
  const run = await runWorker(
    Array.from({ length: STOP + 1 }, (_, i) => scriptCall(i)),
    () => 'reject',
  )
  assert.equal(run.verifyExecutions, STOP)
  const last = run.results[STOP]!
  assert.equal(last.failureCode, VERIFY_NON_PROGRESS_BUDGET_EXHAUSTED)
  assert.equal((last.nonProgress as Record<string, unknown>).endpoint, UNIT_SCOPE_ENDPOINT)
})

test('switching to a different endpoint (or oracle) after the cap executes normally with a fresh count', async () => {
  const calls = [
    ...Array.from({ length: STOP + 1 }, (_, i) => reproducerCall(i)),
    reproducerCall(100, '/api/orders'),
    reproducerCall(101, '/api/search', 'sqli_error'),
  ]
  const run = await runWorker(calls, () => 'reject')
  assert.equal(run.verifyExecutions, STOP + 2, 'both new pairs reach the executor')
  assert.equal(run.results[STOP]!.failureCode, VERIFY_NON_PROGRESS_BUDGET_EXHAUSTED)
  for (const r of run.results.slice(STOP + 1)) {
    assert.notEqual(r.failureCode, VERIFY_NON_PROGRESS_BUDGET_EXHAUSTED)
    assert.equal(r.pivotRequired, undefined)
  }
})

test('a confirmation resets the pair; retries within the threshold are never annotated or blocked', async () => {
  const before = PIVOT - 1
  const calls = Array.from({ length: before * 2 + 1 }, (_, i) => reproducerCall(i))
  const run = await runWorker(calls, (_c, n) => (n === before + 1 ? 'confirm' : 'reject'))
  assert.equal(run.verifyExecutions, calls.length)
  assert.equal(run.results[before]!.verified, true)
  for (const r of run.results) assert.equal(r.pivotRequired, undefined)
  assert.equal(ofKind(run.seams, VERIFY_NON_PROGRESS_PIVOT_EVENT).length, 0)
  assert.equal(ofKind(run.seams, VERIFY_NON_PROGRESS_CAPPED_EVENT).length, 0)
})

test('Mode A citations resolve to the cited exchange endpoint; ids from different query variants share one pair', () => {
  const seams: SeamRow[] = []
  const tracker = createVerifyNonProgressTracker((kind, detail) => seams.push({ kind, detail }), {
    pivot: 2,
    stop: 3,
  })
  for (let i = 0; i < 4; i += 1) {
    const send = {
      tool: 'http_send',
      origin: ORIGIN,
      method: 'GET',
      path: `/api/items/${i + 10}?q=${i}`,
    }
    tracker.observe(send, JSON.stringify({ wireSent: true, exchangeId: `gx-${i}` }))
  }
  const cite = (id: string) => ({
    tool: 'verify_finding',
    oracle: 'sqli_boolean',
    exchangeIds: [id],
  })
  assert.equal(tracker.precheck(cite('gx-0')), null)
  tracker.observe(cite('gx-0'), rejectResult('claims_missing'))
  tracker.observe(cite('gx-1'), rejectResult('claims_missing'))
  tracker.observe(cite('gx-2'), rejectResult('claims_missing'))
  const blocked = tracker.precheck(cite('gx-3'))
  assert.ok(blocked !== null)
  const parsed = JSON.parse(blocked) as Record<string, unknown>
  assert.equal(parsed.failureCode, VERIFY_NON_PROGRESS_BUDGET_EXHAUSTED)
  assert.equal(
    (parsed.nonProgress as Record<string, unknown>).endpoint,
    `${ORIGIN} GET /api/items/:id`,
  )
  // Tool errors (non-verdict results) never count toward the budget.
  const other = { tool: 'verify_finding', oracle: 'ssti', exchangeIds: ['gx-0'] }
  for (let i = 0; i < 5; i += 1)
    tracker.observe(other, JSON.stringify({ ok: false, error: 'TOOL_FAILED' }))
  assert.equal(tracker.precheck(other), null)
  assert.ok(seams.some(s => s.kind === VERIFY_NON_PROGRESS_CAPPED_EVENT))
})

test('a pair exhausted by one worker is answered unexecuted for every later worker of the same run', async () => {
  const blackboard = new SwarmBlackboard()
  const first = await runWorker(
    Array.from({ length: STOP }, (_, i) => reproducerCall(i)),
    () => 'reject',
    blackboard,
  )
  assert.equal(first.verifyExecutions, STOP)
  const recorded = ofKind(first.seams, CONTINUATION_OUTCOME_RECORDED_EVENT)
  assert.equal(recorded.length, STOP)
  assert.equal(recorded[STOP - 1]!.detail.outcome, 'exhausted_structural')
  assert.equal(recorded[STOP - 1]!.detail.operationKey, `${ORIGIN} POST /api/search`)
  assert.equal(recorded[STOP - 1]!.detail.stored, true)
  assert.equal(recorded[STOP - 1]!.detail.upgraded, true)
  for (const r of recorded.slice(0, STOP - 1)) assert.equal(r.detail.outcome, 'transient_retryable')

  const later = await runWorker(
    [reproducerCall(200), reproducerCall(201, '/api/orders')],
    () => 'reject',
    blackboard,
  )
  assert.equal(later.verifyExecutions, 1, 'only the fresh pair reaches the executor')
  assert.equal(later.results[0]!.failureCode, CONTINUATION_EXHAUSTED_PAIR)
  assert.equal(later.results[0]!.verified, false)
  assert.notEqual(later.results[1]!.failureCode, CONTINUATION_EXHAUSTED_PAIR)
  const skipped = ofKind(later.seams, CONTINUATION_PAIR_SKIPPED_EVENT)
  assert.deepEqual(
    skipped.map(s => [s.detail.operationKey, s.detail.oracle]),
    [[`${ORIGIN} POST /api/search`, 'sqli_boolean']],
  )

  const otherRun = await runWorker([reproducerCall(300)], () => 'reject')
  assert.equal(otherRun.verifyExecutions, 1, 'a different run never inherits the exhausted pair')
})

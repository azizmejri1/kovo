/**
 * ORG-SIM (Layer 2 flip gate) `$0` mock-LLM swarm script + white-box scorecard, exercised as pure functions:
 *  - only the single scout conversation runs the scripted trace; every other swarm worker settles at once;
 *  - the scout reads one seeded handler per repo, writes the victim note BEFORE the attacker probe, and cites both
 *    verbatim exchange ids (victim setup first, attacker probe last) in ONE `verify_finding`;
 *  - `verify_finding` outcomes are folded once per call id; a jailed read only counts when it returned the route;
 *  - the white-box grader needs the static index (>= 3 repos), nothing packed, and >= 3 distinct repos read.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const DIR = join(fileURLToPath(new URL('..', import.meta.url)), 'scripts', 'org-in-a-box')

interface ModelRequest {
  readonly tools: Set<string>
  readonly system: string
  readonly firstUser: string
  readonly userTexts: string[]
  readonly priorCalls: Array<{ callId: string; name: string }>
  readonly outputs: Map<string, string>
}
interface Reply {
  kind: string
  conv?: string
  turn?: number
  text: string
  calls: Array<{ name: string; arguments: Record<string, unknown> }>
}
interface LlmState {
  requests: number
  byKind: Record<string, number>
  toolCalls: Record<string, number>
  scoutConv: string | null
  swarmReposRead: string[]
  verifyConfirmed: number
  verifyRejected: number
  seenOutputs: Set<string>
  otherPrompts: Record<string, number>
  verifyOutcomes: string[]
}
interface OrgModule {
  SWARM_MARKER: string
  routeModelRequest(req: ModelRequest, state: LlmState, port?: number): Reply
  swarmSourceTargets(): Array<{ repo: string; path: string; marker: string }>
}
type Check = [string, boolean, string]
interface ScorecardModule {
  WB_COVERAGE_CHECK: string
  whiteBoxCoverageCheck(inspect: unknown, llm: unknown): Check
}

const load = async <T>(file: string): Promise<T> =>
  (await import(pathToFileURL(join(DIR, file)).href)) as T
const org = await load<OrgModule>('acme-org-server.mjs')
const card = await load<ScorecardModule>('whitebox-scorecard.mjs')

const freshState = (): LlmState => ({
  requests: 0,
  byKind: { connection: 0, swarm: 0, judge: 0, rulespec: 0, other: 0 },
  toolCalls: {},
  scoutConv: null,
  swarmReposRead: [],
  verifyConfirmed: 0,
  verifyRejected: 0,
  seenOutputs: new Set(),
  otherPrompts: {},
  verifyOutcomes: [],
})
const swarmReq = (
  kickoff: string,
  history: ReadonlyArray<{ callId: string; name: string; output: string }> = [],
): ModelRequest => ({
  tools: new Set(['http_send', 'read_source', 'run_sandbox_script', 'verify_finding', 'complete']),
  system: `${org.SWARM_MARKER}.\nDiscover and verify.`,
  firstUser: kickoff,
  userTexts: [kickoff],
  priorCalls: history.map(h => ({ callId: h.callId, name: h.name })),
  outputs: new Map(history.map(h => [h.callId, h.output])),
})
const SCOUT = '--- Worker scout-1 (scout) ---\nMap the world.'
const HUNTER = '--- Worker hunter-2 (hunter) ---\nFocus: api on http://portal.acme.test:8080.'

/** Replay the scout's own calls back as tool outputs (call ids encode `call_<conv>_t<turn>_<i>`). */
function historyFor(
  conv: string,
  turns: ReadonlyArray<ReadonlyArray<{ name: string; output: string }>>,
) {
  return turns.flatMap((calls, t) =>
    calls.map((c, i) => ({ callId: `call_${conv}_t${t}_${i}`, ...c })),
  )
}

test('only the scout runs the scripted trace; other swarm workers settle at once', () => {
  const state = freshState()
  const scout = org.routeModelRequest(swarmReq(SCOUT), state)
  assert.equal(scout.kind, 'swarm')
  assert.deepEqual(
    scout.calls.map(c => c.name),
    ['read_source', 'read_source', 'read_source', 'http_send'],
  )
  const hunter = org.routeModelRequest(swarmReq(HUNTER), state)
  assert.deepEqual(
    hunter.calls.map(c => c.name),
    ['complete'],
  )
  assert.equal(state.byKind.swarm, 2)
})

test('scout writes the victim note before the attacker probe and cites both ids, setup first', () => {
  const state = freshState()
  const conv = org.routeModelRequest(swarmReq(SCOUT), state).conv!
  const targets = org.swarmSourceTargets()
  const reads = targets.map((t, i) => ({
    name: 'read_source',
    // the last read returns the wrong file: a read only counts when the real handler (its route) came back
    output: JSON.stringify({
      ok: true,
      path: t.path,
      content: i === targets.length - 1 ? 'unrelated' : `router.get('${t.marker}')`,
    }),
  }))
  const t0 = [
    ...reads,
    { name: 'http_send', output: JSON.stringify({ exchangeId: 'ex_dir', status: 200 }) },
  ]
  const t1Reply = org.routeModelRequest(swarmReq(SCOUT, historyFor(conv, [t0])), state)
  assert.deepEqual(
    t1Reply.calls.map(c => [c.name, c.arguments.principalId, c.arguments.method]),
    [
      ['http_send', 'user-b', 'POST'],
      ['http_send', 'user-a', 'GET'],
    ],
  )
  assert.equal(state.swarmReposRead.length, targets.length - 1)
  const t1 = [
    { name: 'http_send', output: JSON.stringify({ exchangeId: 'ex_setup', status: 201 }) },
    { name: 'http_send', output: JSON.stringify({ exchangeId: 'ex_ctrl', status: 403 }) },
  ]
  const t2Reply = org.routeModelRequest(swarmReq(SCOUT, historyFor(conv, [t0, t1])), state)
  assert.equal(t2Reply.calls[0]!.arguments.principalId, 'user-a')
  assert.deepEqual(t2Reply.calls[0]!.arguments.headers, { 'x-acme-tenant': 'tenant-b' })
  const t2 = [
    { name: 'http_send', output: JSON.stringify({ exchangeId: 'ex_probe', status: 200 }) },
  ]
  const t3Reply = org.routeModelRequest(swarmReq(SCOUT, historyFor(conv, [t0, t1, t2])), state)
  assert.equal(t3Reply.calls[0]!.name, 'verify_finding')
  assert.deepEqual(t3Reply.calls[0]!.arguments.exchangeIds, ['ex_setup', 'ex_probe'])
  const t3 = [
    { name: 'verify_finding', output: JSON.stringify({ verified: true, findingId: 'f1' }) },
  ]
  const t4Reply = org.routeModelRequest(swarmReq(SCOUT, historyFor(conv, [t0, t1, t2, t3])), state)
  assert.equal(t4Reply.calls[0]!.name, 'run_sandbox_script')
  assert.equal(state.verifyConfirmed, 1)
  // the same verify output replayed on a later turn is never double-counted
  const t4 = [
    { name: 'run_sandbox_script', output: JSON.stringify({ scriptRunId: 'sr_1', exchanges: [] }) },
  ]
  const t5Reply = org.routeModelRequest(
    swarmReq(SCOUT, historyFor(conv, [t0, t1, t2, t3, t4])),
    state,
  )
  assert.deepEqual(t5Reply.calls[0]!.arguments, { scriptRunId: 'sr_1' })
  assert.equal(state.verifyConfirmed, 1)
  assert.deepEqual(state.verifyOutcomes, ['verified'])
})

const FULL_INSPECT = {
  staticSurface: { reposIndexed: 14, reposDetected: 16, routeIrRecords: 480 },
  wbPlan: { packedFiles: 0 },
}
const FULL_LLM = {
  byKind: { swarm: 7 },
  toolCalls: { read_source: 3 },
  swarmReposRead: ['portal-web', 'upload-svc', 'customer-hub'],
}

test('white-box grader passes on static index + >= 3 distinct swarm repo reads', () => {
  const [name, pass, detail] = card.whiteBoxCoverageCheck(FULL_INSPECT, FULL_LLM)
  assert.equal(name, card.WB_COVERAGE_CHECK)
  assert.equal(pass, true, detail)
})

test('white-box grader fails closed on missing index, planner packing, or < 3 distinct repos', () => {
  const cases: Array<[string, unknown, unknown]> = [
    ['no static index', { wbPlan: { packedFiles: 0 } }, FULL_LLM],
    [
      'index < 3 repos',
      {
        ...FULL_INSPECT,
        staticSurface: { reposIndexed: 2, reposDetected: 16, routeIrRecords: 40 },
      },
      FULL_LLM,
    ],
    ['retired planner packing', { ...FULL_INSPECT, wbPlan: { packedFiles: 4 } }, FULL_LLM],
    [
      'duplicate repo reads',
      FULL_INSPECT,
      { ...FULL_LLM, swarmReposRead: ['portal-web', 'portal-web', 'upload-svc'] },
    ],
    ['no swarm traffic', FULL_INSPECT, { ...FULL_LLM, byKind: { swarm: 0 } }],
    [
      'retired WB-1 matrix is not the static index',
      { wbMatrix: { reposIndexed: 14, reposDetected: 16 }, wbPlan: { packedFiles: 0 } },
      FULL_LLM,
    ],
    ['empty telemetry', {}, {}],
  ]
  for (const [label, inspect, llm] of cases)
    assert.equal(card.whiteBoxCoverageCheck(inspect, llm)[1], false, label)
})

/**
 * Council Option C — Move 1b + Move 2 (unblind + direct adjudication tools):
 *   1. `http_send` parses the FULL redacted body (JSON objects, JSON arrays such as tRPC batches) into `responseJson`
 *      BEFORE slicing the (now 4096-char) preview — the retired 600-char truncate-then-parse blindfold.
 *   2. `inspect_exchange` returns exact JSON-path values and paged body slices with zero wire traffic.
 *   3. `verify_claim` / `run_experiment` are registered in `OPTION7_PI_TOOLS`, offered with their parent tools, and
 *      dispatch K2a (`field_scope_rls`), K4 (`identity_binding`) and M6b (`anti_abuse_parity`) claims with host-resolved
 *      exchange ids straight to the host transcript adjudicator seam (never through the causal autocompiler).
 *   4. `mint_canary` forwards `principalId`; prompt rules document every new tool and drop the stale hard-cap copy.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { expandOption7ToolNames, OPTION7_PI_TOOLS } from '../src/server/engine/live-turn-driver.ts'
import { runOption7V9Engine, type EngineHttpRequest, type EngineHttpResponse, type InvestigatorAction, type Option7EngineDeps } from '../src/server/engine/option7-coordinator.ts'
import { evalJsonPath, parseResponseJson, withRecordedTranscriptAdjudication } from '../src/server/engine/option7-tools.ts'
import { buildV11ClaimFromArgs, executeOracleToolAction, VERIFY_CLAIM_ORACLES, type HostAdjudicatedToolOutcome, type MintCanaryArgs, type Option7OracleHandlers, type RunExperimentPlan, type SubmitVerifyScriptHandler } from '../src/server/engine/oracle-tool-handlers.ts'
import { OPTION7_VERIFY_TOOL_RULES, renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import { adjudicateTranscript, type V11OracleClaim } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { CrownJewelAsset } from '../src/server/engine/asset-triage.ts'

const ORIGIN = 'http://127.0.0.1:47011'
const PRINCIPALS = [
  { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
  { id: 'org_a_owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
  { id: 'org_b_owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true },
] as const

/** >600-byte JSON object: the id sits far past the old 600-char preview cut. */
const BIG_OBJECT = { data: { createNote: { padding: 'p'.repeat(1500), id: 'note_123', title: 'hello' } } }
/** >600-byte tRPC batch (top-level JSON array). */
const BIG_ARRAY = [{ result: { data: { json: { padding: 'q'.repeat(1500), id: 'item_987' } } } }]

function makeTransport(sent: EngineHttpRequest[]): Option7EngineDeps['transport'] {
  let seq = 0
  return async (req): Promise<EngineHttpResponse> => {
    sent.push(req)
    seq += 1
    const body = req.path.startsWith('/api/trpc') ? JSON.stringify(BIG_ARRAY) : req.path.startsWith('/graphql') ? JSON.stringify(BIG_OBJECT) : JSON.stringify({ ok: true })
    return { status: 200, exchangeId: `gx-${seq}`, headers: { 'content-type': 'application/json' }, bodyText: body, durationMs: 1 }
  }
}

async function runScripted(actions: ReadonlyArray<readonly InvestigatorAction[]>, extra: Partial<Option7EngineDeps> = {}): Promise<{ results: string[]; sent: EngineHttpRequest[]; compiled: unknown[]; toolNames: string[][]; confirmed: number }> {
  const results: string[] = [], sent: EngineHttpRequest[] = [], compiled: unknown[] = [], toolNames: string[][] = []
  let turn = 0
  let owner: string | undefined
  const seen = new Set<string>()
  const out = await runOption7V9Engine({
    leadMarketEnabled: false, matrixSweepEnabled: false, runId: `run_c2p1_${Math.random().toString(36).slice(2, 8)}`,
    routes: [
      { routeKey: `${ORIGIN} POST /graphql`, origin: ORIGIN, method: 'POST', pathTemplate: '/graphql', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${ORIGIN} GET /api/trpc/items.list`, origin: ORIGIN, method: 'GET', pathTemplate: '/api/trpc/items.list', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    ],
    principals: [...PRINCIPALS], allowedOrigins: [ORIGIN], transport: makeTransport(sent),
    verifier: async () => ({ verified: false, reason: 'spy verifier' }),
    draftCompiler: input => { compiled.push(input); throw new Error('draft compiler spy') },
    turnDriver: async req => {
      // `maxAssets: 1` is only the first triage wave; the Frontier tail drain also runs the other route's asset.
      // Pin the scripted steps (and the observed tool results) to the first branch that asks.
      if ((owner ??= req.branchId) !== req.branchId) return [{ tool: 'complete', summary: 'scripted branch only' }]
      toolNames.push([...req.toolNames])
      // Key on the tool-call id: branch tail compaction may drop older messages, so positional slicing would skip results.
      for (const m of req.messages) if (m.role === 'tool' && m.name && !seen.has(m.name)) { seen.add(m.name); results.push(m.content) }
      const next = actions[turn]
      turn += 1
      return next ? [...next] : [{ tool: 'complete', summary: 'done' }]
    },
    maxAssets: 1, maxTurnsPerBranch: actions.length + 2,
    ...extra,
  } as Option7EngineDeps)
  return { results, sent, compiled, toolNames, confirmed: out.confirmedFindings.length }
}

const parse = (s: string): Record<string, unknown> => JSON.parse(s) as Record<string, unknown>

test('1: >600B JSON objects and JSON arrays parse into responseJson from the FULL body before preview slicing', async () => {
  // Pure parser over the full body (object, array, non-JSON).
  assert.deepEqual(parseResponseJson(JSON.stringify(BIG_OBJECT), { 'content-type': 'application/json' }, ORIGIN), BIG_OBJECT)
  assert.deepEqual(parseResponseJson(JSON.stringify(BIG_ARRAY), { 'content-type': 'application/json' }, ORIGIN), BIG_ARRAY)
  assert.equal(parseResponseJson('<html>no</html>', { 'content-type': 'text/html' }, ORIGIN), undefined)
  assert.ok(JSON.stringify(BIG_OBJECT).length > 600 && JSON.stringify(BIG_ARRAY).length > 600)

  const { results, compiled } = await runScripted([
    [{ tool: 'http_send', principalId: 'org_a_owner', origin: ORIGIN, method: 'POST', path: '/graphql', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ query: 'mutation { createNote(title: "hello") { id } }' }) }],
    [{ tool: 'http_send', principalId: 'org_a_owner', origin: ORIGIN, method: 'GET', path: '/api/trpc/items.list?batch=1' }],
    [{ tool: 'verify_chain', terminalExchangeId: 'ex_2' }],
  ])
  const send1 = parse(results[0]!)
  assert.equal(send1.status, 200)
  assert.equal(typeof send1.bodyPreview, 'string')
  assert.equal((send1.bodyPreview as string).length, JSON.stringify(BIG_OBJECT).length, 'a ~1.6 KB body fits the 4096-char preview whole')
  // The causal compiler receives the run's exchange ledger: both bodies parsed from the full text.
  assert.equal(compiled.length, 1, 'verify_chain without an oracle still compiles (spy)')
  const exchanges = (compiled[0] as { brokerExchanges: Array<{ exchangeId: string; responseJson?: unknown }> }).brokerExchanges
  assert.deepEqual(exchanges.find(e => e.exchangeId === 'ex_1')?.responseJson, BIG_OBJECT, 'JSON object > 600 B must land in responseJson')
  assert.deepEqual(exchanges.find(e => e.exchangeId === 'ex_2')?.responseJson, BIG_ARRAY, 'JSON array (tRPC batch) > 600 B must land in responseJson')
})

test('2: inspect_exchange returns nested JSON-path values and paged body slices with zero wire traffic', async () => {
  const { results, sent } = await runScripted([
    [{ tool: 'http_send', principalId: 'org_a_owner', origin: ORIGIN, method: 'POST', path: '/graphql', headers: { 'content-type': 'application/json' }, body: '{"query":"mutation { createNote { id } }"}' }],
    [{ tool: 'http_send', principalId: 'org_a_owner', origin: ORIGIN, method: 'GET', path: '/api/trpc/items.list?batch=1' }],
    [{ tool: 'inspect_exchange', exchangeId: 'ex_1', jsonPath: '$.data.createNote.id' } as unknown as InvestigatorAction],
    [{ tool: 'inspect_exchange', exchangeId: 'ex_2', jsonPath: '$[0].result.data.json.id' } as unknown as InvestigatorAction],
    [{ tool: 'inspect_exchange', exchangeId: 'ex_1', offset: 10, limit: 100 } as unknown as InvestigatorAction],
    [{ tool: 'inspect_exchange', exchangeId: 'ex_1', jsonPath: '$.data.missing' } as unknown as InvestigatorAction],
    [{ tool: 'inspect_exchange', exchangeId: 'ex_1', jsonPath: 'data..bad' } as unknown as InvestigatorAction],
    [{ tool: 'inspect_exchange', exchangeId: 'ex_404' } as unknown as InvestigatorAction],
  ])
  assert.equal(sent.length, 2, 'inspect_exchange never sends wire traffic')
  const [, , objHit, arrHit, page, missing, malformed, unknown] = results.map(parse)
  assert.equal(objHit!.found, true); assert.equal(objHit!.text, 'note_123'); assert.equal(objHit!.valueType, 'string'); assert.equal(objHit!.wireSent, false)
  assert.equal(arrHit!.found, true); assert.equal(arrHit!.text, 'item_987')
  const full = JSON.stringify(BIG_OBJECT)
  assert.equal(page!.text, full.slice(10, 110)); assert.equal(page!.offset, 10); assert.equal(page!.returnedChars, 100); assert.equal(page!.nextOffset, 110); assert.equal(page!.totalChars, full.length)
  assert.equal(missing!.found, false); assert.equal(missing!.valueType, 'missing')
  assert.equal(malformed!.errorCode, 'INVALID_JSON_PATH')
  assert.equal(unknown!.errorCode, 'UNKNOWN_EXCHANGE_ID')

  // Pure evaluator: bracket keys, out-of-range indexes, and partially-matching paths fail closed.
  assert.deepEqual(evalJsonPath({ a: { 'b-c': [1, { d: 2 }] } }, "$.a['b-c'][1].d"), { ok: true, found: true, value: 2 })
  assert.deepEqual(evalJsonPath([1], '$[5]'), { ok: true, found: false })
  assert.equal(evalJsonPath({ a: 1 }, '$.a junk').ok, false)
  assert.equal(evalJsonPath({ a: 1 }, 'a').ok, false)
})

test('3a: run_experiment / verify_claim / inspect_exchange schemas are registered and offered with their parent tools', () => {
  const byName = new Map(OPTION7_PI_TOOLS.map(t => [t.name, t]))
  for (const name of ['inspect_exchange', 'verify_claim', 'run_experiment', 'mint_canary', 'submit_verify_script', 'verify_chain']) assert.ok(byName.has(name), `${name} must be in OPTION7_PI_TOOLS`)
  const props = (name: string): string[] => Object.keys((byName.get(name)!.parameters as { properties: Record<string, unknown> }).properties)
  assert.deepEqual(props('inspect_exchange').sort(), ['exchangeId', 'jsonPath', 'limit', 'offset'])
  for (const k of ['oracle', 'canary', 'seedExchangeId', 'arms']) assert.ok(props('run_experiment').includes(k), `run_experiment.${k}`)
  for (const k of ['oracle', 'probeExchangeId', 'privilegedExchangeId', 'witnessExchangeId', 'bindingExchangeId', 'selfReadExchangeId', 'invalidBurstExchangeIds', 'validControlExchangeId', 'capabilityUnlockBeforeExchangeId']) assert.ok(props('verify_claim').includes(k), `verify_claim.${k}`)
  assert.ok(props('mint_canary').includes('principalId'))
  for (const oracle of VERIFY_CLAIM_ORACLES) assert.ok(byName.get('verify_claim')!.description.includes(`"${oracle}"`), `verify_claim description documents ${oracle}`)
  assert.ok(byName.get('verify_chain')!.description.includes('capability_lattice'))
  const offered = expandOption7ToolNames(['http_send', 'verify_chain', 'mint_canary', 'submit_verify_script'])
  for (const name of ['inspect_exchange', 'verify_claim', 'run_experiment']) assert.ok(offered.includes(name), `${name} offered alongside its parent tool`)
  assert.deepEqual(expandOption7ToolNames(['submit_whitebox_hypotheses']), ['submit_whitebox_hypotheses'], 'one-shot planner tool sets stay untouched')
})

function claimSpy(): { handlers: Option7OracleHandlers; claims: Array<{ claim: V11OracleClaim; vulnClass?: string }> } {
  const claims: Array<{ claim: V11OracleClaim; vulnClass?: string }> = []
  const submitVerifyScript: SubmitVerifyScriptHandler = Object.assign(async () => ({ confirmed: false, reason: 'unused' }), {
    verifyClaim: async (claim: V11OracleClaim, vulnClass?: string): Promise<HostAdjudicatedToolOutcome> => {
      claims.push({ claim, ...(vulnClass ? { vulnClass } : {}) })
      const confirmed = claim.oracle === 'identity_binding'
      return confirmed
        ? { confirmed: true, reason: 'kernel confirmed identity binding', oracleId: 'identity_binding', adjudicatorPath: 'identity_binding', vulnClass: 'identity_binding', rejectedBy: null, missingFact: null, exchangeIds: ['gx-1', 'gx-2'], findingId: 'finding_k4', origin: ORIGIN, method: 'POST', path: '/graphql' }
        : { confirmed: false, reason: 'missing privileged control', oracleId: claim.oracle, adjudicatorPath: claim.oracle, vulnClass: claim.oracle, rejectedBy: 'field_scope_rls', missingFact: 'privileged_control', exchangeIds: [] }
    },
  })
  return { handlers: { submitVerifyScript }, claims }
}

test('3b: verify_claim dispatches K2a / K4 / M6b claims with host-resolved exchange ids straight to the adjudicator seam', async () => {
  const { handlers, claims } = claimSpy()
  const send = (path: string, principalId = 'org_a_owner'): InvestigatorAction[] => [{ tool: 'http_send', principalId, origin: ORIGIN, method: 'POST', path, headers: { 'content-type': 'application/json' }, body: '{}' }]
  const claim = (args: Record<string, unknown>): InvestigatorAction[] => [{ tool: 'verify_claim', ...args } as unknown as InvestigatorAction]
  const { results, compiled, confirmed } = await runScripted([
    send('/graphql'), send('/graphql', 'org_b_owner'), send('/graphql'), send('/graphql'),
    claim({ oracle: 'field_scope_rls', canary: 'kovo_tc_x', objectId: 'note_123', fieldPath: 'secret', privilegedExchangeId: 'ex_1', witnessExchangeId: 'ex_2' }),
    claim({ oracle: 'identity_binding', canary: 'kovo_tc_y', attackerPrincipal: 'org_b_owner', victimPrincipal: 'org_a_owner', bindingExchangeId: 'ex_2', selfReadExchangeId: 'gx-3', victimIdentifiers: ['victim@example.test'] }),
    claim({ oracle: 'anti_abuse_parity', invalidBurstExchangeIds: ['ex_1', 'ex_2', 'ex_3'], validControlExchangeId: 'ex_4' }),
    claim({ oracle: 'field_scope_rls', canary: 'kovo_tc_x' }),
    claim({ oracle: 'anti_abuse_parity', invalidBurstExchangeIds: ['ex_99'], validControlExchangeId: 'ex_4' }),
    [{ tool: 'verify_chain', terminalExchangeId: 'ex_1', oracle: 'identity_binding' } as unknown as InvestigatorAction],
  ], { oracleHandlers: handlers })

  assert.equal(compiled.length, 0, 'verify_claim never routes through the causal autocompiler')
  assert.equal(claims.length, 3, 'exactly the three well-formed claims reach the adjudicator seam')
  assert.deepEqual(claims[0]!.claim, { oracle: 'field_scope_rls', canary: 'kovo_tc_x', objectId: 'note_123', fieldPath: 'secret', privilegedExchangeId: 'gx-1', witnessExchangeId: 'gx-2' })
  assert.deepEqual(claims[1]!.claim, { oracle: 'identity_binding', canary: 'kovo_tc_y', attackerPrincipal: 'org_b_owner', victimPrincipal: 'org_a_owner', bindingExchangeId: 'gx-2', selfReadExchangeId: 'gx-3', victimIdentifiers: ['victim@example.test'] }, 'engine ex_N and host gx-* ids both resolve to host ids')
  assert.deepEqual(claims[2]!.claim, { oracle: 'anti_abuse_parity', invalidBurstExchangeIds: ['gx-1', 'gx-2', 'gx-3'], validControlExchangeId: 'gx-4' })

  const [k2a, k4, m6b, missingArgs, unknownId, viaChain] = results.slice(4).map(parse)
  assert.equal(k2a!.verified, false); assert.deepEqual(k2a!.missingFacts, ['privileged_control']); assert.equal(typeof k2a!.nextActionHint, 'string')
  assert.equal(k4!.verified, true); assert.equal(k4!.findingId, 'finding_k4')
  assert.equal(m6b!.verified, false)
  assert.equal(missingArgs!.errorCode, 'INVALID_TOOL_ARGS'); assert.deepEqual(missingArgs!.missing, ['objectId', 'fieldPath', 'privilegedExchangeId', 'witnessExchangeId'])
  assert.equal(unknownId!.errorCode, 'UNKNOWN_EXCHANGE_ID'); assert.deepEqual(unknownId!.missing, ['ex_99'])
  assert.equal(viaChain!.errorCode, 'INVALID_TOOL_ARGS', 'verify_chain with a v11 oracle reroutes to verify_claim and names the missing typed args')
  assert.equal(confirmed, 1, 'a confirmed verify_claim lands in the run confirmed findings')
})

test('3c: withRecordedTranscriptAdjudication binds verifyClaim to the LIVE recorded transcript; the real adjudicator fails closed on unrecorded pointers', async () => {
  const recorded: RecordedRequestExchange[] = []
  const seen: Array<readonly RecordedRequestExchange[]> = []
  const base: SubmitVerifyScriptHandler = Object.assign(async () => ({ confirmed: false, reason: 'unused' }), {
    adjudicateClaim: async (claim: V11OracleClaim, ex: readonly RecordedRequestExchange[]): Promise<HostAdjudicatedToolOutcome> => {
      seen.push(ex)
      const out = adjudicateTranscript({ v11Claim: claim, recordedExchanges: ex, personas: new Map() })
      return { confirmed: out.confirmed, reason: out.reason, oracleId: out.oracleId, adjudicatorPath: out.adjudicatorPath, vulnClass: out.vulnClass, rejectedBy: out.rejectedBy, missingFact: out.missingFact, exchangeIds: out.exchangeIds }
    },
  })
  const wrapped = withRecordedTranscriptAdjudication(base, async () => ({ verified: false, reason: 'unused' }), recorded, new Map())
  assert.equal(typeof wrapped.verifyClaim, 'function')
  recorded.push({ exchangeId: 'gx-1', origin: ORIGIN, method: 'POST', pathAndQuery: '/api/login', status: 401, timestampMs: 1 })
  for (const args of [
    { oracle: 'anti_abuse_parity', invalidBurstExchangeIds: ['gx-1'], validControlExchangeId: 'gx-2' },
    { oracle: 'identity_binding', canary: 'kovo_tc_z', attackerPrincipal: 'a', victimPrincipal: 'b', bindingExchangeId: 'gx-1', selfReadExchangeId: 'gx-2' },
    { oracle: 'field_scope_rls', canary: 'kovo_tc_z', objectId: 'o1', fieldPath: 'f', privilegedExchangeId: 'gx-1', witnessExchangeId: 'gx-2' },
  ]) {
    const built = buildV11ClaimFromArgs(args, id => id)
    assert.ok(built.ok)
    const res = await wrapped.verifyClaim!(built.claim)
    assert.equal(res.confirmed, false, `${args.oracle} must fail closed on an incomplete host transcript`)
    assert.equal(res.adjudicatorPath, args.oracle)
  }
  assert.equal(seen.length, 3)
  assert.ok(seen.every(ex => ex === recorded), 'adjudication reads the live (growing) recorded transcript array, never a snapshot')
})

test('4: run_experiment builds a host ExperimentPlan (seed replay, canary, roles) and rejects unsupported oracles / malformed arms', async () => {
  const plans: RunExperimentPlan[] = []
  const runExperimentPlan = async (plan: RunExperimentPlan): Promise<HostAdjudicatedToolOutcome> => {
    plans.push(plan)
    return { confirmed: true, reason: 'tenancy canary leaked cross-tenant', oracleId: 'tenancy_canary', adjudicatorPath: 'tenancy_canary', vulnClass: 'idor', rejectedBy: null, missingFact: null, exchangeIds: ['hx-1', 'hx-2'], replayVerifiedCount: 2, findingId: 'finding_exp', origin: ORIGIN, method: 'GET', path: '/api/notes/1' }
  }
  const exp = (args: Record<string, unknown>): InvestigatorAction[] => [{ tool: 'run_experiment', ...args } as unknown as InvestigatorAction]
  const { results, sent, confirmed } = await runScripted([
    [{ tool: 'http_send', principalId: 'org_a_owner', origin: ORIGIN, method: 'POST', path: '/graphql', headers: { 'content-type': 'application/json' }, body: '{"note":"kovo_tc_seed"}' }],
    exp({ oracle: 'tenancy_canary', canary: 'kovo_tc_fresh', seedExchangeId: 'ex_1', mode: 'read', arms: [{ role: 'probe', principalId: 'org_b_owner', method: 'GET', path: '/api/notes/1' }, { role: 'anon_control', principalId: 'anon', method: 'GET', path: '/api/notes/1' }] }),
    exp({ oracle: 'field_scope_rls', arms: [{ role: 'probe', principalId: 'org_b_owner', method: 'GET', path: '/x' }] }),
    exp({ oracle: 'intra_tenant_rbac_bfla', arms: [{ role: 'victim_setup', principalId: 'org_a_owner', method: 'POST', path: '/x' }] }),
    exp({ oracle: 'capability_lattice', arms: [{ role: 'probe', principalId: 'org_b_owner', method: 'GET', path: '/x', origin: 'http://evil.example' }] }),
  ], { oracleHandlers: { runExperimentPlan } })

  assert.equal(sent.length, 1, 'run_experiment arms run on the host broker, never through the engine transport')
  assert.equal(plans.length, 1)
  const plan = plans[0]!
  assert.equal(plan.bugClass, 'authz_tenancy'); assert.equal(plan.mode, 'read'); assert.equal(plan.canary, 'kovo_tc_fresh')
  assert.deepEqual(plan.arms.map(a => a.role), ['victim_setup', 'probe', 'anon_control'], 'seedExchangeId replays the recorded victim create as the victim_setup arm')
  assert.equal(plan.arms[0]!.principalId, 'org_a_owner'); assert.equal(plan.arms[0]!.body, '{"note":"kovo_tc_seed"}')
  assert.equal(plan.arms[2]!.principalId, undefined, 'anon arms carry no persona')
  const [ok, unsupported, noProbe, badOrigin] = results.slice(1).map(parse)
  assert.equal(ok!.verified, true); assert.equal(ok!.replayVerifiedCount, 2); assert.deepEqual(ok!.hostExchangeIds, ['hx-1', 'hx-2'])
  assert.equal(unsupported!.errorCode, 'UNSUPPORTED_ORACLE')
  assert.equal(noProbe!.errorCode, 'INVALID_TOOL_ARGS')
  assert.equal(badOrigin!.errorCode, 'ORIGIN_NOT_ALLOWED')
  assert.equal(confirmed, 1)
})

test('5: mint_canary forwards principalId; prompt documents every new tool and drops the stale hard-cap copy', async () => {
  const mints: MintCanaryArgs[] = []
  const handlers: Option7OracleHandlers = { mintCanary: async args => { mints.push(args); return { token: 'kovo_tc_abc', httpUrl: '', url: '', dnsHost: '', listenerActive: false, dnsListenerActive: false, synthetic: false } } }
  const asset = { assetId: 'asset_x', category: 'tenancy', title: 't', origins: [ORIGIN], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 1 } as unknown as CrownJewelAsset
  const out = parse(await executeOracleToolAction({ allowedOrigins: [ORIGIN], oracleHandlers: handlers, confirmed: [], notes: [] }, asset, { tool: 'mint_canary', purpose: 'victim_seed', principalId: ' org_a_owner ' } as never))
  assert.deepEqual(mints, [{ purpose: 'victim_seed', principalId: 'org_a_owner' }])
  assert.match(String(out.hint), /owning principalId/)

  const prompt = renderAssetOwnerSystemPrompt({ asset: { ...asset, invariants: [] }, principals: [...PRINCIPALS], allowedOrigins: [ORIGIN], hasSourceTools: true } as never)
  assert.doesNotMatch(prompt, /hard cap/i); assert.doesNotMatch(prompt, /source slices/i)
  assert.ok(prompt.includes('pace read_source/grep_source at ~') && !prompt.includes('AT MOST 3-5 turns'), 'pacing guidance stays (no contradictory 3-5 turn cap)')
  const rules = OPTION7_VERIFY_TOOL_RULES.join('\n')
  for (const tool of ['inspect_exchange', 'verify_claim', 'run_experiment', 'submit_verify_script', 'mint_canary']) {
    assert.ok(rules.includes(`${tool}(`), `prompt rules document ${tool}`)
    assert.ok(OPTION7_PI_TOOLS.some(t => t.name === tool), `${tool} documented in the prompt must exist in OPTION7_PI_TOOLS`)
  }
  assert.ok(rules.includes('"purpose":"victim_seed"'))
  for (const oracle of VERIFY_CLAIM_ORACLES) assert.ok(rules.includes(oracle), `prompt rules document verify_claim oracle ${oracle}`)
  for (const line of OPTION7_VERIFY_TOOL_RULES) assert.ok(prompt.includes(line), 'every rule line is rendered into the asset-owner prompt')
})

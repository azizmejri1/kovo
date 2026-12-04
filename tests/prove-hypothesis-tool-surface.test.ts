/**
 * Council 11 / 12 Wave 1B — `prove_hypothesis` adapter + static Option-7 tool surface (fast, hermetic, zero wire).
 *
 * Locks: schema <-> prompt rule <-> handler parity, typed rejects for messy / malformed model args (never coerced),
 * an identical proof-tool surface across turns 1..10 under `KOVO_STATIC_TOOL_SURFACE` (zero `TOOL_NOT_OFFERED`),
 * injected-compiler relay + finding recording, the single-hop authz `verify_chain` redirect, and the
 * proof-synthesizer authz hand-off — all default-OFF without the flags.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { CrownJewelAsset } from '../src/server/engine/asset-triage.ts'
import type { RunEntityFactory } from '../src/server/engine/entity-factory.ts'
import type { ExecutableLead } from '../src/server/engine/lead-market.ts'
import { expandOption7ToolNames } from '../src/server/engine/live-turn-driver.ts'
import type { InvestigatorAction, Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import {
  buildProofPlan, executeProveHypothesis, expandOption7ToolSurface, isProveHypothesisOffered, parseProveHypothesisArgs, PROVE_HYPOTHESIS_CLASSES,
  PROVE_HYPOTHESIS_PI_TOOL, PROVE_HYPOTHESIS_PROMPT_RULE, PROVE_HYPOTHESIS_TOOL, redirectAuthzVerifyChain, type ProveHypothesisHost, type ProveHypothesisRunner,
} from '../src/server/engine/option7-prove-hypothesis.ts'
import { executeInvestigatorAction, type Option7ToolContext } from '../src/server/engine/option7-tools.ts'
import { executeOracleToolAction, isOracleToolAction } from '../src/server/engine/oracle-tool-handlers.ts'
import { escalateStuckLead } from '../src/server/engine/proof-synthesizer.ts'

const ORIGIN = 'http://127.0.0.1:47011'
const ON = { KOVO_PROVE_HYPOTHESIS_V1: '1' } as const
const STATIC_ON = { KOVO_PROVE_HYPOTHESIS_V1: '1', KOVO_STATIC_TOOL_SURFACE: '1' } as const
const OFF = {} as const
const PERSONAS = ['org_a_owner', 'org_b_owner', 'anon']
const scope = { allowedOrigins: [ORIGIN], personaIds: PERSONAS }
const asset: CrownJewelAsset = {
  assetId: 'asset_ph', category: 'tenancy', title: 'Notes', origins: [ORIGIN], routes: [], principals: [],
  invariants: [{ id: 'inv_t', kind: 'tenant_isolation', targetRouteKeys: [], requiredEvidence: [], priority: 100 }],
  crossServiceSecretFlows: [], asymmetryCount: 0, score: 1,
}
const validArgs = (): Record<string, unknown> => ({
  hypothesisClass: 'tenancy_read', attackerPersona: 'org_b_owner', victimPersona: 'org_a_owner', target: { origin: ORIGIN, method: 'GET', path: '/api/notes/n_1' },
})
const noRecipeFactory = { recipeFor: () => undefined } as unknown as RunEntityFactory
type Out = { ok: boolean; errorCode?: string; reasonCode?: string; fields?: string[]; status?: string; verified?: boolean; wireSent?: boolean; suggestedClass?: string; redirectTo?: string }
const parse = (raw: string): Out => JSON.parse(raw) as Out

test('schema <-> prompt rule <-> handler parity for prove_hypothesis', () => {
  const schema = PROVE_HYPOTHESIS_PI_TOOL.parameters as unknown as { properties: Record<string, unknown>; required: string[]; additionalProperties: boolean }
  assert.equal(PROVE_HYPOTHESIS_PI_TOOL.name, PROVE_HYPOTHESIS_TOOL)
  assert.equal(schema.additionalProperties, false, 'strict provider schema')
  assert.deepEqual([...schema.required].sort(), ['attackerPersona', 'hypothesisClass', 'target', 'victimPersona'])
  for (const key of Object.keys(schema.properties)) {
    assert.ok(PROVE_HYPOTHESIS_PI_TOOL.description.includes(key), `description names ${key}`)
    assert.ok(PROVE_HYPOTHESIS_PROMPT_RULE.includes(key), `prompt rule names ${key}`)
  }
  for (const cls of PROVE_HYPOTHESIS_CLASSES) {
    assert.ok(PROVE_HYPOTHESIS_PI_TOOL.description.includes(cls) && PROVE_HYPOTHESIS_PROMPT_RULE.includes(cls), `class ${cls} documented`)
  }
  // Handler accepts EVERY schema key (no hidden rejects) and nothing else.
  const full = { ...validArgs(), entityKind: 'note', listOperation: { origin: ORIGIN, method: 'GET', path: '/api/notes' }, secondaryFkField: 'folderId', worldSeedRefs: ['kovo_tc_seed'], hypothesisId: 'h1', tool: PROVE_HYPOTHESIS_TOOL, callId: 'c1' }
  assert.deepEqual(Object.keys(schema.properties).filter(k => !(k in full)), [], 'parity fixture covers every schema key')
  const ok = parseProveHypothesisArgs(full, scope)
  assert.ok(ok.ok, 'every schema key is accepted')
  assert.equal(ok.spec.hypothesisId, 'h1')
  assert.deepEqual(ok.spec.target, { origin: ORIGIN, method: 'GET', path: '/api/notes/n_1' })
  const plan = buildProofPlan(ok.spec, 'p1')
  assert.deepEqual(plan.steps.map(s => s.kind), ['mint', 'baseline', 'control', 'variant'])
  assert.deepEqual(plan.steps[0]!.refs, ['kovo_tc_seed'], 'world seeds are visible only when referenced')
  const write = parseProveHypothesisArgs({ ...validArgs(), hypothesisClass: 'tenancy_write', target: { origin: ORIGIN, method: 'patch', path: '/api/notes/n_1' } }, scope)
  assert.ok(write.ok)
  assert.deepEqual(buildProofPlan(write.spec, 'p2').steps.map(s => s.kind), ['mint', 'control', 'variant', 'readback'])
  assert.equal(write.spec.target.method, 'PATCH')
  assert.equal(write.spec.entityKind.length > 0, true, 'entity kind inferred structurally from the target path')
})

test('messy / malformed prove_hypothesis args return typed rejects (never coerced to {})', async () => {
  const v = validArgs()
  const corpus: ReadonlyArray<readonly [string, unknown, string, string]> = [
    ['null args', null, 'INVALID_TOOL_ARGS', 'args_not_object'],
    ['array args', [v], 'INVALID_TOOL_ARGS', 'args_not_object'],
    ['json string args', JSON.stringify(v), 'INVALID_TOOL_ARGS', 'args_not_object'],
    ['empty object', {}, 'INVALID_TOOL_ARGS', 'missing_required'],
    ['unknown key', { ...v, oracle: 'tenancy_canary' }, 'INVALID_TOOL_ARGS', 'unknown_keys'],
    ['blank persona', { ...v, attackerPersona: '   ' }, 'INVALID_TOOL_ARGS', 'missing_required'],
    ['numeric persona', { ...v, victimPersona: 7 }, 'INVALID_TOOL_ARGS', 'invalid_type'],
    ['persona with spaces', { ...v, victimPersona: 'org a owner' }, 'INVALID_TOOL_ARGS', 'invalid_type'],
    ['unknown class', { ...v, hypothesisClass: 'sqli' }, 'INVALID_TOOL_ARGS', 'unknown_hypothesis_class'],
    ['target as url string', { ...v, target: `${ORIGIN}/api/notes/n_1` }, 'INVALID_TOOL_ARGS', 'invalid_type'],
    ['target as json string', { ...v, target: JSON.stringify(v.target) }, 'INVALID_TOOL_ARGS', 'invalid_type'],
    ['target extra key', { ...v, target: { ...(v.target as object), body: '{}' } }, 'INVALID_TOOL_ARGS', 'unknown_keys'],
    ['target bad method', { ...v, target: { origin: ORIGIN, method: 'FETCH', path: '/x' } }, 'INVALID_TOOL_ARGS', 'invalid_operation'],
    ['target relative path', { ...v, target: { origin: ORIGIN, method: 'GET', path: 'api/x' } }, 'INVALID_TOOL_ARGS', 'invalid_operation'],
    ['target protocol-relative path', { ...v, target: { origin: ORIGIN, method: 'GET', path: '//evil.test/x' } }, 'INVALID_TOOL_ARGS', 'invalid_operation'],
    ['origin carries a path', { ...v, target: { origin: `${ORIGIN}/api`, method: 'GET', path: '/x' } }, 'INVALID_TOOL_ARGS', 'invalid_operation'],
    ['non-http origin', { ...v, target: { origin: 'file:///etc', method: 'GET', path: '/x' } }, 'INVALID_TOOL_ARGS', 'invalid_operation'],
    ['off-scope origin', { ...v, target: { origin: 'http://127.0.0.1:1', method: 'GET', path: '/x' } }, 'ORIGIN_NOT_ALLOWED', 'origin_not_allowed'],
    ['worldSeedRefs not array', { ...v, worldSeedRefs: 'kovo_tc_x' }, 'INVALID_TOOL_ARGS', 'invalid_type'],
    ['worldSeedRefs blank item', { ...v, worldSeedRefs: ['ok', ''] }, 'INVALID_TOOL_ARGS', 'invalid_type'],
    ['oversize persona', { ...v, attackerPersona: 'a'.repeat(5000) }, 'INVALID_TOOL_ARGS', 'arg_too_large'],
    ['secondary fk without field', { ...v, hypothesisClass: 'secondary_fk_write' }, 'INVALID_TOOL_ARGS', 'missing_required'],
    ['same persona', { ...v, victimPersona: 'ORG_B_OWNER' }, 'INVALID_TOOL_ARGS', 'same_persona'],
    ['unknown persona', { ...v, attackerPersona: 'mallory' }, 'UNKNOWN_PERSONA', 'unknown_persona'],
    ['anon victim', { ...v, victimPersona: 'anonymous' }, 'UNKNOWN_PERSONA', 'unknown_persona'],
  ]
  let ran = 0
  const host: ProveHypothesisHost = { factory: noRecipeFactory, run: async () => { ran += 1; throw new Error('runner must never see malformed args') } }
  for (const [label, args, errorCode, reasonCode] of corpus) {
    const out = parse(await executeProveHypothesis({ ...scope, host, env: ON }, asset, args))
    assert.equal(out.ok, false, label)
    assert.equal(out.errorCode, errorCode, `${label}: errorCode`)
    assert.equal(out.reasonCode, reasonCode, `${label}: reasonCode`)
    assert.equal(out.wireSent, false, `${label}: zero wire`)
    assert.ok(Array.isArray(out.fields), `${label}: typed fields`)
  }
  assert.equal(ran, 0)
  assert.ok(parseProveHypothesisArgs({ ...v, attackerPersona: 'anon' }, scope).ok, 'anon is a valid attacker persona')
})

test('flag gate, standalone precondition, injected compiler relay and plan integrity', async () => {
  const off = parse(await executeProveHypothesis({ ...scope, host: { factory: noRecipeFactory }, env: OFF }, asset, validArgs()))
  assert.equal(off.errorCode, 'TOOL_DISABLED', 'default-OFF without KOVO_PROVE_HYPOTHESIS_V1')
  assert.equal(isProveHypothesisOffered(OFF), false)
  assert.equal(parse(await executeProveHypothesis({ ...scope, host: null, env: ON }, asset, validArgs())).errorCode, 'PROVE_HYPOTHESIS_UNAVAILABLE')
  const dry = parse(await executeProveHypothesis({ ...scope, host: { factory: noRecipeFactory }, env: ON }, asset, validArgs()))
  assert.deepEqual([dry.ok, dry.status, dry.reasonCode, dry.wireSent], [true, 'precondition_unsynthesizable', 'no_recipe', false])

  const confirmedOutcomes: Array<{ oracleId: string; vulnClass: string; attacker: string; verified: boolean }> = []
  const runner: ProveHypothesisRunner = async (spec, env) => ({
    planId: env.planId, hypothesisClass: spec.hypothesisClass, status: 'confirmed', reasonCode: 'kernel_confirmed',
    steps: env.plan.steps.map((s, i) => ({ ...s, exchangeId: `ex_${i + 1}` })),
    ledger: { planId: env.planId, handles: [], baselines: [], referencedWorldSeeds: [] },
  })
  const ctx = { ...scope, env: ON, host: { run: runner, factory: null }, onConfirmed: (o: { oracleId: string; vulnClass: string; confirmed: boolean }, attacker: string) => { confirmedOutcomes.push({ oracleId: o.oracleId, vulnClass: o.vulnClass, attacker, verified: o.confirmed }) } }
  const out = parse(await executeProveHypothesis(ctx, asset, { ...validArgs(), hypothesisClass: 'intra_tenant_rbac' }))
  assert.deepEqual([out.ok, out.status, out.verified, out.wireSent], [true, 'confirmed', true, true])
  assert.deepEqual(confirmedOutcomes, [{ oracleId: 'intra_tenant_rbac_bfla', vulnClass: 'bfla', attacker: 'org_b_owner', verified: true }])

  const liar: ProveHypothesisRunner = async (spec, env) => ({ planId: `${env.planId}_other`, hypothesisClass: spec.hypothesisClass, status: 'confirmed', reasonCode: 'x', steps: [], ledger: { planId: 'other', handles: [], baselines: [], referencedWorldSeeds: [] } })
  const mismatch = parse(await executeProveHypothesis({ ...scope, env: ON, host: { run: liar }, onConfirmed: () => assert.fail('mismatched verdict must not record') }, asset, validArgs()))
  assert.deepEqual([mismatch.ok, mismatch.errorCode, mismatch.reasonCode], [false, 'COMPILER_CONTRACT_VIOLATION', 'plan_mismatch'])
})

test('static tool surface is identical across turns 1..10 and every surface tool dispatches (0 TOOL_NOT_OFFERED)', async () => {
  const base = ['http_send', 'race_burst', 'fork_branch', 'mint_canary', 'check_canary', 'complete']
  // A branch whose proof host flips (e.g. script budget exhausted -> verify_chain only).
  const perTurn = Array.from({ length: 10 }, (_, i) => i % 3 === 0 ? [...base, 'verify_chain', 'submit_verify_script'] : i % 3 === 1 ? [...base, 'verify_chain'] : [...base, 'submit_verify_script'])
  const staticSurfaces = perTurn.map(t => expandOption7ToolSurface(t, STATIC_ON))
  for (const s of staticSurfaces) assert.deepEqual(s, staticSurfaces[0], 'static surface never churns')
  assert.ok(staticSurfaces[0]!.includes(PROVE_HYPOTHESIS_TOOL))
  const defaultSurfaces = perTurn.map(t => new Set(expandOption7ToolSurface(t, OFF)))
  assert.ok(defaultSurfaces.some(s => s.size !== defaultSurfaces[0]!.size), 'default companion mode churns (documented baseline)')
  // Default mode is byte-identical to the live-turn-driver path (no drift while both exist).
  for (const t of [...perTurn, [], ['complete'], ['submit_verify_script', 'complete'], ['verify_chain', 'verify_chain']]) {
    assert.deepEqual(expandOption7ToolSurface(t, OFF), expandOption7ToolNames(t))
  }
  assert.deepEqual(expandOption7ToolSurface(['complete'], STATIC_ON), ['complete'], 'non-proof (one-shot / host-handled) turns are untouched')

  const prev = { v1: process.env.KOVO_PROVE_HYPOTHESIS_V1, st: process.env.KOVO_STATIC_TOOL_SURFACE }
  process.env.KOVO_PROVE_HYPOTHESIS_V1 = '1'; process.env.KOVO_STATIC_TOOL_SURFACE = '1'
  try {
    const confirmed: unknown[] = []
    const ctx = {
      deps: { principals: PERSONAS.map(id => ({ id })), oracleHandlers: { proveHypothesis: { factory: noRecipeFactory } }, verifier: async () => ({ verified: false, reason: 'spy' }) },
      allowedOrigins: [ORIGIN], exchanges: [], capabilityNodes: [], confirmed, notes: [] as string[], counts: { autoCompiledDrafts: 0, policyDenials: 0 },
      resolveHostExchangeId: (id: string) => id, markExchangeVerified: () => undefined, principalPolicy: () => PERSONAS, allowedPrincipalIds: () => PERSONAS,
    } as unknown as Option7ToolContext
    const proofTools = staticSurfaces[0]!.filter(t => !base.includes(t))
    for (let turn = 1; turn <= 10; turn += 1) {
      for (const tool of proofTools) {
        const action = { tool, callId: `c_${turn}` } as unknown as InvestigatorAction // coordinator dispatch: oracle tools first, then investigator tools
        const out = parse(isOracleToolAction(action) ? await executeOracleToolAction({ allowedOrigins: [ORIGIN], oracleHandlers: null, confirmed: [], notes: [] }, asset, action) : await executeInvestigatorAction(ctx, 'b1', asset, action))
        assert.notEqual(out.errorCode, 'TOOL_NOT_OFFERED', `${tool} turn ${turn}`)
        assert.notEqual(out.errorCode, 'UNKNOWN_TOOL', `${tool} turn ${turn}`)
      }
    }
    const viaDispatch = parse(await executeInvestigatorAction(ctx, 'b1', asset, { tool: PROVE_HYPOTHESIS_TOOL, ...validArgs() } as unknown as InvestigatorAction))
    assert.deepEqual([viaDispatch.ok, viaDispatch.reasonCode], [true, 'no_recipe'], 'prove_hypothesis reaches its adapter through the investigator dispatcher')
    assert.equal(confirmed.length, 0)
    // Wired compiler: a relayed kernel verdict lands in the coordinator finding ledger; model-issued authz verify_chain redirects.
    const published: unknown[] = [], run: ProveHypothesisRunner = async (spec, env) => ({ planId: env.planId, hypothesisClass: spec.hypothesisClass, status: 'confirmed', reasonCode: 'kernel_confirmed', steps: env.plan.steps.map((st, i) => ({ ...st, exchangeId: `ex_${i + 1}` })), ledger: { planId: env.planId, handles: [], baselines: [], referencedWorldSeeds: [] } })
    const wired = { ...(ctx as object), deps: { ...(ctx as unknown as { deps: object }).deps, oracleHandlers: { proveHypothesis: { run } } }, bus: { publish: (e: unknown) => published.push(e) } } as unknown as Option7ToolContext
    const proved = parse(await executeInvestigatorAction(wired, 'b1', asset, { tool: PROVE_HYPOTHESIS_TOOL, ...validArgs() } as unknown as InvestigatorAction))
    assert.deepEqual([proved.ok, proved.status, proved.verified], [true, 'confirmed', true])
    assert.equal(confirmed.length, 1)
    assert.equal((confirmed[0] as { terminal: { path: string } }).terminal.path, '/api/notes/n_1')
    assert.equal(published.length, 1)
    const redirected = parse(await executeInvestigatorAction(wired, 'b1', asset, { tool: 'verify_chain', oracle: 'tenancy_canary', terminalExchangeId: 'ex_1' } as InvestigatorAction))
    assert.equal(redirected.errorCode, 'USE_PROVE_HYPOTHESIS')
  } finally {
    for (const [k, val] of [['KOVO_PROVE_HYPOTHESIS_V1', prev.v1], ['KOVO_STATIC_TOOL_SURFACE', prev.st]] as const) { if (val === undefined) delete process.env[k]; else process.env[k] = val }
  }
})

test('single-hop authz verify_chain redirects to prove_hypothesis only with the flag AND a wired compiler', () => {
  const host: ProveHypothesisHost = { run: async () => { throw new Error('unused') } }
  const write = redirectAuthzVerifyChain(host, { tool: 'verify_chain', oracle: 'tenancy_canary', mode: 'write', terminalExchangeId: 'ex_3' }, ON)
  assert.ok(write)
  const w = parse(write)
  assert.deepEqual([w.ok, w.errorCode, w.reasonCode, w.redirectTo, w.suggestedClass, w.wireSent], [false, 'USE_PROVE_HYPOTHESIS', 'use_prove_hypothesis', PROVE_HYPOTHESIS_TOOL, 'tenancy_write', false])
  assert.equal(parse(redirectAuthzVerifyChain(host, { oracle: 'capability_lattice' }, ON)!).suggestedClass, 'intra_tenant_rbac')
  assert.equal(redirectAuthzVerifyChain(host, { oracle: 'tenancy_canary' }, OFF), null, 'flag off: verify_chain proceeds')
  assert.equal(redirectAuthzVerifyChain({ factory: noRecipeFactory }, { oracle: 'tenancy_canary' }, ON), null, 'no compiler: never brick authz verification')
  assert.equal(redirectAuthzVerifyChain(host, { terminalExchangeId: 'ex_1' }, ON), null, 'causal / multi-hop verify_chain proceeds')
  assert.equal(redirectAuthzVerifyChain(host, { oracle: 'field_scope_rls' }, ON), null)
})

test('proof-synthesizer skips authz transcript stitching under KOVO_PROVE_HYPOTHESIS_V1 (non-authz unchanged)', async () => {
  const turns: string[] = []
  const lead = (targetOracle: string) => ({ id: `lead_${targetOracle}`, vulnClass: 'bola', targetOracle, operationKey: 'GET /api/notes/{id}', requiredPersonas: ['org_b_owner'], kernelRejects: 2, missingEvidenceHistory: ['x'], evidenceStrength: 0.9, escalated: false }) as unknown as ExecutableLead
  const input = (targetOracle: string, env: Readonly<Record<string, string>>) => ({
    lead: lead(targetOracle), asset, failedTrace: [], env,
    turnDriver: async (req: Option7TurnRequest) => { turns.push(req.branchId); return [{ tool: 'complete', summary: 'refuted' } as InvestigatorAction] },
    submitVerifyScript: async () => assert.fail('no script submission expected'),
  })
  const authz = await escalateStuckLead(input('authz', ON))
  assert.deepEqual([authz.escalated, authz.submitted, authz.confirmed, authz.redirect], [false, false, false, 'use_prove_hypothesis'])
  assert.equal(turns.length, 0, 'zero reasoning turns spent on authz stitching')
  const authzOff = await escalateStuckLead(input('authz', OFF))
  assert.equal(authzOff.escalated, true, 'flag off: authz Tier-2 synthesis unchanged')
  const other = await escalateStuckLead(input('injection', ON))
  assert.deepEqual([other.escalated, other.redirect], [true, undefined], 'non-authz leads still synthesize')
  assert.equal(turns.length, 2)
})

/**
 * Lossless streaming protocol-slot planning (zero arbitrary caps): every eligible GraphQL / tRPC / Next.js Server
 * Action slot is yielded in structural priority order, the order is permutation-invariant and rename-invariant
 * (no target-app domain-noun ranker), and sweep/confirm stages stop only on the caller's physical envelope.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { GraphqlSdlOperation } from '../src/server/discovery/audit/data-access-obligations.ts'
import { confirmPreSweepSecondaryFkObligations } from '../src/server/engine/matrix-sweep-confirm.ts'
import {
  buildGraphqlBaselineSeedSpecs, generateProtocolMatrixSlots, planProtocolMatrixSlots, slotStratum, structuralSlotScore, type ProtocolSlotSurfaceInput,
} from '../src/server/engine/matrix-sweep-protocol-slots.ts'
import { executeMatrixSweep, formatMatrixSweepSummary, type MatrixSweepHttpRequest, type MatrixSweepSlot } from '../src/server/engine/matrix-sweep.ts'
import { attachServerActionShapes, type ServerActionParamShape } from '../src/server/engine/next-action-hydrate.ts'
import { PersonaObjectLedger, type PersonaObjectEntry } from '../src/server/engine/persona-object-ledger.ts'
import type { RuntimeServerAction } from '../src/server/engine/probing-helpers.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'

const ORIGIN = 'http://127.0.0.1:4999'
const PRINCIPALS: readonly GridPrincipal[] = [
  { id: 'org-a:owner', tenantId: 'org-a', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true, originAllowlist: [ORIGIN] },
  { id: 'org-a:member', tenantId: 'org-a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: true, originAllowlist: [ORIGIN] },
  { id: 'org-b:owner', tenantId: 'org-b', role: 'owner', privilegeTier: 'high', authState: 'active', multiTenant: true, originAllowlist: [ORIGIN] },
  { id: 'anon', tenantId: 'public', role: 'anon', privilegeTier: 'anon', authState: 'active', multiTenant: false },
]
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`, origin: ORIGIN, method, pathTemplate, authSchemes: ['bearer'],
  isMutation: method !== 'GET', isAuthInfra: false, authoritative: true,
})
const entry = (resourceId: string, entityKind: string, fieldName: string, tenant = 'org-a'): PersonaObjectEntry => ({
  resourceId, entityKind, fieldName, ownerPersona: `${tenant}:owner`, tenant, role: 'owner', mintSource: 'resource_harvest', origin: ORIGIN,
})

/** Seeded Fisher-Yates (deterministic shuffles). */
function shuffled<T>(items: readonly T[], seed: number): T[] {
  const out = [...items]; let s = seed >>> 0
  for (let i = out.length - 1; i > 0; i -= 1) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; const j = s % (i + 1); [out[i], out[j]] = [out[j]!, out[i]!] }
  return out
}

/** 767-op GraphQL SDL (128 synthetic entities x 6 ops, minus one non-eligible op) + 120 tRPC procedures + 40 Next.js actions. */
function largeSurface(): { input: ProtocolSlotSurfaceInput; expected: Record<string, number> } {
  const sdl: GraphqlSdlOperation[] = []
  for (let i = 0; i < 128; i += 1) {
    const e = `zq${i}`, E = `Zq${i}`
    sdl.push({ type: 'Query', field: `findOne${E}`, file: 'schema.graphql', line: i * 6 + 1 }) // explicit by-id read (eligible)
    sdl.push({ type: 'Query', field: `${e}s`, file: 'schema.graphql', line: i * 6 + 2 }) // list (seed-only, not a read slot)
    sdl.push({ type: 'Query', field: e, file: 'schema.graphql', line: i * 6 + 3 }) // singular read (eligible; was domain-regex gated)
    sdl.push({ type: 'Mutation', field: `delete${E}`, file: 'schema.graphql', line: i * 6 + 4 }) // privileged mutation (eligible)
    sdl.push({ type: 'Mutation', field: `create${E}`, file: 'schema.graphql', line: i * 6 + 5 })
    if (i < 127) sdl.push({ type: 'Mutation', field: `update${E}`, file: 'schema.graphql', line: i * 6 + 6 })
  }
  assert.equal(sdl.length, 767)
  const routes: GridRoute[] = [route('POST', '/graphql')]
  for (let i = 0; i < 60; i += 1) routes.push(route('GET', `/api/trpc/zr${i}.get`), route('POST', `/api/trpc/zr${i}.delete`))
  assert.equal(routes.length - 1, 120)
  const runtimeServerActions: RuntimeServerAction[] = Array.from({ length: 40 }, (_, i) => ({
    origin: ORIGIN, actionId: `${i.toString(16).padStart(2, '0')}${'b'.repeat(38)}`, exportName: `deleteZa${i}Action`, pagePath: '/dash',
  }))
  const input: ProtocolSlotSurfaceInput = {
    sdlOperations: sdl, routes, victimEntries: [entry('zq_org_a_1001', 'zq0', 'id'), entry('env_org_a_1001', 'environment', 'environmentId')], victimTenant: 'org-a',
    crossAttacker: { persona: 'org-b:owner', tenant: 'org-b', role: 'owner', anonymous: false },
    intraActor: { persona: 'org-a:member', tenant: 'org-a', role: 'member', anonymous: false },
    runtimeServerActions, serverActionShapes: actionShapes(runtimeServerActions),
  }
  // Expected eligible slots by construction (the old caps kept 12 + 8 + 12 + 8 + 16 + 16 = 72 of these 664).
  return { input, expected: { 'graphql|param_read': 256, 'graphql|mutate': 128, 'trpc|param_read': 60, 'trpc|mutate': 60, 'next-action|mutate': 80 } }
}
/** Repo-derived `"use server"` shapes (C24: secondary-FK Server Action slots need a repo shape; black-box shape synthesis is retired). */
function actionShapes(actions: readonly RuntimeServerAction[]): ServerActionParamShape[] {
  return actions.map(a => ({
    actionName: a.exportName!, file: 'app/dash/actions.ts', paramKind: 'object', paramNames: ['environmentId', 'label'],
    fkFields: ['environmentId'], stringFields: ['label'], isMutating: true, inferredPagePath: '/dash',
  }))
}
const countBy = (slots: readonly MatrixSweepSlot[]): Record<string, number> => slots.reduce<Record<string, number>>((acc, s) => { acc[slotStratum(s)] = (acc[slotStratum(s)] ?? 0) + 1; return acc }, {})

test('767-op GraphQL + 120-proc tRPC + 40 Next.js Action surface: 100% of eligible slots yielded (0 dropped)', () => {
  const { input, expected } = largeSurface(), streamed = [...generateProtocolMatrixSlots(input)].map(c => c.slot)
  assert.deepEqual(countBy(streamed), expected)
  assert.equal(streamed.length, Object.values(expected).reduce((a, b) => a + b, 0))
  const shapeless = countBy([...generateProtocolMatrixSlots({ ...input, serverActionShapes: [] })].map(c => c.slot))
  assert.equal(shapeless['next-action|mutate'], 40, 'no repo shape => RBAC slots only; secondary-FK Server Action slots are never synthesized from the action name')
  const planned: MatrixSweepSlot[] = [], scores = new Map<string, number>()
  planProtocolMatrixSlots({ ...input, slots: planned, slotScores: scores })
  assert.deepEqual(planned.map(s => s.slotId), streamed.map(s => s.slotId), 'planProtocolMatrixSlots == generator (no silent drop)')
  assert.equal(scores.size, new Set(planned.map(s => s.slotId)).size)
  // Next.js actions are not starved behind 384 GraphQL slots: every stratum appears early.
  const head = streamed.slice(0, 25).map(slotStratum)
  for (const stratum of Object.keys(expected)) assert.ok(head.includes(stratum), `stratum ${stratum} must appear in the first 25 yielded slots, got ${JSON.stringify(head)}`)
})

test('generator is lazy and permutation-invariant: shuffled input order yields an identical ranking', () => {
  const { input } = largeSurface(), base = [...generateProtocolMatrixSlots(input)].map(c => c.slot.slotId)
  const gen = generateProtocolMatrixSlots(input), first = gen.next()
  assert.equal(first.done, false); assert.equal(first.value?.slot.slotId, base[0])
  for (const seed of [7, 42, 1337]) {
    const permuted: ProtocolSlotSurfaceInput = {
      ...input, sdlOperations: shuffled(input.sdlOperations, seed), routes: shuffled(input.routes, seed + 1),
      runtimeServerActions: shuffled(input.runtimeServerActions ?? [], seed + 2),
    }
    const got = [...generateProtocolMatrixSlots(permuted)].map(c => c.slot.slotId)
    assert.deepEqual(got.slice(0, 50), base.slice(0, 50), `top-50 must be identical under permutation seed ${seed}`)
    assert.deepEqual(got, base, `full order must be identical under permutation seed ${seed}`)
  }
})

test('ranking is structural (zero domain-noun rankers): consistent entity renaming preserves the (stratum, score) sequence', () => {
  const build = (names: readonly [string, string][]): ProtocolSlotSurfaceInput => ({
    sdlOperations: names.flatMap(([e, E], i) => [
      { type: 'Query' as const, field: e, file: 's.graphql', line: i * 4 + 1 }, { type: 'Query' as const, field: `findOne${E}`, file: 's.graphql', line: i * 4 + 2 },
      { type: 'Query' as const, field: `${e}s`, file: 's.graphql', line: i * 4 + 3 }, { type: 'Mutation' as const, field: `delete${E}`, file: 's.graphql', line: i * 4 + 4 },
    ]),
    routes: [route('POST', '/graphql'), ...names.map(([e]) => route('GET', `/api/trpc/${e}.get`))], victimEntries: [entry(`${names[0]![0]}_org_a_1001`, names[0]![0], 'id')], victimTenant: 'org-a',
    crossAttacker: { persona: 'org-b:owner', tenant: 'org-b', role: 'owner', anonymous: false }, intraActor: { persona: 'org-a:member', tenant: 'org-a', role: 'member', anonymous: false },
  })
  const domain = build([['company', 'Company'], ['opportunity', 'Opportunity'], ['document', 'Document']]), opaque = build([['qux', 'Qux'], ['flim', 'Flim'], ['blarg', 'Blarg']])
  const sig = (input: ProtocolSlotSurfaceInput): string[] => { const slots: MatrixSweepSlot[] = [], scores = new Map<string, number>(); planProtocolMatrixSlots({ ...input, slots, slotScores: scores }); return slots.map(s => `${slotStratum(s)}@${scores.get(s.slotId)!.toFixed(6)}`) }
  assert.deepEqual(sig(opaque), sig(domain), 'domain nouns must not change ranking (singular `qux` is as eligible as singular `company`)')
  assert.ok(sig(opaque).length >= 9)
  // GraphQL baseline seeds: lossless + fan-in ordered (no high-value wordlist, no MAX_GQL_SEEDS slice).
  const seeds = buildGraphqlBaselineSeedSpecs(largeSurface().input.sdlOperations, [route('POST', '/graphql')], new Set([ORIGIN]))
  assert.equal(seeds.length, 128, 'every list/viewer query becomes a seed spec')
})

test('structuralSlotScore: mutating op > parameterized read > parameterless read; fan-in raises blast radius', () => {
  const base = { slotId: 's', kind: 'intra_tenant_role_premise', oracleId: 'intra_tenant_rbac_bfla', mode: 'bfla', attackerPersona: 'a', victimPersona: null, attackerTenant: 't', victimTenant: 't', canaryRole: 'none', requiresExplicitPremise: true, requiredRole: 'owner', reason: 'r' } as const
  const mut = { ...base, request: { transport: 'rest', method: 'POST', path: '/x', pathTemplate: '/x', operationKey: 'POST /x' } } as MatrixSweepSlot
  const pRead = { ...base, request: { transport: 'rest', method: 'GET', path: '/x/1', pathTemplate: '/x/:id', operationKey: 'GET /x/:id', idSlot: { transport: 'rest', location: 'path', fieldName: 'id', originalValue: '1' } } } as MatrixSweepSlot
  const read = { ...base, request: { transport: 'rest', method: 'GET', path: '/x', pathTemplate: '/x', operationKey: 'GET /x' } } as MatrixSweepSlot
  assert.ok(structuralSlotScore(mut, { idEvidence: false }) > structuralSlotScore(pRead, { idEvidence: false }))
  assert.ok(structuralSlotScore(pRead, { idEvidence: false }) > structuralSlotScore(read, { idEvidence: false }))
  assert.ok(structuralSlotScore(mut, { fanIn: 35 }) > structuralSlotScore(mut, { fanIn: 0 }))
})

function sweepLedger(): PersonaObjectLedger {
  const ledger = new PersonaObjectLedger({ principals: PRINCIPALS })
  ledger.record(entry('zq_org_a_1001', 'zq0', 'id')); ledger.record(entry('env_org_a_1001', 'environment', 'environmentId')); ledger.record(entry('env_org_b_2001', 'environment', 'environmentId', 'org-b'))
  return ledger
}

test('executeMatrixSweep: no 15s wall cliff or 2048-slot default; exact coverage {slotsTotal, slotsProbed, slotsUnreached, stopReason}', async () => {
  const { input } = largeSurface()
  let clock = 0, calls = 0
  const transport = async (_req: MatrixSweepHttpRequest) => { calls += 1; clock += 1_000; return { status: 404, exchangeId: `x${calls}`, bodyText: '{}' } }
  const full = await executeMatrixSweep({
    allowedOrigins: [ORIGIN], routes: input.routes, principals: PRINCIPALS, transport, personaLedger: sweepLedger(),
    sdlOperations: input.sdlOperations, runtimeServerActions: input.runtimeServerActions, now: () => clock, maxRequests: 100_000,
  })
  assert.equal(full.stopReason, 'completed'); assert.equal(full.aborted, false); assert.equal(full.slotsUnreached, 0)
  assert.equal(full.slotsTotal, full.slotsPlanned, 'no default slot cap truncates the plan')
  assert.ok(full.slotsPlanned >= 584, `all protocol slots planned (got ${full.slotsPlanned})`)
  assert.ok(full.elapsedMs > 15_000, 'simulated wall time ran far past the deleted 15s sub-stage cliff')
  assert.equal(full.slotsProbed, full.slotsExecuted)
  const tel = formatMatrixSweepSummary(full, ORIGIN).fact.data
  assert.equal(tel.slotsTotal, full.slotsTotal); assert.equal(tel.stopReason, 'completed')

  let sent = 0; const stopAt = 50
  const counting = async (_req: MatrixSweepHttpRequest) => { sent += 1; return { status: 404, exchangeId: `y${sent}`, bodyText: '{}' } }
  const cut = await executeMatrixSweep({
    allowedOrigins: [ORIGIN], routes: input.routes, principals: PRINCIPALS, transport: counting, personaLedger: sweepLedger(),
    sdlOperations: input.sdlOperations, runtimeServerActions: input.runtimeServerActions,
    shouldStop: () => (sent >= stopAt ? 'timed_out' : null),
  })
  assert.equal(sent, stopAt, 'no request is sent after shouldStop flips')
  assert.equal(cut.stopReason, 'timed_out'); assert.equal(cut.aborted, true)
  assert.ok((cut.slotsUnreached ?? 0) > 0)
  assert.ok(cut.slotsTotal! >= (cut.slotsProbed ?? 0) + (cut.slotsUnreached ?? 0), 'mass balance: total = probed + skipped + unreached')
})

test('Next.js pre-sweep confirm processes >16 actions when budget allows and stops cleanly when shouldStop() flips', async () => {
  const { input } = largeSurface(), actions = input.runtimeServerActions!
  const routes = [route('POST', '/dash'), route('GET', '/api/environments')]
  attachServerActionShapes(routes, actionShapes(actions)) // what `enrichMatrixSweepRoutes` attaches from the repo's `"use server"` files
  const run = async (stopAfter: number) => {
    const actionIds = new Set<string>(); let sent = 0
    const transport = async (req: MatrixSweepHttpRequest) => {
      sent += 1
      const na = Object.entries(req.headers).find(([k]) => k.toLowerCase() === 'next-action')?.[1]; if (na) actionIds.add(na)
      if (req.method === 'GET') return { status: 200, exchangeId: `e${sent}`, headers: { 'content-type': 'application/json' }, bodyText: JSON.stringify(req.principalId?.startsWith('org-a') ? [{ id: 'env_org_a_1001' }] : [{ id: 'env_org_b_2001' }]) }
      return { status: 403, exchangeId: `e${sent}`, bodyText: '{"error":"forbidden"}' }
    }
    let sentAtStop = -1
    const res = await confirmPreSweepSecondaryFkObligations({ transport, principals: PRINCIPALS, allowedOrigins: [ORIGIN], routes, personaLedger: sweepLedger(), runtimeServerActions: actions, shouldStop: () => { if (sent >= stopAfter) { if (sentAtStop < 0) sentAtStop = sent; return 'timed_out' } return null } })
    return { res, actionIds, sent, sentAtStop }
  }
  const unbounded = await run(Number.POSITIVE_INFINITY)
  assert.ok(unbounded.actionIds.size > 16, `confirm loop must reach >16 Next.js actions (got ${unbounded.actionIds.size})`)
  assert.equal(unbounded.actionIds.size, actions.length, 'every eligible action is checked when budget allows')
  assert.equal(unbounded.res.confirmed.length, 0, 'clean (403) twin: 0 FP')
  const cut = await run(12)
  assert.ok(cut.actionIds.size < actions.length, 'shouldStop cuts the loop')
  assert.equal(cut.sent, cut.sentAtStop, 'no request is sent after shouldStop flips')
})

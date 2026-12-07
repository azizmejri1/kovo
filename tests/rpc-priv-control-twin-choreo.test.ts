/**
 * RPC privileged-control twin choreography (hermetic, in-process transport, <5s):
 *   1. delete replay mode comes from structural op shape (REST `DELETE`, RPC delete verb position), never only the
 *      HTTP method, so a `POST` RPC delete routes to the disposable twin and never replays against the probe target;
 *   2. sibling kind hints rank factory seed -> slot stem -> op-name entity (transport prefix / verb position dropped)
 *      and a single failing recipe moves on to the next hint;
 *   3. a zero-mutation control answered `404`/`410` is `target_consumed`: never the salt path; an RBAC control never
 *      mints a post-collision sibling twin (delete-only twin custody), a non-RBAC one reports its upfront twin note;
 *   4. planned privileged credentials are minted before factory dispatch; an unmintable one fails `capability_unbound`;
 *   5. a structured record-not-found (ORM / RPC error code on a `500`) on an RBAC control fails closed
 *      `record_not_found` (no sibling twin, never salted), and an unrelated `500` crash fails closed `non_retryable`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import type { VerifyTelemetryCounterEvent } from '../src/server/verify/compiler/trace-to-kernel.ts'
import type { WitnessEntityFactoryPort } from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import { createKindIdRegistry } from '../src/server/verify/compiler/trace-witness-kind-idmap.ts'
import type { HopCredentialBinding } from '../src/server/verify/compiler/trace-witness-modes.ts'
import {
  isDeleteOperation,
  rpcOpNameParts,
  type TracePlan,
  type TraceStep,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import { sendPrivilegedControl } from '../src/server/verify/compiler/trace-witness-priv-control.ts'
import { findSiblingTarget } from '../src/server/verify/compiler/trace-witness-priv-twin.ts'
import { compileWith, type RoundCtx } from '../src/server/verify/compiler/trace-witness-round-io.ts'
import type { RbacSetupFreeTracePlan } from '../src/server/verify/compiler/trace-witness-plan-types.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const ORIGIN = 'https://app.example.test'
const TARGET = '6f1c2b9e-4a7d-4c1e-9b3a-0d2e5f8a7c11'
const json = { 'content-type': 'application/json' }

function personas(): Map<string, ResolvedPersona> {
  const mk = (handle: string, privilege: string, tenantRef = 'tenant-1'): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: handle,
      tenantRef,
      privilege,
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: `tok-${handle}`,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['t_hi', mk('t_hi', 'owner')],
    ['t_lo', mk('t_lo', 'member')],
    ['v_b', mk('v_b', 'owner', 'tenant-2')],
  ])
}

type Wire = Parameters<LiveChoreographTransport>[0]
type Handler = (req: Wire, body: Record<string, unknown>) => { status: number; body: unknown }

function fakeTransport(handler: Handler, sent: Wire[]): LiveChoreographTransport {
  let n = 0
  return async req => {
    sent.push(req)
    n += 1
    const raw = typeof req.body === 'string' && req.body ? req.body : '{}'
    const out = handler(req, JSON.parse(raw) as Record<string, unknown>)
    return {
      status: out.status,
      exchangeId: `ex_${n}`,
      headers: json,
      bodyText: JSON.stringify(out.body),
    }
  }
}

function rpcStep(method: string, params: Record<string, unknown>, path = '/rpc') {
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
  const log = new HostFactLog()
  const fact = log.recordExchange({
    exchangeId: 'src_1',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: path,
    status: 200,
    requestHeaders: json,
    rawRequestBody: body,
    responseHeaders: json,
    rawResponseBody: JSON.stringify({ jsonrpc: '2.0', id: 1, result: { ok: true } }),
    actor: 't_lo',
  })
  const tpl = decodeTemplate({ origin: ORIGIN, method: 'POST', path, headers: json, body })
  return { log, step: { fact, persona: 't_lo', tpl } satisfies TraceStep }
}

function planOf(
  step: TraceStep,
  extra: Partial<Omit<RbacSetupFreeTracePlan, 'witnessMode'>> = {},
): RbacSetupFreeTracePlan {
  return {
    terminal: step,
    hops: [],
    prelude: [],
    readback: null,
    victimPersona: 't_hi',
    privilegedPersona: 't_hi',
    anonKeepsMutation: false,
    mode: 'write',
    witnessMode: 'rbac_setup_free',
    hopCredentialBindings: [],
    seedSlots: new Map(),
    auxCredMints: [],
    stepCredBindings: new Map(),
    ...extra,
  }
}

function ctxOf(
  log: HostFactLog,
  transport: LiveChoreographTransport,
  factory: WitnessEntityFactoryPort | null,
  counters: VerifyTelemetryCounterEvent[],
  oracle = 'intra_tenant_rbac_bfla',
): RoundCtx {
  return {
    input: {
      sourceLog: log,
      exchangeIds: ['src_1'],
      personas: personas(),
      transport,
      entityFactory: factory,
      oracle,
      emitTelemetryCounter: ev => counters.push(ev),
    },
    log: new HostFactLog(),
    idMap: new Map(),
    idPaths: new Map(),
    ambiguous: new Map(),
    pinned: new Set(),
    kindIds: createKindIdRegistry(),
    caps: new Map(),
    sealedHopCreds: new Map(),
    recovery: { seedOverrides: new Map(), uniqueSlots: new Map() },
  }
}

/** Factory whose recipes are keyed by kind; `fail` kinds return a real (non-`no_recipe`) failure. */
function factoryOf(ok: ReadonlySet<string>, failing: ReadonlySet<string>, kinds: string[]) {
  let seq = 0
  const port: WitnessEntityFactoryPort = {
    async mintAndBind(persona, kind, purpose, _planId, opts) {
      kinds.push(kind)
      if (failing.has(kind)) return { ok: false, reasonCode: 'create_failed', status: 500 }
      if (!ok.has(kind)) return { ok: false, reasonCode: 'no_recipe' }
      const canary = opts.mintCanary(persona, purpose)
      const res = await opts.transport({
        origin: ORIGIN,
        method: 'POST',
        path: '/factory/create',
        headers: json,
        body: JSON.stringify({ title: canary }),
        principalId: persona,
      })
      if (res.status !== 201) return { ok: false, reasonCode: 'create_failed', status: res.status }
      seq += 1
      const entityId = `9a8b7c6d-0000-4000-8000-00000000000${seq}`
      return { ok: true, handle: { entityId, canary, createExchangeId: res.exchangeId } }
    },
  }
  return port
}

/** Non-RBAC control (cross-tenant victim): the upfront sibling twin path applies to sibling-safe non-delete ops. */
const CROSS_TENANT = 'tenancy_canary'
const crossTenantPlan = (step: TraceStep): TracePlan => ({
  ...planOf(step, { victimPersona: 'v_b' }),
  witnessMode: 'victim_seed',
  anchor: step,
})

const counterHit = (cs: VerifyTelemetryCounterEvent[], suffix: string) =>
  cs.some(c => c.counter.endsWith(suffix))

test('delete replay mode is structural: POST RPC delete ops are delete-shaped, other ops are not', () => {
  const del = (method: string, path: string, body?: string) =>
    isDeleteOperation(
      decodeTemplate({ origin: ORIGIN, method, path, headers: json, ...(body ? { body } : {}) }),
      method,
    )
  const rpc = (m: string) =>
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: m, params: { id: TARGET } })
  assert.equal(del('POST', '/rpc', rpc('deleteProject')), true)
  assert.equal(del('POST', '/rpc', rpc('project.remove')), true)
  assert.equal(
    del('POST', '/rpc', rpc('project_destroy')),
    false,
    'snake leaf: verb is the leading word',
  )
  assert.equal(del('POST', '/rpc', rpc('destroy_project')), true)
  assert.equal(del('POST', '/rpc', rpc('project.update')), false)
  assert.equal(del('POST', '/rpc', rpc('getProject')), false, 'read ops never delete')
  assert.equal(
    del('POST', '/api/trpc/project.delete', JSON.stringify({ json: { id: TARGET } })),
    true,
  )
  const gql = JSON.stringify({ query: `mutation { deleteProject(id: "${TARGET}") { id } }` })
  assert.equal(del('POST', '/graphql', gql), true)
  assert.equal(del('DELETE', `/api/projects/${TARGET}`), true)
  assert.equal(
    del('POST', `/api/projects/${TARGET}/delete-preview`),
    false,
    'REST keeps HTTP method semantics',
  )
  assert.deepEqual(rpcOpNameParts('trpc:workspace.projectMember.delete')?.entity, [
    'project_member',
    'member',
    'workspace',
  ])
  assert.deepEqual(rpcOpNameParts('gql:mutation:deleteProjectMember'), {
    verb: 'delete',
    entity: ['project_member', 'member'],
  })
  assert.equal(rpcOpNameParts('POST /api/x'), null)
  assert.equal(rpcOpNameParts('jsonrpc:batch:a,b'), null)
})

test('RPC sibling kind hints rank slot stem then op-name entity, and a failing recipe falls through', async () => {
  const { log, step } = rpcStep('archiveProjectItem', { itemId: TARGET })
  const target = findSiblingTarget(step, planOf(step), [], [])
  assert.ok(target, 'body id slot is the sibling target')
  assert.equal(target.kindHints[0], 'item', 'slot stem outranks op-name entity')
  assert.equal(
    target.kindHints[1],
    'project_item',
    'op-name entity (verb position dropped) ranks next',
  )
  assert.ok(
    !target.kindHints.includes('rpc'),
    'RPC endpoint path segments are transport, never kinds',
  )
  assert.ok(!target.kindHints.includes('archive'), 'verb position dropped')

  const sent: Wire[] = []
  const consumed = new Set([TARGET])
  const transport = fakeTransport((req, body) => {
    if (req.path === '/factory/create') return { status: 201, body: { ok: true } }
    const id = String((body.params as Record<string, unknown> | undefined)?.itemId ?? '')
    if (consumed.has(id))
      return { status: 404, body: { jsonrpc: '2.0', id: 1, error: { code: 404, message: 'gone' } } }
    consumed.add(id)
    return { status: 200, body: { jsonrpc: '2.0', id: 1, result: { archived: id } } }
  }, sent)
  const kinds: string[] = []
  const counters: VerifyTelemetryCounterEvent[] = []
  const factory = factoryOf(new Set(['project_item']), new Set(['item']), kinds)
  const ctx = ctxOf(log, transport, factory, counters, CROSS_TENANT)
  const control = compileWith(step.tpl, [])
  const res = await sendPrivilegedControl({
    ctx,
    plan: crossTenantPlan(step),
    persona: 't_hi',
    control,
    probe: control,
    upfrontControlBindings: [],
    salt: { step, idBindings: [], mutationBindings: [], canary: null, nonce: 'c0ffee01' },
  })
  assert.ok(!('ok' in res), JSON.stringify(res))
  assert.equal(res.fact.status, 200)
  assert.deepEqual(
    kinds.slice(0, 2),
    ['item', 'project_item'],
    'failed recipe continues to the next hint',
  )
  assert.ok(counterHit(counters, 'priv_control_sibling_mint_failed.create_failed'))
  assert.ok(counterHit(counters, 'priv_control.sibling_entity_minted'))
  assert.ok(
    !res.fact.rawRequestBody?.includes(TARGET),
    'control isolated on the sibling, never the target',
  )
  assert.ok(!counterHit(counters, 'priv_control_salt_slot_cap_hit'))
})

test('zero-mutation 404 is target_consumed: no salt, RBAC never mints a twin, non-RBAC twin note passes through', async () => {
  const { log, step } = rpcStep('archiveProject', { projectId: TARGET })
  const gone = () => ({
    status: 404,
    body: { jsonrpc: '2.0', id: 1, error: { code: 404, message: 'gone' } },
  })
  const sent: Wire[] = []
  const counters: VerifyTelemetryCounterEvent[] = []
  const transport = fakeTransport(gone, sent)
  const control = compileWith(step.tpl, [])
  const args = {
    plan: planOf(step),
    persona: 't_hi',
    control,
    probe: control,
    upfrontControlBindings: [],
    salt: { step, idBindings: [], mutationBindings: [], canary: null, nonce: 'c0ffee02' },
  }
  const kinds: string[] = []
  const noRecipe = factoryOf(new Set(), new Set(), kinds)
  const res = await sendPrivilegedControl({
    ...args,
    ctx: ctxOf(log, transport, noRecipe, counters),
  })
  assert.ok('ok' in res && res.failureCode === 'privileged_control_rejected', JSON.stringify(res))
  assert.match(res.detail, /target_consumed/)
  assert.doesNotMatch(res.detail, /sibling twin/)
  assert.equal(kinds.length, 0, 'RBAC 404 never mints a post-collision sibling twin')
  assert.equal(sent.length, 1, 'only the original control was sent; no salted retry')
  assert.ok(counterHit(counters, 'priv_control_target_consumed'))

  const xt = { ...args, plan: crossTenantPlan(step) }
  const res1 = await sendPrivilegedControl({
    ...xt,
    ctx: ctxOf(log, transport, noRecipe, [], CROSS_TENANT),
  })
  assert.ok('ok' in res1)
  assert.match(res1.detail, /target_consumed/)
  assert.match(res1.detail, /sibling twin no_recipe/)
  const failing = factoryOf(new Set(), new Set(['project']), [])
  const res2 = await sendPrivilegedControl({
    ...xt,
    ctx: ctxOf(log, transport, failing, [], CROSS_TENANT),
  })
  assert.ok('ok' in res2)
  assert.match(res2.detail, /sibling twin mint_failed:create_failed/)
})

test('POST RPC delete routes to a disposable twin, never the probe target', async () => {
  const { log, step } = rpcStep('deleteProject', { projectId: TARGET })
  const sent: Wire[] = []
  const transport = fakeTransport((req, body) => {
    if (req.path === '/factory/create') return { status: 201, body: { ok: true } }
    const id = String((body.params as Record<string, unknown> | undefined)?.projectId ?? '')
    return { status: 200, body: { jsonrpc: '2.0', id: 1, result: { deleted: id } } }
  }, sent)
  const counters: VerifyTelemetryCounterEvent[] = []
  const factory = factoryOf(new Set(['project']), new Set(), [])
  const control = compileWith(step.tpl, [])
  const res = await sendPrivilegedControl({
    ctx: ctxOf(log, transport, factory, counters),
    plan: planOf(step, { mode: 'delete' }),
    persona: 't_hi',
    control,
    probe: control,
    upfrontControlBindings: [],
    salt: { step, idBindings: [], mutationBindings: [], canary: null, nonce: 'c0ffee03' },
  })
  assert.ok(!('ok' in res), JSON.stringify(res))
  assert.ok(counterHit(counters, 'priv_control_delete_disposable_twin'))
  assert.ok(
    sent.every(r => !String(r.body ?? '').includes(TARGET)),
    'probe target never sent by the control',
  )

  // No factory: fail closed unsent.
  const sent2: Wire[] = []
  const res2 = await sendPrivilegedControl({
    ctx: ctxOf(
      log,
      fakeTransport(() => ({ status: 200, body: {} }), sent2),
      null,
      [],
    ),
    plan: planOf(step, { mode: 'delete' }),
    persona: 't_hi',
    control,
    probe: control,
    upfrontControlBindings: [],
    salt: { step, idBindings: [], mutationBindings: [], canary: null, nonce: 'c0ffee04' },
  })
  assert.ok('ok' in res2 && res2.failureCode === 'privileged_control_rejected')
  assert.equal(sent2.length, 0)
})

test('planned privileged credentials are minted before factory dispatch; an unmintable one fails closed', async () => {
  const { log, step } = rpcStep('deleteProject', { projectId: TARGET })
  const mintLog = new HostFactLog()
  const mintFact = mintLog.recordExchange({
    exchangeId: 'src_mint',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/auth/step-up',
    status: 200,
    requestHeaders: json,
    rawRequestBody: '{}',
    responseHeaders: json,
    rawResponseBody: JSON.stringify({ token: 'stp_recorded' }),
    actor: 't_hi',
  })
  const mintTpl = decodeTemplate({
    origin: ORIGIN,
    method: 'POST',
    path: '/auth/step-up',
    headers: json,
    body: '{}',
  })
  const binding: HopCredentialBinding = {
    hopIndex: 0,
    consumerExchangeId: 'src_1',
    headerName: 'x-step-token',
    rawHeaderName: 'X-Step-Token',
    prefix: '',
    suffix: '',
    jsonPath: '/token',
    handle: 'cap:aux_0:token',
  }
  let issued = 0
  const sent: Wire[] = []
  const transport = fakeTransport((req, body) => {
    if (req.path === '/auth/step-up') return { status: 200, body: { token: `stp_${++issued}` } }
    const step = req.headers['X-Step-Token'] ?? ''
    if (!step.startsWith('stp_')) return { status: 403, body: { error: 'step_up_required' } }
    if (req.path === '/factory/create') return { status: 201, body: { ok: true } }
    const id = String((body.params as Record<string, unknown> | undefined)?.projectId ?? '')
    return { status: 200, body: { jsonrpc: '2.0', id: 1, result: { deleted: id } } }
  }, sent)
  const auxCredMints = [
    { step: { fact: mintFact, persona: 't_hi', tpl: mintTpl }, bindings: [binding] },
  ]
  const control = compileWith(step.tpl, [])
  const base = {
    persona: 't_hi',
    control,
    probe: control,
    upfrontControlBindings: [],
    salt: { step, idBindings: [], mutationBindings: [], canary: null, nonce: 'c0ffee05' },
  }
  const factory = factoryOf(new Set(['project']), new Set(), [])
  const ctx = ctxOf(log, transport, factory, [])
  const res = await sendPrivilegedControl({
    ...base,
    ctx,
    plan: planOf(step, { mode: 'delete', auxCredMints }),
  })
  assert.ok(!('ok' in res), JSON.stringify(res))
  assert.equal(sent[0]?.path, '/auth/step-up', 'credential minted before the factory create')
  const create = sent.find(r => r.path === '/factory/create')
  assert.equal(
    create?.headers['X-Step-Token'],
    'stp_1',
    'factory create carries the privileged credential',
  )
  assert.equal(ctx.sealedHopCreds.get(binding.handle), 'stp_1')

  // Planned binding with no mint step: capability_unbound, and the factory never sends unauthenticated.
  const sent2: Wire[] = []
  const unminted = planOf(step, {
    mode: 'delete',
    auxCredMints: [],
    stepCredBindings: new Map([['src_1', [binding]]]),
    terminal: { ...step, persona: 't_hi' },
  })
  const ctx2 = ctxOf(
    log,
    fakeTransport(() => ({ status: 200, body: {} }), sent2),
    factory,
    [],
  )
  const res2 = await sendPrivilegedControl({ ...base, ctx: ctx2, plan: unminted })
  assert.ok('ok' in res2 && res2.failureCode === 'capability_unbound', JSON.stringify(res2))
  assert.equal(sent2.length, 0)
})

const notFoundEnvelopes: ReadonlyArray<[string, unknown]> = [
  [
    'orm code under rpc error data',
    { code: -32603, message: 'Internal error', data: { code: 'P2025' } },
  ],
  [
    'rpc NOT_FOUND code under error data',
    { code: -32603, message: 'Internal error', data: { code: 'NOT_FOUND' } },
  ],
  [
    'sqlstate no_data under error cause',
    { code: -32603, message: 'Internal error', cause: { sqlState: '02000' } },
  ],
]

for (const [label, error] of notFoundEnvelopes) {
  test(`RBAC RPC update 500 with ${label} fails closed record_not_found: no sibling twin, never salted`, async () => {
    const { log, step } = rpcStep('updateProject', { projectId: TARGET, title: 'Alpha' })
    const sent: Wire[] = []
    const transport = fakeTransport((req, body) => {
      if (req.path === '/factory/create') return { status: 201, body: { ok: true } }
      const id = String((body.params as Record<string, unknown> | undefined)?.projectId ?? '')
      if (id === TARGET) return { status: 500, body: { jsonrpc: '2.0', id: 1, error } }
      return { status: 200, body: { jsonrpc: '2.0', id: 1, result: { updated: id } } }
    }, sent)
    const kinds: string[] = []
    const counters: VerifyTelemetryCounterEvent[] = []
    const factory = factoryOf(new Set(['project']), new Set(), kinds)
    const control = compileWith(step.tpl, [])
    const res = await sendPrivilegedControl({
      ctx: ctxOf(log, transport, factory, counters),
      plan: planOf(step),
      persona: 't_hi',
      control,
      probe: control,
      upfrontControlBindings: [],
      salt: {
        step,
        idBindings: [],
        mutationBindings: [{ slotPath: 'body.params.title', value: 'kovo-canary' }],
        canary: 'kovo-canary',
        nonce: 'c0ffee06',
      },
    })
    assert.ok('ok' in res && res.failureCode === 'privileged_control_rejected', JSON.stringify(res))
    assert.match(res.detail, /record_not_found/)
    assert.equal(
      kinds.length,
      0,
      'no sibling twin: a non-delete twin is readback_operation_mismatch',
    )
    const rpcSends = sent.filter(r => r.path === '/rpc')
    assert.equal(rpcSends.length, 1, 'only the original control; never salted')
    assert.ok(!counterHit(counters, 'priv_control_salt_slot_cap_hit'))
    assert.ok(!counterHit(counters, 'priv_control_conflict_retry_exhausted'))
  })
}

test('RPC update 500 internal crash fails closed non_retryable: no sibling mint, no retry, no salt', async () => {
  const crashes: unknown[] = [
    {
      jsonrpc: '2.0',
      id: 1,
      error: { code: -32603, message: 'Internal error', data: { code: 'ERR_UNHANDLED' } },
    },
    { jsonrpc: '2.0', id: 1, error: { code: -32603, message: 'Internal error' } },
    { code: 'P2002', message: 'Internal error' },
    // A denial code anywhere in the envelope vetoes a sibling-shaped not-found code.
    {
      jsonrpc: '2.0',
      id: 1,
      error: { code: 'FORBIDDEN', message: 'Internal error', data: { code: 'P2025' } },
    },
  ]
  for (const crash of crashes) {
    const { log, step } = rpcStep('updateProject', { projectId: TARGET, title: 'Alpha' })
    const sent: Wire[] = []
    const transport = fakeTransport(req => {
      if (req.path === '/factory/create') return { status: 201, body: { ok: true } }
      return { status: 500, body: crash }
    }, sent)
    const kinds: string[] = []
    const counters: VerifyTelemetryCounterEvent[] = []
    const control = compileWith(step.tpl, [])
    const res = await sendPrivilegedControl({
      ctx: ctxOf(log, transport, factoryOf(new Set(['project']), new Set(), kinds), counters),
      plan: planOf(step),
      persona: 't_hi',
      control,
      probe: control,
      upfrontControlBindings: [],
      salt: {
        step,
        idBindings: [],
        mutationBindings: [{ slotPath: 'body.params.title', value: 'kovo-canary' }],
        canary: 'kovo-canary',
        nonce: 'c0ffee07',
      },
    })
    const tag = JSON.stringify(crash)
    assert.ok('ok' in res && res.failureCode === 'privileged_control_rejected', tag)
    assert.match(res.detail, /target refused privileged replay/, tag)
    assert.doesNotMatch(res.detail, /record_not_found|target_consumed/, tag)
    assert.equal(kinds.length, 0, `no sibling mint on an unrelated crash: ${tag}`)
    assert.equal(sent.length, 1, `only the original control was sent: ${tag}`)
    assert.ok(!counterHit(counters, 'priv_control_target_consumed'), tag)
  }
})

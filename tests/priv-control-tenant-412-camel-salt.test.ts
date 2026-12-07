/**
 * Privileged-control persona tenant guard, HTTP 412 collision routing, and camelCase identifier salting (hermetic, <5s):
 *   1. a cross-tenant owner (cited witness or run persona) is NEVER the RBAC privileged control: a same-tenant
 *      higher-rank persona wins, else setup-free planning back-resolves a same-tenant persona (never the owner);
 *   2. HTTP 412 on the privileged control routes to the sibling-twin path (the setup salt retry statuses stay narrow);
 *   3. a camelCase identifier slot named by the conflict error salts hyphen-free (`fooBarK<nonce>` on the control,
 *      `fooBarK<canary>` on the probe) and keeps kernel `markerSwapControl` parity; an uncited one is never salted.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { markerSwapControl } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { decodeTemplate, type VariantBinding } from '../src/server/protocol/request-compiler.ts'
import type { WitnessEntityFactoryPort } from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import { createKindIdRegistry } from '../src/server/verify/compiler/trace-witness-kind-idmap.ts'
import type {
  ReplayTraceInput,
  TracePlan,
  TraceStep,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import {
  planPrivControlSalt,
  sendPrivilegedControl,
} from '../src/server/verify/compiler/trace-witness-priv-control.ts'
import { selectPrivilegedPersona } from '../src/server/verify/compiler/trace-witness-priv-persona.ts'
import {
  isPrivControlCollision412,
  isSameTenantPrivilegedCandidate,
  saltCamelCaseIdentifier,
} from '../src/server/verify/compiler/trace-witness-priv-tenant-guard.ts'
import { compileWith, type RoundCtx } from '../src/server/verify/compiler/trace-witness-round-io.ts'
import { isRetryableSetupConflict } from '../src/server/verify/compiler/trace-witness-unique-slots.ts'
import { privControlParity } from '../src/server/verify/inline/rbac-priv-control-parity.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_0123456789abcdef0123456789abcdef'
const NONCE = 'b7c8d9e0'
const RBAC = 'intra_tenant_rbac_bfla'
const TARGET = '3d2c1b0a-9e8f-4a7b-8c6d-5e4f3a2b1c0d'

function vault(): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string, privilege: string): ResolvedPersona =>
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
    ['owner_b', mk('owner_b', 'tenant-b', 'owner')],
    ['admin_a', mk('admin_a', 'tenant-a', 'admin')],
    ['member_a', mk('member_a', 'tenant-a', 'member')],
  ])
}

function stepOf(persona: string, body: unknown, seq = 1): { log: HostFactLog; step: TraceStep } {
  const raw = JSON.stringify(body)
  const log = new HostFactLog()
  const fact = log.recordExchange({
    exchangeId: `src_${seq}`,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/rpc',
    status: 200,
    requestHeaders: JSON_HDR,
    rawRequestBody: raw,
    responseHeaders: JSON_HDR,
    rawResponseBody: JSON.stringify({ jsonrpc: '2.0', id: 1, result: { ok: true } }),
    actor: persona,
  })
  const tpl = decodeTemplate({
    origin: ORIGIN,
    method: 'POST',
    path: '/rpc',
    headers: JSON_HDR,
    body: raw,
  })
  return { log, step: { fact, persona, tpl } }
}

const rpcBody = (method: string, params: Record<string, unknown>) => ({
  jsonrpc: '2.0',
  id: 1,
  method,
  params,
})

function replayInput(log: HostFactLog, privilegedPersona?: string): ReplayTraceInput {
  return {
    sourceLog: log,
    exchangeIds: ['src_1'],
    personas: vault(),
    transport: async () => ({ status: 500, exchangeId: 'unused', headers: {}, bodyText: '' }),
    oracle: RBAC,
    ...(privilegedPersona ? { privilegedPersona } : {}),
  } as ReplayTraceInput
}

// -------------------------------------------------------------------------------------------------
// 1. Cross-tenant owner is never the RBAC privileged control
// -------------------------------------------------------------------------------------------------

test('cross-tenant owner is never picked as the RBAC privileged control persona', () => {
  const { log, step: terminal } = stepOf('member_a', rpcBody('updateProject', { title: 'Alpha' }))
  const ownerB = stepOf('owner_b', rpcBody('updateProject', { title: 'Beta' }), 2).step
  const adminA = stepOf('admin_a', rpcBody('updateProject', { title: 'Gamma' }), 3).step

  assert.equal(isSameTenantPrivilegedCandidate(replayInput(log), 'owner_b', 'member_a'), false)
  assert.equal(isSameTenantPrivilegedCandidate(replayInput(log), 'admin_a', 'member_a'), true)

  // Cited cross-tenant owner + same-tenant run persona: the same-tenant persona wins.
  const viaRun = selectPrivilegedPersona(replayInput(log, 'admin_a'), terminal, [ownerB])
  assert.equal(viaRun.persona, 'admin_a')
  assert.equal(viaRun.inverted, null)

  // Cited cross-tenant owner + cross-tenant run persona: nothing qualifies, no misleading inverted-citation failure,
  // and setup-free planning back-resolves the same-tenant higher-rank persona instead of the owner.
  const none = selectPrivilegedPersona(replayInput(log, 'owner_b'), terminal, [ownerB])
  assert.equal(none.persona, null)
  assert.equal(none.inverted, null)
  assert.notEqual(none.setupFree(), 'owner_b')
  assert.equal(none.setupFree(), 'admin_a')

  // A same-tenant higher-rank cited witness keeps the legacy selection.
  assert.equal(
    selectPrivilegedPersona(replayInput(log, 'owner_b'), terminal, [adminA]).persona,
    'admin_a',
  )
})

// -------------------------------------------------------------------------------------------------
// 2. HTTP 412 routes to the sibling-twin path
// -------------------------------------------------------------------------------------------------

type Wire = Parameters<LiveChoreographTransport>[0]

function roundCtx(
  log: HostFactLog,
  transport: LiveChoreographTransport,
  factory: WitnessEntityFactoryPort,
): RoundCtx {
  return {
    input: { ...replayInput(log), transport, entityFactory: factory },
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

function controlPlan(step: TraceStep): TracePlan {
  return {
    terminal: step,
    hops: [],
    prelude: [],
    readback: null,
    victimPersona: 'admin_a',
    privilegedPersona: 'admin_a',
    anonKeepsMutation: false,
    mode: 'write',
    witnessMode: 'rbac_setup_free',
    baselineRead: null,
    secondaryFk: null,
    hopCredentialBindings: [],
    seedSlots: new Map(),
    anchor: null,
    factorySeed: null,
    auxCredMints: [],
    stepCredBindings: new Map(),
  }
}

test('HTTP 412 on the privileged control routes to the sibling twin (salt retry statuses stay narrow)', async () => {
  assert.equal(isPrivControlCollision412({ status: 412 }), true)
  assert.equal(isPrivControlCollision412({ status: 403 }), false)

  const { log, step } = stepOf(
    'member_a',
    rpcBody('updateProject', { projectId: TARGET, title: 'Alpha' }),
  )
  const res412 = {
    status: 412,
    responseHeaders: JSON_HDR,
    rawResponseBody: '{"error":"precondition"}',
  }
  assert.equal(isRetryableSetupConflict(step, res412), false, 'RETRYABLE_STATUSES not widened')

  const sent: Wire[] = []
  const transport: LiveChoreographTransport = async req => {
    sent.push(req)
    const body = typeof req.body === 'string' ? req.body : ''
    const out =
      req.path === '/factory/create'
        ? { status: 201, body: { ok: true } }
        : body.includes(TARGET)
          ? {
              status: 412,
              body: { jsonrpc: '2.0', id: 1, error: { code: 412, message: 'precondition' } },
            }
          : { status: 200, body: { jsonrpc: '2.0', id: 1, result: { ok: true } } }
    return {
      status: out.status,
      exchangeId: `ex_${sent.length}`,
      headers: JSON_HDR,
      bodyText: JSON.stringify(out.body),
    }
  }
  const kinds: string[] = []
  const factory: WitnessEntityFactoryPort = {
    async mintAndBind(persona, kind, purpose, _planId, opts) {
      kinds.push(kind)
      const canary = opts.mintCanary(persona, purpose)
      const res = await opts.transport({
        origin: ORIGIN,
        method: 'POST',
        path: '/factory/create',
        headers: JSON_HDR,
        body: JSON.stringify({ title: canary }),
        principalId: persona,
      })
      const entityId = '7e6d5c4b-0000-4000-8000-000000000001'
      return { ok: true, handle: { entityId, canary, createExchangeId: res.exchangeId } }
    },
  }
  const control = compileWith(step.tpl, [])
  const res = await sendPrivilegedControl({
    ctx: roundCtx(log, transport, factory),
    plan: controlPlan(step),
    persona: 'admin_a',
    control,
    probe: control,
    upfrontControlBindings: [],
    salt: {
      step,
      idBindings: [{ slotPath: 'body.params.projectId', value: TARGET }],
      mutationBindings: [],
      canary: null,
      nonce: NONCE,
    },
  })
  assert.ok(!('failureCode' in res), JSON.stringify(res))
  assert.equal(res.fact.status, 200)
  assert.equal(kinds.length, 1, 'sibling twin minted after the 412 collision')
  assert.equal(res.resalted, false, 'never the salt path')
})

// -------------------------------------------------------------------------------------------------
// 3. camelCase identifier salting keeps grammar and kernel marker-swap parity
// -------------------------------------------------------------------------------------------------

function assertMarkerSwapParity(
  step: TraceStep,
  ctrl: readonly VariantBinding[],
  probe: readonly VariantBinding[],
) {
  const exchange = (
    id: string,
    seq: number,
    persona: string,
    bindings: readonly VariantBinding[],
  ) => {
    const compiled = compileWith(step.tpl, bindings)
    assert.ok(compiled.ok, 'frame compiled')
    const role = persona === 'admin_a' ? 'admin' : 'member'
    const { origin, method, path, headers } = compiled.request
    return {
      ...{ exchangeId: id, seq, origin, method, path, requestHeaders: headers, status: 200 },
      ...{
        requestBody: compiled.request.body ?? null,
        actorPersona: persona,
        actorTenant: 'tenant-a',
        actorRole: role,
      },
    } satisfies OracleExchangeLike
  }
  const c = exchange('ctrl', 1, 'admin_a', ctrl)
  const p = exchange('probe', 2, 'member_a', probe)
  assert.equal(privControlParity(c, p, CANARY), 'parity')
  const g = buildOracleFactGraph([c, p]).exchangesById
  assert.equal(markerSwapControl(g.get(oracleFactId(c))!, g.get(oracleFactId(p))!, CANARY), true)
}

test('camelCase identifier named by the conflict salts hyphen-free and keeps markerSwapControl parity', () => {
  assert.equal(saltCamelCaseIdentifier('fooBar', NONCE, 48), `fooBarK${NONCE}`)
  const { step } = stepOf(
    'member_a',
    rpcBody('createField', { fieldKey: 'fooBar', label: 'Quarterly planning notes' }),
  )
  const mutation = [{ slotPath: 'body.params.label', value: `Quarterly planning notes ${CANARY}` }]
  const base = { step, idBindings: [], mutationBindings: mutation, canary: CANARY, nonce: NONCE }
  const conflict = { carried: new Set<string>(), log: undefined, personaEmails: new Set<string>() }

  const cited = planPrivControlSalt({
    ...base,
    conflict: { ...conflict, errorBody: 'Duplicate fieldKey' },
  })
  const ctrl = new Map(cited.controlBindings.map(b => [b.slotPath, String(b.value)]))
  const prb = new Map(cited.probeBindings.map(b => [b.slotPath, String(b.value)]))
  assert.equal(ctrl.get('body.params.fieldKey'), `fooBarK${NONCE}`)
  assert.match(ctrl.get('body.params.fieldKey')!, /^[a-z][a-zA-Z0-9]*$/, 'hyphen-free identifier')
  assert.equal(prb.get('body.params.fieldKey'), `fooBarK${CANARY}`)
  const upfront = planPrivControlSalt(base).controlBindings
  assertMarkerSwapParity(
    step,
    [...upfront, ...cited.controlBindings],
    [...mutation, ...cited.probeBindings],
  )

  // An uncited camelCase identifier stays a closed-grammar literal: never salted (0 FP widening).
  const uncited = planPrivControlSalt({
    ...base,
    conflict: { ...conflict, errorBody: 'Duplicate entry' },
  })
  assert.ok(!uncited.controlBindings.some(b => b.slotPath === 'body.params.fieldKey'))
})

/**
 * RBAC privileged-control read recovery and non-twin readback alignment (hermetic, in-process transport, <5s):
 *   (a) the privileged-control tenant guard fails closed on an unknown tenant (session JWT claim fallback only);
 *   (b) a non-delete RBAC control never mints a collision sibling twin (no `readback_operation_mismatch` source);
 *   (c) a stale-id privileged READ control recovers once via the privileged persona's own recorded list;
 *   (d) a GraphQL partial (non-auth field error beside substantive `data`) passes a read control, never a denial;
 *   (e) readback canonicalization aligns a `<entity>Id` key onto the terminal's carried id with no setup target;
 *   (f) a joined `members[].role` in the readback never forces `readbackField = 'role'` on a non-role mutation;
 * plus the non-lookup-key salt filter and Mode 4 marker-swap arm parity against the kernel's `markerSwapControl`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { IntraTenantRbacInput } from '../src/server/kernel/index.ts'
import { markerSwapControl } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  decodeTemplate,
  type CompileVariantResult,
} from '../src/server/protocol/request-compiler.ts'
import type { RecordedRequestExchange } from '../src/server/trace-proof-compiler.ts'
import type { VerifyTelemetryCounterEvent } from '../src/server/verify/compiler/trace-to-kernel.ts'
import type { WitnessEntityFactoryPort } from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import { createKindIdRegistry } from '../src/server/verify/compiler/trace-witness-kind-idmap.ts'
import type { TracePlan, TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { sendPrivilegedControl } from '../src/server/verify/compiler/trace-witness-priv-control.ts'
import { isSameTenantPrivilegedCandidate } from '../src/server/verify/compiler/trace-witness-priv-tenant-guard.ts'
import { isPrivControlOk } from '../src/server/verify/compiler/trace-witness-priv-twin.ts'
import {
  compileMarkerSwapArms,
  nonLookupSaltBindings,
} from '../src/server/verify/compiler/trace-witness-rbac-marker.ts'
import { compileWith, type RoundCtx } from '../src/server/verify/compiler/trace-witness-round-io.ts'
import { canonicalizeReadbackTemplate } from '../src/server/verify/compiler/trace-witness-target-alignment.ts'
import { evaluateLiveTenancyOrRbac } from '../src/server/verify/inline/live-tenancy-verifier.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const ORIGIN = 'https://app.example.test'
const json = { 'content-type': 'application/json' }
const RBAC = 'intra_tenant_rbac_bfla'
const STALE = 'prj_5a1e00d7'
const FRESH = 'prj_9c4b21f3'

const mk = (handle: string, privilege: string, extra: Partial<ResolvedPersona> = {}) =>
  ({
    id: `p_${handle}`,
    handle,
    roleLabel: handle,
    tenantRef: 'tenant-1',
    privilege,
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: `tok-${handle}`,
    canaryMarkers: [],
    ...extra,
  }) as ResolvedPersona

const personas = () =>
  new Map([
    ['t_hi', mk('t_hi', 'owner')],
    ['t_lo', mk('t_lo', 'member')],
    ['t_peer', mk('t_peer', 'member')],
  ])

type Wire = Parameters<LiveChoreographTransport>[0]
type Handler = (req: Wire) => { status: number; body: unknown }
function fakeTransport(handler: Handler, sent: Wire[]): LiveChoreographTransport {
  return async req => {
    sent.push(req)
    const out = handler(req)
    const bodyText = JSON.stringify(out.body)
    return { status: out.status, exchangeId: `ex_${sent.length}`, headers: json, bodyText }
  }
}

function stepOf(
  log: HostFactLog,
  persona: string,
  method: string,
  path: string,
  body?: unknown,
  res?: unknown,
) {
  const raw = body === undefined ? undefined : JSON.stringify(body)
  const fact = log.recordExchange({
    exchangeId: `src_${log.size + 1}`,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    status: 200,
    requestHeaders: json,
    rawRequestBody: raw ?? null,
    responseHeaders: json,
    rawResponseBody: JSON.stringify(res ?? { ok: true }),
    actor: persona,
  })
  const tpl = decodeTemplate({
    origin: ORIGIN,
    method,
    path,
    headers: json,
    ...(raw ? { body: raw } : {}),
  })
  return { fact, persona, tpl } satisfies TraceStep
}

const planOf = (step: TraceStep, mode: TracePlan['mode']): TracePlan => ({
  terminal: step,
  hops: [],
  prelude: [],
  readback: null,
  victimPersona: 't_hi',
  privilegedPersona: 't_hi',
  anonKeepsMutation: false,
  mode,
  witnessMode: 'rbac_setup_free',
  baselineRead: null,
  secondaryFk: null,
  hopCredentialBindings: [],
  seedSlots: new Map(),
  anchor: null,
  factorySeed: null,
  auxCredMints: [],
  stepCredBindings: new Map(),
})

function ctxOf(
  log: HostFactLog,
  transport: LiveChoreographTransport,
  counters: VerifyTelemetryCounterEvent[],
  factory: WitnessEntityFactoryPort | null = null,
): RoundCtx {
  return {
    input: {
      sourceLog: log,
      exchangeIds: [],
      personas: personas(),
      transport,
      entityFactory: factory,
      oracle: RBAC,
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

const hit = (cs: VerifyTelemetryCounterEvent[], suffix: string) =>
  cs.some(c => c.counter.endsWith(suffix))

async function sendControl(
  ctx: RoundCtx,
  step: TraceStep,
  mode: TracePlan['mode'],
  persona = 't_hi',
) {
  const control = compileWith(step.tpl, [])
  return sendPrivilegedControl({
    ctx,
    plan: planOf(step, mode),
    persona,
    control,
    probe: control,
    upfrontControlBindings: [],
    salt: { step, idBindings: [], mutationBindings: [], canary: null, nonce: 'c0ffee29' },
  })
}

const reqPath = (r: CompileVariantResult): string => (r.ok ? r.request.path : '')

test('(a) tenant guard fails closed on an unknown tenant; only a varying JWT ref claim is a structural fallback', () => {
  const jwt = (claims: Record<string, string>) =>
    `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.c2lnbmF0dXJlYnl0ZXM`
  const viaJwt = (handle: string, claims: Record<string, string>) =>
    mk(handle, 'member', { tenantRef: null, secret: jwt({ appId: 'app-1', ...claims }) })
  const input = {
    personas: new Map([
      ['known', mk('known', 'owner')],
      ['blank', mk('blank', 'owner', { tenantRef: null })],
      ['blank2', mk('blank2', 'member', { tenantRef: '  ' })],
      ['jwt_a', viaJwt('jwt_a', { userId: 'u1', workspaceId: 'ws-7' })],
      ['jwt_b', viaJwt('jwt_b', { userId: 'u2', workspaceId: 'ws-7' })],
      ['jwt_x', viaJwt('jwt_x', { userId: 'u3', workspaceId: 'ws-9' })],
    ]),
  }
  const same = (a: string, b: string) => isSameTenantPrivilegedCandidate(input, a, b)
  assert.equal(same('blank', 'known'), false, 'candidate tenant unknown')
  assert.equal(same('known', 'blank'), false, 'terminal tenant unknown')
  assert.equal(same('blank', 'blank2'), false, 'both unknown never match')
  assert.equal(same('missing', 'known'), false, 'unknown persona')
  assert.equal(same('known', 'known'), true)
  assert.equal(same('jwt_a', 'jwt_b'), true, 'equal varying workspace ref claim')
  assert.equal(
    same('jwt_a', 'jwt_x'),
    false,
    'cross-workspace admin rejected (shared appId never counts)',
  )
  // A single-workspace vault: the claim never varies, so it is no provable boundary -> fail closed.
  const solo = { personas: new Map([...input.personas].filter(([k]) => k !== 'jwt_x')) }
  assert.equal(isSameTenantPrivilegedCandidate(solo, 'jwt_a', 'jwt_b'), false)
})

test('(b) non-delete RBAC collision never mints a sibling twin: the control only ever addresses the target', async () => {
  const log = new HostFactLog()
  const target = 'tm_7d3a90b2'
  const step = stepOf(log, 't_lo', 'POST', '/api/trpc/team.update', {
    json: { teamId: target, name: 'Alpha' },
  })
  const sent: Wire[] = []
  const transport = fakeTransport(req => {
    if (req.path === '/factory/create') return { status: 201, body: { ok: true } }
    return { status: 409, body: { error: { json: { message: 'conflict', code: -32009 } } } }
  }, sent)
  const kinds: string[] = []
  const factory: WitnessEntityFactoryPort = {
    async mintAndBind(_persona, kind) {
      kinds.push(kind)
      return { ok: true, handle: { entityId: 'tm_00000001', canary: 'c', createExchangeId: 'x' } }
    },
  }
  const counters: VerifyTelemetryCounterEvent[] = []
  const res = await sendControl(ctxOf(log, transport, counters, factory), step, 'write')
  assert.ok('ok' in res && res.failureCode === 'privileged_control_rejected', JSON.stringify(res))
  assert.equal(
    kinds.length,
    0,
    'no sibling twin minted (twin custody is delete-only in the kernel)',
  )
  assert.ok(!hit(counters, 'priv_control.sibling_entity_minted'))
  assert.ok(
    sent.length > 0 && sent.every(r => String(r.body ?? '').includes(target)),
    'never a sibling id',
  )
})

function readFixture(listOwner: string) {
  const log = new HostFactLog()
  stepOf(log, listOwner, 'GET', '/api/projects', undefined, { items: [{ id: FRESH, name: 'Own' }] })
  const step = stepOf(log, 't_lo', 'GET', `/api/projects/${STALE}`, undefined, { id: STALE })
  return { log, step }
}
const readHandler =
  (denyFresh = false): Handler =>
  req => {
    if (req.path.endsWith(`/${FRESH}`)) {
      return denyFresh
        ? { status: 403, body: { error: 'forbidden' } }
        : { status: 200, body: { id: FRESH } }
    }
    return { status: 404, body: { error: 'not_found' } }
  }

test('(c) stale-id privileged read control recovers via the privileged persona own list (control + probe rebound)', async () => {
  const { log, step } = readFixture('t_hi')
  const sent: Wire[] = []
  const counters: VerifyTelemetryCounterEvent[] = []
  const res = await sendControl(
    ctxOf(log, fakeTransport(readHandler(), sent), counters),
    step,
    'read',
  )
  assert.ok(!('ok' in res), JSON.stringify(res))
  assert.equal(res.fact.status, 200)
  assert.equal(reqPath(res.control), `/api/projects/${FRESH}`)
  assert.equal(reqPath(res.probe), `/api/projects/${FRESH}`, 'probe rebound onto the same fresh id')
  assert.equal(sent.length, 2, 'original control + exactly one recovery')
  assert.ok(hit(counters, 'priv_control_stale_read_id_recovered'))

  // Another persona's list is never the privileged persona's own fixture: fail closed, sub-coded.
  const other = readFixture('t_peer')
  const c2: VerifyTelemetryCounterEvent[] = []
  const res2 = await sendControl(
    ctxOf(other.log, fakeTransport(readHandler(), []), c2),
    other.step,
    'read',
  )
  assert.ok(
    'ok' in res2 && /priv_control_stale_read_id \(no fresh same-tenant id\)/.test(res2.detail),
  )
  assert.ok(hit(c2, 'priv_control_stale_read_id'))

  // Denied after the rebind: outranking persona -> role mismatch; a non-outranking one -> inverted persona.
  const denied = readFixture('t_hi')
  const res3 = await sendControl(
    ctxOf(denied.log, fakeTransport(readHandler(true), []), []),
    denied.step,
    'read',
  )
  assert.ok(
    'ok' in res3 && res3.detail.includes('priv_control_403_role_mismatch'),
    JSON.stringify(res3),
  )
  const inv = readFixture('t_peer')
  const res4 = await sendControl(
    ctxOf(
      inv.log,
      fakeTransport(() => ({ status: 403, body: { error: 'forbidden' } }), []),
      [],
    ),
    inv.step,
    'read',
    't_peer',
  )
  assert.ok(
    'ok' in res4 && res4.detail.includes('priv_control_inverted_persona'),
    JSON.stringify(res4),
  )
})

test('(d) GraphQL partial non-auth field error beside substantive data passes a read control; denials never', async () => {
  const log = new HostFactLog()
  const query = { query: 'query { team(id: "tm_1a2b3c4d") { id name stats { total } } }' }
  const step = stepOf(log, 't_lo', 'POST', '/graphql', query)
  const partial = (code: string) => ({
    status: 200,
    responseHeaders: json,
    rawResponseBody: JSON.stringify({
      data: { team: { id: 'tm_1a2b3c4d', name: 'Alpha', stats: null } },
      errors: [{ message: 'stats failed', path: ['team', 'stats'], extensions: { code } }],
    }),
  })
  assert.equal(isPrivControlOk(step, partial('BAD_USER_INPUT')), true)
  assert.equal(isPrivControlOk(step, partial('FORBIDDEN')), false, 'auth error is never tolerated')
  const empty = {
    ...partial('BAD_USER_INPUT'),
    rawResponseBody: '{"data":{"team":null},"errors":[{}]}',
  }
  assert.equal(isPrivControlOk(step, empty), false, 'no substantive data')
  const mutation = stepOf(log, 't_lo', 'POST', '/graphql', {
    query: 'mutation { renameTeam(id: "tm_1a2b3c4d", name: "B") { id name stats { total } } }',
  })
  assert.equal(isPrivControlOk(mutation, partial('BAD_USER_INPUT')), false, 'writes stay strict')

  const counters: VerifyTelemetryCounterEvent[] = []
  const transport = fakeTransport(() => {
    const p = partial('BAD_USER_INPUT')
    return { status: p.status, body: JSON.parse(p.rawResponseBody) }
  }, [])
  const res = await sendControl(ctxOf(log, transport, counters), step, 'read')
  assert.ok(!('ok' in res), JSON.stringify(res))
  assert.ok(hit(counters, 'priv_control_gql_partial_error'))
})

test('(e) canonicalizeReadbackTemplate aligns a teamId readback onto the terminal target with no setup target', () => {
  const log = new HostFactLog()
  const target = 'tm_8c1f20aa'
  const terminal = stepOf(log, 't_lo', 'POST', '/api/trpc/team.update', {
    json: { teamId: target, name: 'Alpha' },
  })
  const input = encodeURIComponent(JSON.stringify({ json: { teamId: 'tm_00b7e1dd' } }))
  const readback = stepOf(log, 't_hi', 'GET', `/api/trpc/team.get?input=${input}`)
  const none = new Set<string>()
  const args = { terminal, targetIds: [], anchoredIds: none, sameOpIds: none, scopeIds: none }
  const out = canonicalizeReadbackTemplate(readback, args)
  const values = out.tpl.tree.leaves.map(l => String(l.value))
  assert.ok(values.includes(target), JSON.stringify(values))
  assert.ok(!values.includes('tm_00b7e1dd'))
  // Scope ids never move, and an anchored readback is left untouched.
  const scoped = canonicalizeReadbackTemplate(readback, { ...args, scopeIds: new Set([target]) })
  assert.equal(scoped, readback)
  const anchored = canonicalizeReadbackTemplate(readback, {
    ...args,
    anchoredIds: new Set(['tm_00b7e1dd']),
  })
  assert.equal(anchored, readback)
})

const TEAM = 'tm_4e6b2a19'
type Rec = Partial<RecordedRequestExchange> &
  Pick<RecordedRequestExchange, 'exchangeId' | 'method' | 'pathAndQuery' | 'status'>
const rec = (r: Rec): RecordedRequestExchange => ({
  origin: ORIGIN,
  timestampMs: 1_700_000_000_000,
  requestHeaders: json,
  responseHeaders: json,
  ...r,
})
function rbacReadbackField(probeBody: Record<string, unknown>): string | undefined {
  const read = (id: string, name: string) =>
    rec({
      exchangeId: id,
      method: 'GET',
      pathAndQuery: `/api/teams/${TEAM}`,
      persona: 't_hi',
      status: 200,
      responseJson: { id: TEAM, name, members: [{ userId: 'usr_1f2e3d', role: 'owner' }] },
    })
  const patch = (
    id: string,
    persona: string | undefined,
    body: Record<string, unknown>,
    status: number,
  ) =>
    rec({
      exchangeId: id,
      method: 'PATCH',
      pathAndQuery: `/api/teams/${TEAM}`,
      ...(persona ? { persona } : {}),
      status,
      requestJson: body,
      requestBody: JSON.stringify(body),
      responseJson: status < 300 ? { id: TEAM, ...body } : { error: 'unauthorized' },
    })
  const operationKey = decodeProtocolRequest({
    origin: ORIGIN,
    method: 'PATCH',
    path: `/api/teams/${TEAM}`,
    headers: json,
    body: probeBody,
  }).operationKey
  let kernelIn: IntraTenantRbacInput | null = null
  evaluateLiveTenancyOrRbac({
    oracle: RBAC,
    recordedExchanges: [
      patch('priv', 't_hi', { name: 'owner-set' }, 200),
      read('before', 'owner-set'),
      patch('probe', 't_lo', probeBody, 200),
      read('after', 'member-set'),
      patch('anon', undefined, probeBody, 401),
    ],
    personas: personas(),
    terminalExchangeId: 'probe',
    controlExchangeId: 'anon',
    hostRolePremises: [
      {
        kind: 'whitebox_guard',
        hostVerified: true,
        operationKey,
        file: 'src/routes/teams.ts',
        line: 9,
        symbol: 'updateTeam',
        guardPattern: 'requireRole("owner")',
        requiredRole: 'owner',
        scope: 'target',
      },
    ],
    onRbacKernel: i => {
      kernelIn = i
    },
  })
  assert.ok(kernelIn, 'kernel evaluated')
  return (kernelIn as IntraTenantRbacInput).readbackField
}

test('(f) a joined members[].role readback does not misroute a non-role mutation to readbackField role', () => {
  assert.equal(rbacReadbackField({ name: 'member-set' }), undefined)
  assert.equal(
    rbacReadbackField({ name: 'member-set', role: 'admin' }),
    'role',
    'role mutation keeps role',
  )
})

test('non-lookup-key salt filter and Mode 4 marker-swap arms keep kernel markerSwapControl parity', () => {
  const log = new HostFactLog()
  const marker = 'kovo_rb_Q7m2Xc9Lp4Rt8Vw1Zy6Nb3'
  const body = { json: { teamId: TEAM, slug: TEAM, name: 'Alpha' } }
  const step = stepOf(log, 't_lo', 'POST', '/api/trpc/team.rename', body)
  const idBindings = [{ slotPath: 'body.json.teamId', value: TEAM }]
  const paths = (bs: { slotPath?: string }[]) => bs.map(b => b.slotPath)
  const salt = [
    { slotPath: 'body.json.teamId', value: 'x' },
    { slotPath: 'body.json.slug', value: 'x' },
    { slotPath: 'body.json.name', value: 'x' },
  ]
  assert.deepEqual(
    paths(nonLookupSaltBindings(step, idBindings, salt)),
    ['body.json.name'],
    'lookup keys kept',
  )

  const arms = compileMarkerSwapArms({
    step,
    idBindings,
    controlBase: [],
    probeBase: [],
    controlSalt: [
      { slotPath: 'body.json.name', value: 'Alpha kc0ffee29' },
      { slotPath: 'body.json.slug', value: `${TEAM}-kc0ffee29` },
    ],
    probeSalt: [
      { slotPath: 'body.json.name', value: `Alpha ${marker}` },
      { slotPath: 'body.json.slug', value: `${TEAM}-${marker}` },
    ],
    fallbackProbe: compileWith(step.tpl, []),
  })
  assert.ok(arms.control.ok && arms.probe.ok)
  const ex = (id: string, r: CompileVariantResult, persona: string): OracleExchangeLike => {
    const req = r.ok ? r.request : null
    return {
      exchangeId: id,
      origin: ORIGIN,
      method: 'POST',
      path: req?.path ?? '',
      requestHeaders: json,
      requestBody: String(req?.body ?? ''),
      status: 200,
      responseHeaders: json,
      responseBody: '{"result":{"data":{"json":{"ok":true}}}}',
      actorPersona: persona,
      actorTenant: 'tenant-1',
    } as OracleExchangeLike
  }
  const [c, p] = [ex('ctl', arms.control, 't_hi'), ex('prb', arms.probe, 't_lo')]
  const facts = buildOracleFactGraph([c, p]).exchangesById
  const cF = facts.get(oracleFactId(c))!
  const pF = facts.get(oracleFactId(p))!
  assert.equal(markerSwapControl(cF, pF, marker), true, 'arms differ only at the marker leaf')
  assert.ok(
    !String(arms.probe.ok && arms.probe.request.body).includes(`${TEAM}-`),
    'slug lookup key never swapped',
  )
})

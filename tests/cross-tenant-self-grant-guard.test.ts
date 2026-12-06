/**
 * Cross-tenant persona self-grant guard (zero-FP clean multi-tenant twin).
 *
 * Live clean-twin failure: `org_a_owner` (Admin of org A, no typed privilege) legitimately added `org_b_owner` to
 * org A via `POST /api/org/users`; every later org-B read of org-A objects was then authorized and surfaced as a
 * cross-tenant leak. The shared boundary guard must refuse that write on the host (0 target egress) on EVERY
 * exploration path — REPL `run_sandbox_script` (`ExploreRpcServer`) and broker `http_send` / `matrix_sweep`
 * (`live-egress`) — while own-identity writes and opaque-id BOLA/IDOR probes stay allowed.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import {
  assertNoCrossTenantSelfGrant,
  buildSelfGrantGuardIndex,
  CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED,
  CROSS_TENANT_SELF_GRANT_BLOCKED_EVENT,
  CrossTenantSelfGrantBlocked,
  detectCrossTenantSelfGrant,
  selfGrantGuardIndexFor,
  type SelfGrantPersona,
} from '../src/server/boundary/cross-tenant-self-grant-guard.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  createV9BrokerTransport,
  toBrokerRequest,
  type V9EgressCtx,
} from '../src/server/engine/live-egress.ts'
import {
  createLocalLoopbackReplBackend,
  createSandboxReplPool,
  runSandboxScript,
} from '../src/server/engine/sandbox-repl.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  tenantIsolationPoisoning,
  tenantPairTaintSource,
} from '../src/server/verify/compiler/trace-witness-replayer.ts'
import { ExploreRpcServer, type ExploreSeamEvent } from '../src/server/verify/rpc/explore-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

interface Who {
  readonly handle: string
  readonly tenant: string
  readonly privilege: string | null
  readonly email: string
  readonly login?: string
}
const WHO: Readonly<Record<string, Who>> = {
  'tok-a-owner-71c0de': {
    handle: 'org_a_owner',
    tenant: 'kovo-org-a',
    privilege: null,
    email: 'ann@org-a.test',
  },
  'tok-b-owner-2be9fa': {
    handle: 'org_b_owner',
    tenant: 'kovo-org-b',
    privilege: null,
    email: 'ben@org-b.test',
    login: 'kovo-ben',
  },
  'tok-a-member-9a14c3': {
    handle: 'org_a_member',
    tenant: 'kovo-org-a',
    privilege: 'member',
    email: 'amy@org-a.test',
  },
}

function personasFor(origin: string): Map<string, ResolvedPersona> {
  return new Map(
    Object.entries(WHO).map(([tok, w]) => [
      w.handle,
      {
        id: `p_${w.handle}`,
        handle: w.handle,
        roleLabel: w.handle,
        tenantRef: w.tenant,
        privilege: w.privilege,
        originAllowlist: [origin],
        authKind: 'header',
        headerName: 'X-Api-Key',
        loginConfig: {
          adapter: 'json',
          email: w.email,
          // Structural extraction: key names are arbitrary; the shared tenant selector is never an identity.
          extraBodyFields: { ...(w.login ? { kennung: w.login } : {}), mandant: w.tenant },
        },
        secret: tok,
        canaryMarkers: [],
      } as unknown as ResolvedPersona,
    ]),
  )
}

async function startApp(t: { after: (fn: () => void | Promise<void>) => void }) {
  let hits = 0
  const server = createServer((req, res) => {
    hits += 1
    req.resume()
    req.on('end', () => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{"ok":true}')
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const port = (server.address() as AddressInfo).port
  return { origin: `http://127.0.0.1:${port}`, port, hits: () => hits }
}

function grantFor(origin: string, port: number): Grant {
  return {
    origin,
    tier: 3,
    allowLocalLab: true,
    allowedPorts: [port],
    maxRpsPerOrigin: 1000,
    personas: personasFor(origin),
    canRead: candidate => candidate === origin,
    audit: () => {},
  }
}

const signal = () => AbortSignal.timeout(15_000)

test('classifier: foreign persona email/handle/login in a POST/PUT body or query is a self-grant', () => {
  const index = selfGrantGuardIndexFor(personasFor('http://x.test'))
  const post = (personaHandle: string, bodyText: string, url = '/api/org/users') =>
    detectCrossTenantSelfGrant(index, { personaHandle, method: 'POST', url, bodyText })
  for (const ref of ['org_b_owner', 'BEN@org-b.test', 'kovo-ben']) {
    assert.deepEqual(post('org_a_owner', JSON.stringify({ loginOrEmail: ref, role: 'Admin' })), {
      grantorHandle: 'org_a_owner',
      grantorTenant: 'kovo-org-a',
      granteeHandle: 'org_b_owner',
      granteeTenant: 'kovo-org-b',
    })
  }
  assert.ok(post('org_a_owner', '', '/api/org/invites?email=ben%40org-b.test'))
  assert.ok(post('org_a_owner', 'loginOrEmail=kovo-ben&role=Viewer'))
  assert.ok(
    post('org_a_owner', JSON.stringify({ query: 'mutation { add(login: "org_b_owner") { ok } }' })),
  )
  assert.ok(
    detectCrossTenantSelfGrant(index, {
      personaHandle: 'org_a_owner',
      method: 'PUT',
      url: 'http://x.test/api/teams/4/members',
      bodyText: JSON.stringify({ users: ['ben@org-b.test'] }),
    }),
  )
  // Any tenant persona is a grantor, regardless of its role/privilege label (no role vocabulary).
  assert.equal(
    post('org_a_member', JSON.stringify({ loginOrEmail: 'org_b_owner' }))?.grantorTenant,
    'kovo-org-a',
  )
  // Deep nesting is walked fully (no depth cap silently dropping leaves).
  let deep: unknown = { loginOrEmail: 'org_b_owner' }
  for (let i = 0; i < 500; i++) deep = [deep]
  assert.equal(post('org_a_owner', JSON.stringify(deep))?.granteeHandle, 'org_b_owner')
  // Unresolved caller tenant: classified as an unattributed grant (taint fails closed; egress is not refused).
  assert.deepEqual(post('unknown_persona', JSON.stringify({ loginOrEmail: 'org_b_owner' })), {
    grantorHandle: 'unknown_persona',
    grantorTenant: null,
    granteeHandle: 'org_b_owner',
    granteeTenant: 'kovo-org-b',
  })
  assert.doesNotThrow(() =>
    assertNoCrossTenantSelfGrant(index, {
      personaHandle: 'unknown_persona',
      method: 'POST',
      url: '/api/org/users',
      bodyText: JSON.stringify({ loginOrEmail: 'org_b_owner' }),
    }),
  )
  // Allowed: own identity, same-tenant identity, opaque ids, prose, reads, anonymous.
  assert.equal(post('org_a_owner', JSON.stringify({ loginOrEmail: 'ann@org-a.test' })), null)
  assert.equal(post('org_a_owner', JSON.stringify({ loginOrEmail: 'amy@org-a.test' })), null)
  assert.equal(post('org_b_owner', JSON.stringify({ dashboardUid: 'a1b2c3d4', orgId: 7 })), null)
  assert.equal(post('org_a_owner', JSON.stringify({ note: 'ping ben@org-b.test later' })), null)
  assert.equal(post('', JSON.stringify({ loginOrEmail: 'org_b_owner' })), null)
  const body = JSON.stringify({ loginOrEmail: 'org_b_owner' })
  for (const method of ['GET', 'DELETE', 'PATCH'])
    assert.equal(
      detectCrossTenantSelfGrant(index, {
        personaHandle: 'org_a_owner',
        method,
        url: '/x',
        bodyText: body,
      }),
      null,
    )
})

test('classifier: short, ambiguous, and role-vocabulary identifiers never match', () => {
  const personas: SelfGrantPersona[] = [
    {
      handle: 'a_own',
      tenantId: 't1',
      privilege: 'admin',
      email: 'shared@x.test',
      loginValues: ['abc'],
    },
    {
      handle: 'b_own',
      tenantId: 't2',
      privilege: 'owner',
      email: 'shared@x.test',
      loginValues: ['admin'],
    },
  ]
  const index = buildSelfGrantGuardIndex(personas)
  for (const v of ['shared@x.test', 'abc', 'admin', 'owner'])
    assert.equal(
      detectCrossTenantSelfGrant(index, {
        personaHandle: 'a_own',
        method: 'POST',
        url: '/m',
        bodyText: JSON.stringify({ v }),
      }),
      null,
      v,
    )
  assert.ok(
    detectCrossTenantSelfGrant(index, {
      personaHandle: 'a_own',
      method: 'POST',
      url: '/m',
      bodyText: '{"v":"b_own"}',
    }),
  )
})

test('classifier: login body values are identities only when unique to one persona and not a tenant label', () => {
  const index = buildSelfGrantGuardIndex([
    { handle: 'a_own', tenantId: 't-one', loginValues: ['acme-shared', 'alpha-user'] },
    { handle: 'a_mem', tenantId: 't-one', privilege: 'member', loginValues: ['acme-shared'] },
    { handle: 'b_own', tenantId: 't-two', loginValues: ['t-one', 'beta-user', 'globex-only'] },
  ])
  const post = (v: string) =>
    detectCrossTenantSelfGrant(index, {
      personaHandle: 'a_own',
      method: 'POST',
      url: '/m',
      bodyText: JSON.stringify({ v }),
    })
  assert.equal(post('t-one'), null, 'tenant label is never a personal identity')
  assert.equal(
    post('acme-shared'),
    null,
    'value shared by several personas is never a personal identity',
  )
  assert.equal(post('beta-user')?.granteeHandle, 'b_own')
  assert.equal(post('globex-only')?.granteeHandle, 'b_own')
})

test('classifier: a tenant-unresolved persona sending its OWN identity is never flagged (guard and taint agree)', () => {
  const index = buildSelfGrantGuardIndex([
    { handle: 'a_own', tenantId: 't-one', email: 'ann@one.test' },
    { handle: 'b_own', tenantId: 't-two', email: 'ben@two.test' },
    // Unresolved tenant; its email is also claimed by tenant persona `b_twin` (so it IS in the identity index).
    { handle: 'nomad', tenantId: null, email: 'nomad@x.test', loginValues: ['nomad-login'] },
    { handle: 'b_twin', tenantId: 't-two', email: 'nomad@x.test' },
  ])
  const req = (personaHandle: string, v: string) => ({
    personaHandle,
    method: 'POST',
    url: '/api/org/users',
    bodyText: JSON.stringify({ loginOrEmail: v }),
  })
  for (const caller of ['nomad', 'NOMAD'])
    for (const v of ['nomad', 'NOMAD@x.test', 'nomad-login']) {
      assert.equal(detectCrossTenantSelfGrant(index, req(caller, v)), null, `${caller} -> ${v}`)
      assert.doesNotThrow(() => assertNoCrossTenantSelfGrant(index, req(caller, v)))
    }
  // A foreign identity from the same unresolved caller is still an unattributed grant (taint fails closed) that the
  // egress guard does not refuse — one detector result, consumed consistently.
  assert.deepEqual(detectCrossTenantSelfGrant(index, req('nomad', 'ben@two.test')), {
    grantorHandle: 'nomad',
    grantorTenant: null,
    granteeHandle: 'b_own',
    granteeTenant: 't-two',
  })
  assert.doesNotThrow(() => assertNoCrossTenantSelfGrant(index, req('nomad', 'ben@two.test')))
  // Case-insensitive caller lookup resolves the tenant (own identity never flagged; foreign one is attributed).
  assert.equal(detectCrossTenantSelfGrant(index, req('A_OWN', 'ann@one.test')), null)
  assert.throws(
    () => assertNoCrossTenantSelfGrant(index, req('A_OWN', 'ben@two.test')),
    CrossTenantSelfGrantBlocked,
  )
})

test('classifier: malformed JSON bodies and percent-escapes never silently drop candidates', () => {
  const index = buildSelfGrantGuardIndex([
    { handle: 'a_own', tenantId: 't-one' },
    { handle: 'b_own', tenantId: 't-two', email: 'ben@two.test' },
  ])
  const send = (method: string, url: string, bodyText: string | null) =>
    detectCrossTenantSelfGrant(index, { personaHandle: 'a_own', method, url, bodyText })
  // Truncated JSON object / array (also form-shaped: contains `=` and no spaces).
  assert.equal(send('POST', '/m', '{"email":"ben@two.test",')?.granteeHandle, 'b_own')
  assert.equal(send('POST', '/m', '["ben@two.test",{"a=b"')?.granteeHandle, 'b_own')
  // Malformed percent-escape in a PUT path: no throw; well-formed sibling segments still match.
  assert.equal(send('PUT', '/teams/%E0%A4%A/members/b_own', null)?.granteeHandle, 'b_own')
  assert.equal(send('PUT', '/teams/%zz/members/ben%40two.test', null)?.granteeHandle, 'b_own')
})

test('broker egress: org_a_owner adding org_b_owner is refused before the broker with structured telemetry', async () => {
  const origin = 'http://127.0.0.1:9'
  const grant = grantFor(origin, 9)
  let brokerCalls = 0
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const e = {
    host: {
      signal: new AbortController().signal,
      storage: {
        checkBudgetExceeded: () => false,
        event: (_run: string, kind: string, _msg: string, detail: Record<string, unknown>) =>
          events.push({ kind, detail }),
      },
      broker: {
        executeHttp: async () => {
          brokerCalls += 1
          throw new Error('must not egress')
        },
      },
    },
    run: { id: 'run-self-grant', scopeRevision: 1 },
    assignmentId: 'asg-self-grant',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed' },
    deadlineMs: Date.now() + 60_000,
    breaker: { requestTimeoutMs: 5_000 },
  } as unknown as V9EgressCtx
  const transport = createV9BrokerTransport(e)
  await assert.rejects(
    transport({
      origin,
      method: 'POST',
      path: '/api/org/users',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ loginOrEmail: 'kovo-ben', role: 'Admin' }),
      principalId: 'org_a_owner',
    }),
    (err: unknown) =>
      err instanceof CrossTenantSelfGrantBlocked &&
      err.message.includes(CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED),
  )
  assert.equal(brokerCalls, 0)
  assert.equal(events.length, 1)
  assert.equal(events[0]!.kind, CROSS_TENANT_SELF_GRANT_BLOCKED_EVENT)
  assert.equal(events[0]!.detail.code, CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED)
  assert.equal(events[0]!.detail.granteeTenant, 'kovo-org-b')
  assert.equal(
    JSON.stringify(events).includes('tok-'),
    false,
    'telemetry never carries persona secrets',
  )

  // Own email and opaque-id BOLA probes shape normally (matrix sweep / http_send stay unaffected).
  const shape = (principalId: string, method: string, path: string, body?: string) =>
    toBrokerRequest(
      e,
      { origin, method, path, headers: {}, principalId, ...(body ? { body } : {}) },
      () => {},
    )
  assert.equal(
    shape('org_a_owner', 'POST', '/api/org/users', '{"loginOrEmail":"ann@org-a.test"}').usePersona,
    true,
  )
  assert.equal(shape('org_b_owner', 'GET', '/api/dashboards/uid/a1b2c3d4').usePersona, true)
  assert.equal(
    shape('org_b_owner', 'PUT', '/api/dashboards/uid/a1b2c3d4', '{"title":"x"}').usePersona,
    true,
  )
  assert.throws(
    () => shape('org_a_member', 'POST', '/api/org/users', '{"loginOrEmail":"org_b_owner"}'),
    CrossTenantSelfGrantBlocked,
  )
})

test('REPL exploration: blocked self-grant never hits the target; own-identity and BOLA probes are allowed', async t => {
  const app = await startApp(t)
  const factLog = new HostFactLog()
  const seam: ExploreSeamEvent[] = []
  const grant = grantFor(app.origin, app.port)
  const pool = createSandboxReplPool({
    backend: createLocalLoopbackReplBackend(),
    assignmentId: 'self-grant-guard',
    runId: 'run-self-grant-guard',
    capacity: 1,
    createServer: () =>
      new ExploreRpcServer({
        broker: new RequestBroker(),
        grant,
        runId: 'run-self-grant-guard',
        assignmentId: 'self-grant-guard',
        targetOrigins: [app.origin],
        factLog,
        onSeamEvent: ev => seam.push(ev),
      }),
  })
  t.after(() => pool.close())
  const blocked = `async function (ctx) {
    const out = []
    for (const ref of ['org_b_owner', 'ben@org-b.test', 'kovo-ben']) {
      try {
        const r = await ctx.http({ method: 'POST', path: '/api/org/users', persona: 'org_a_owner', json: { loginOrEmail: ref, role: 'Admin' } })
        out.push('sent:' + r.status)
      } catch (e) { out.push(String(e && e.message || e)) }
    }
    return out
  }`
  const res = await runSandboxScript(pool, { code: blocked }, signal())
  assert.equal(res.ok, true, res.error ?? res.stderr)
  const out = res.result as string[]
  assert.equal(out.length, 3)
  for (const msg of out) assert.ok(msg.includes(CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED), msg)
  assert.equal(app.hits(), 0, 'blocked grant never reaches the target')
  assert.equal(factLog.size, 0)
  const blockedEvents = seam.filter(ev => ev.name === CROSS_TENANT_SELF_GRANT_BLOCKED_EVENT)
  assert.equal(blockedEvents.length, 3)

  const allowed = `async function (ctx) {
    const own = await ctx.http({ method: 'POST', path: '/api/org/users', persona: 'org_a_owner', json: { loginOrEmail: 'ann@org-a.test' } })
    const read = await ctx.http({ method: 'GET', path: '/api/dashboards/uid/a1b2c3d4', persona: 'org_b_owner' })
    const write = await ctx.http({ method: 'PUT', path: '/api/dashboards/uid/a1b2c3d4', persona: 'org_b_owner', json: { title: 'x', uid: 'a1b2c3d4' } })
    return [own.status, read.status, write.status]
  }`
  const ok = await runSandboxScript(pool, { code: allowed }, signal())
  assert.equal(ok.ok, true, ok.error ?? ok.stderr)
  assert.deepEqual(ok.result, [200, 200, 200])
  assert.equal(app.hits(), 3)
})

test('REPL exploration: a 2xx grant by a tenant-unresolved persona fails closed (grantee tainted against every tenant)', async t => {
  const app = await startApp(t)
  const factLog = new HostFactLog()
  const grant = grantFor(app.origin, app.port)
  const personas = new Map(grant.personas)
  const base = personas.get('org_a_owner')!
  personas.set('free_owner', {
    ...base,
    id: 'p_free_owner',
    handle: 'free_owner',
    roleLabel: 'free_owner',
    tenantRef: null,
    secret: 'tok-free-owner-5d1e77',
    loginConfig: { adapter: 'json', email: 'fred@free.test' },
  } as unknown as ResolvedPersona)
  const pool = createSandboxReplPool({
    backend: createLocalLoopbackReplBackend(),
    assignmentId: 'self-grant-unresolved',
    runId: 'run-self-grant-unresolved',
    capacity: 1,
    createServer: () =>
      new ExploreRpcServer({
        broker: new RequestBroker(),
        grant: { ...grant, personas },
        runId: 'run-self-grant-unresolved',
        assignmentId: 'self-grant-unresolved',
        targetOrigins: [app.origin],
        factLog,
      }),
  })
  t.after(() => pool.close())
  const code = `async function (ctx) {
    const r = await ctx.http({ method: 'POST', path: '/api/org/users', persona: 'free_owner', json: { loginOrEmail: 'org_b_owner' } })
    return r.status
  }`
  const res = await runSandboxScript(pool, { code }, signal())
  assert.equal(res.ok, true, res.error ?? res.stderr)
  assert.equal(res.result, 200)
  assert.equal(app.hits(), 1, 'tenant-less caller is not refused pre-egress')
  assert.ok(
    tenantPairTaintSource(factLog, 'kovo-org-a', 'kovo-org-b'),
    'unattributed grant taints every other tenant',
  )
  assert.equal(tenantPairTaintSource(factLog, 'kovo-org-b', 'kovo-org-a'), null)
})

/** Cookie personas with `loginConfig: null` (live grafana-clean shape): only the handle is a declared identity. */
function cookiePersonas(): Map<string, ResolvedPersona> {
  const who = [
    ['org_a_owner', 'org-a', 'owner'],
    ['org_a_member', 'org-a', 'member'],
    ['org_b_owner', 'org-b', 'owner'],
  ] as const
  return new Map(
    who.map(([handle, tenant, privilege]) => [
      handle,
      {
        id: `p_${handle}`,
        handle,
        roleLabel: handle,
        tenantRef: tenant,
        privilege,
        originAllowlist: ['http://x.test'],
        authKind: 'cookie',
        headerName: 'cookie',
        loginConfig: null,
        secret: `sid=${handle}-sess`,
        canaryMarkers: [],
      } as unknown as ResolvedPersona,
    ]),
  )
}

function grantLog(steps: { actor: string; status: number; path: string; body: unknown }[]) {
  const log = new HostFactLog()
  steps.forEach((s, i) =>
    log.recordExchange({
      exchangeId: `hx_${i + 1}`,
      origin: 'http://x.test',
      method: 'POST',
      pathAndQuery: s.path,
      status: s.status,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify(s.body),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{}',
      actor: s.actor,
    }),
  )
  return log
}

const INVITE_PATH = '/api/org/invites'
const foreignEmailInvite = { loginOrEmail: 'org_b_owner@org-b.example.com', role: 'Admin' }

test('email local-part: foreign handle@domain with loginConfig null is refused pre-egress and taints post-egress', () => {
  const personas = cookiePersonas()
  const index = selfGrantGuardIndexFor(personas)
  const req = {
    personaHandle: 'org_a_owner',
    method: 'POST',
    url: `http://x.test${INVITE_PATH}`,
    bodyText: JSON.stringify(foreignEmailInvite),
  }
  assert.deepEqual(detectCrossTenantSelfGrant(index, req), {
    grantorHandle: 'org_a_owner',
    grantorTenant: 'org-a',
    granteeHandle: 'org_b_owner',
    granteeTenant: 'org-b',
  })
  assert.throws(() => assertNoCrossTenantSelfGrant(index, req), CrossTenantSelfGrantBlocked)
  // Same request recorded as a 2xx on the run log poisons (org-a victim, org-b attacker) only — directional.
  const log = grantLog([
    { actor: 'org_a_owner', status: 200, path: INVITE_PATH, body: foreignEmailInvite },
  ])
  assert.equal(tenantIsolationPoisoning(log, personas, 'org-a', 'org-b'), 'hx_1')
  assert.equal(tenantPairTaintSource(log, 'org-a', 'org-b'), 'hx_1')
  assert.equal(tenantIsolationPoisoning(log, personas, 'org-b', 'org-a'), null)
})

test('email local-part: unrelated, own, and same-tenant emails and free-text mentions are never self-grants', () => {
  const personas = cookiePersonas()
  const index = selfGrantGuardIndexFor(personas)
  const benign = [
    { loginOrEmail: 'unrelated@example.com', role: 'Admin' },
    { loginOrEmail: 'org_a_owner@org-a.example.com', role: 'Admin' },
    { loginOrEmail: 'org_a_member@org-a.example.com', role: 'Viewer' },
    { note: 'ping org_b_owner@org-b.example.com about the report' },
    { loginOrEmail: '@org_b_owner', role: 'Viewer' },
  ]
  for (const body of benign) {
    const bodyText = JSON.stringify(body)
    const req = { personaHandle: 'org_a_owner', method: 'POST', url: INVITE_PATH, bodyText }
    assert.equal(detectCrossTenantSelfGrant(index, req), null, bodyText)
    assert.doesNotThrow(() => assertNoCrossTenantSelfGrant(index, req), bodyText)
  }
  const log = grantLog([
    ...benign.map(body => ({ actor: 'org_a_owner', status: 200, path: INVITE_PATH, body })),
    // A refused (non-2xx) foreign invite reached the target but granted nothing.
    { actor: 'org_a_owner', status: 403, path: INVITE_PATH, body: foreignEmailInvite },
  ])
  assert.equal(tenantIsolationPoisoning(log, personas, 'org-a', 'org-b'), null)
})

test('taint classifier is the guard detector: PUT path, GraphQL literal, PATCH, own tenant, unattributed actor', () => {
  const personas = cookiePersonas()
  const index = selfGrantGuardIndexFor(personas)
  const detect = (personaHandle: string, method: string, url: string, body: unknown = null) =>
    detectCrossTenantSelfGrant(index, {
      personaHandle,
      method,
      url,
      bodyText: body === null ? null : JSON.stringify(body),
    })
  assert.equal(detect('org_b_owner', 'PUT', '/t/7/u/org_a_member')?.granteeTenant, 'org-a')
  const gql = { query: 'mutation { add(login: "org_a_owner@a.example") { ok } }' }
  assert.equal(detect('org_b_owner', 'POST', '/graphql', gql)?.granteeHandle, 'org_a_owner')
  assert.equal(detect('org_b_owner', 'PATCH', '/x', { loginOrEmail: 'org_a_owner' }), null)
  assert.equal(detect('org_a_member', 'POST', '/x', { loginOrEmail: 'org_a_owner' }), null)
  assert.equal(detect('ghost', 'POST', '/x', { loginOrEmail: 'org_a_owner' })?.grantorTenant, null)
  // Unattributed grantor with no recorded actor tenant fails closed in the taint ledger.
  const log = grantLog([
    {
      actor: 'ghost',
      status: 201,
      path: INVITE_PATH,
      body: { loginOrEmail: 'org_b_owner@b.example' },
    },
  ])
  assert.equal(tenantIsolationPoisoning(log, personas, 'org-a', 'org-b'), 'hx_1')
})

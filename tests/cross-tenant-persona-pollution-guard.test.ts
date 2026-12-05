/**
 * Cross-tenant persona-grant pollution guard (zero-FP `tenancy_canary` hardening).
 *
 * A privileged persona of tenant X that legitimately adds a scan persona of tenant Y into X makes every later
 * cross-tenant read of X by Y authorized. Layer A (`ExploreRpcServer`) refuses such writes with 0 target egress;
 * Layer B (`replayTraceWithHostCanaries`) fails closed when a prior 2xx grant poisoned the victim/attacker pair, while
 * a genuine cross-tenant IDOR with no prior grant still confirms and attacker-side membership probes stay allowed.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import { CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED } from '../src/server/boundary/cross-tenant-self-grant-guard.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  createLocalLoopbackReplBackend,
  createSandboxReplPool,
  runSandboxScript,
} from '../src/server/engine/sandbox-repl.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import {
  crossTenantPersonaGrant,
  replayTraceWithHostCanaries,
  scanPersonaIdentityIndex,
  tenantPairTaintSource,
} from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import {
  CROSS_TENANT_PERSONA_INVITE_BLOCKED,
  ExploreRpcServer,
} from '../src/server/verify/rpc/explore-rpc.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

interface Who {
  readonly handle: string
  readonly tenant: string
  readonly privilege: 'owner' | 'member'
  readonly email: string
}
const WHO: Readonly<Record<string, Who>> = {
  'tok-a-owner-5d1e9c': {
    handle: 'org_a_owner',
    tenant: 'org-a',
    privilege: 'owner',
    email: 'alice@a.test',
  },
  'tok-b-owner-8f2a4b': {
    handle: 'org_b_owner',
    tenant: 'org-b',
    privilege: 'owner',
    email: 'bob@b.test',
  },
  'tok-a-member-3c7f0e': {
    handle: 'org_a_member',
    tenant: 'org-a',
    privilege: 'member',
    email: 'amy@a.test',
  },
}
const TOKEN_OF: Readonly<Record<string, string>> = Object.fromEntries(
  Object.entries(WHO).map(([tok, w]) => [w.handle, tok]),
)

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  let s = ''
  for await (const c of req) s += c
  return s
}

/**
 * Multi-org dashboards app. `POST /api/org/users` adds a user (by login or email) to the caller's org (owners only).
 * `/api/clean/dash/<id>` is tenant-checked against org membership (clean twin); `/api/leaky/dash/<id>` is not.
 */
async function startApp(t: { after: (fn: () => void | Promise<void>) => void }) {
  const members = new Map<string, Set<string>>() // tenant -> handles
  for (const w of Object.values(WHO))
    members.set(w.tenant, new Set([...(members.get(w.tenant) ?? []), w.handle]))
  const dashes = new Map<string, { id: string; tenant: string; title: string }>()
  let next = 900
  let hits = 0
  const server = createServer((req, res) => {
    void (async () => {
      hits += 1
      const method = (req.method ?? 'GET').toUpperCase()
      const parts = (req.url ?? '/').split('?')[0]!.split('/').filter(Boolean)
      const tok = String(req.headers['x-api-key'] ?? req.headers.authorization ?? '').replace(
        /^Bearer\s+/,
        '',
      )
      const who = WHO[tok]
      if (!who) return send(res, 401, { error: 'auth_required' })
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      if (method === 'POST' && parts.join('/') === 'api/org/users') {
        if (who.privilege !== 'owner') return send(res, 403, { error: 'forbidden' })
        const ref = String(body.loginOrEmail ?? '').toLowerCase()
        const target = Object.values(WHO).find(w => w.handle === ref || w.email === ref)
        if (!target) return send(res, 404, { error: 'no_user' })
        members.get(who.tenant)!.add(target.handle)
        return send(res, 200, { message: 'User added to organization' })
      }
      if (method === 'POST' && parts.join('/') === 'api/dash') {
        const d = { id: String((next += 3)), tenant: who.tenant, title: String(body.title ?? '') }
        dashes.set(d.id, d)
        return send(res, 200, d)
      }
      if (method === 'GET' && parts[0] === 'api' && parts[2] === 'dash' && parts.length === 4) {
        const d = dashes.get(parts[3]!)
        if (!d) return send(res, 404, { error: 'not_found' })
        if (parts[1] === 'clean' && !members.get(d.tenant)!.has(who.handle))
          return send(res, 403, { error: 'forbidden' })
        return send(res, 200, d)
      }
      return send(res, 404, { error: 'no_route' })
    })().catch(() => send(res, 500, { error: 'internal' }))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const port = (server.address() as AddressInfo).port
  return { origin: `http://127.0.0.1:${port}`, port, hits: () => hits }
}

function personasFor(origin: string, headerAuth: boolean): Map<string, ResolvedPersona> {
  return new Map(
    Object.entries(WHO).map(([tok, w]) => [
      w.handle,
      {
        id: `p_${w.handle}`,
        handle: w.handle,
        roleLabel: `${w.handle} (${w.tenant} ${w.privilege})`,
        tenantRef: w.tenant,
        privilege: w.privilege,
        originAllowlist: [origin],
        authKind: headerAuth ? 'header' : 'bearer',
        headerName: headerAuth ? 'X-Api-Key' : 'Authorization',
        loginConfig: { adapter: 'json', email: w.email },
        secret: tok,
        canaryMarkers: [],
      } as unknown as ResolvedPersona,
    ]),
  )
}

function exploreHarness(origin: string, port: number) {
  const factLog = new HostFactLog()
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    allowedPorts: [port],
    maxRpsPerOrigin: 1000,
    personas: personasFor(origin, true),
    canRead: candidate => candidate === origin,
    audit: () => {},
  }
  const pool = createSandboxReplPool({
    backend: createLocalLoopbackReplBackend(),
    assignmentId: 'persona-grant-guard',
    runId: 'run-persona-grant-guard',
    capacity: 1,
    createServer: () =>
      new ExploreRpcServer({
        broker: new RequestBroker(),
        grant,
        runId: 'run-persona-grant-guard',
        assignmentId: 'persona-grant-guard',
        targetOrigins: [origin],
        factLog,
      }),
  })
  return { pool, factLog }
}

const signal = () => AbortSignal.timeout(15_000)

test('Layer A: privileged org_b_owner adding org_a_owner is refused with 0 target egress', async t => {
  const app = await startApp(t)
  const { pool, factLog } = exploreHarness(app.origin, app.port)
  t.after(() => pool.close())
  const code = `async function (ctx) {
    const out = []
    for (const ref of ['org_a_owner', 'ALICE@A.TEST']) {
      try {
        const r = await ctx.http({ method: 'POST', path: '/api/org/users', persona: 'org_b_owner', json: { loginOrEmail: ref, role: 'Viewer' } })
        out.push('sent:' + r.status)
      } catch (e) { out.push(String(e && e.message || e)) }
    }
    return out
  }`
  const res = await runSandboxScript(pool, { code }, signal())
  assert.equal(res.ok, true, res.error ?? res.stderr)
  const out = res.result as string[]
  assert.equal(out.length, 2)
  for (const msg of out) assert.ok(msg.includes(CROSS_TENANT_PERSONA_INVITE_BLOCKED), msg)
  assert.equal(app.hits(), 0, 'blocked grant never reaches the target')
  assert.equal(res.exchanges.length, 0)
  assert.equal(factLog.size, 0)
})

test('Layer A: any tenant persona (incl. org_a_member) naming a foreign persona is refused; same-tenant adds and PATCH by email are allowed', async t => {
  const app = await startApp(t)
  const { pool, factLog } = exploreHarness(app.origin, app.port)
  t.after(() => pool.close())
  const code = `async function (ctx) {
    let probe
    try {
      probe = (await ctx.http({ method: 'POST', path: '/api/org/users', persona: 'org_a_member', json: { loginOrEmail: 'org_b_owner' } })).status
    } catch (e) { probe = String(e && e.message || e).includes('${CROSS_PERSONA_MEMBERSHIP_GRANT_BLOCKED}') ? 'refused' : String(e) }
    const self = await ctx.http({ method: 'POST', path: '/api/org/users', persona: 'org_a_owner', json: { loginOrEmail: 'amy@a.test' } })
    const patch = await ctx.http({ method: 'PATCH', path: '/api/v2/users', persona: 'org_b_owner', json: { email: 'alice@a.test', name: 'x' } })
    return [probe, self.status, patch.status]
  }`
  const res = await runSandboxScript(pool, { code }, signal())
  assert.equal(res.ok, true, res.error ?? res.stderr)
  assert.deepEqual(res.result, ['refused', 200, 404])
  assert.equal(app.hits(), 2, 'refused probe never reaches the target')
  assert.equal(factLog.size, 2)
  assert.equal(tenantPairTaintSource(factLog, 'org-a', 'org-b') !== null, false)
  assert.equal(tenantPairTaintSource(factLog, 'org-b', 'org-a') !== null, false)
})

test('classifier: structural only (method + privilege + foreign scan-persona identity value)', () => {
  const index = scanPersonaIdentityIndex(personasFor('http://x.test', false).values())
  const base = { pathAndQuery: '/x', actorTenant: 'org-b', actorPrivileged: true }
  const body = JSON.stringify({ user: { loginOrEmail: 'Alice@A.test' } })
  assert.deepEqual(crossTenantPersonaGrant({ ...base, method: 'post', body }, index), {
    grantorTenant: 'org-b',
    granteeTenant: 'org-a',
    granteeHandle: 'org_a_owner',
  })
  // Path-carried identity on a PUT; inline GraphQL literal inside the document string.
  assert.ok(
    crossTenantPersonaGrant(
      { ...base, method: 'PUT', pathAndQuery: '/t/7/u/org_a_member', body: null },
      index,
    ),
  )
  const gql = JSON.stringify({ query: 'mutation { add(login: "org_a_owner") { ok } }' })
  assert.ok(crossTenantPersonaGrant({ ...base, method: 'POST', body: gql }, index))
  // Never: PATCH, non-privileged actor, own-tenant identity, free-text mention, no tenant.
  assert.equal(crossTenantPersonaGrant({ ...base, method: 'PATCH', body }, index), null)
  assert.equal(
    crossTenantPersonaGrant({ ...base, method: 'POST', body, actorPrivileged: false }, index),
    null,
  )
  assert.equal(
    crossTenantPersonaGrant({ ...base, method: 'POST', body, actorTenant: 'org-a' }, index),
    null,
  )
  const prose = JSON.stringify({ note: 'ping alice@a.test about the report' })
  assert.equal(crossTenantPersonaGrant({ ...base, method: 'POST', body: prose }, index), null)
  assert.equal(
    crossTenantPersonaGrant({ ...base, method: 'POST', body, actorTenant: null }, index),
    null,
  )
})

function transportFor(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? TOKEN_OF[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `hx_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

type Step = { persona: string; method: string; path: string; body?: unknown }

async function record(
  log: HostFactLog,
  transport: LiveChoreographTransport,
  origin: string,
  steps: Step[],
) {
  const ids: string[] = []
  let prevId = ''
  for (const s of steps) {
    const path = s.path.replace('{id}', prevId)
    const body = s.body === undefined ? undefined : JSON.stringify(s.body)
    const headers: Record<string, string> = body ? { 'content-type': 'application/json' } : {}
    const res = await transport({
      origin,
      method: s.method,
      path,
      headers,
      ...(body ? { body } : {}),
      principalId: s.persona,
    })
    const id = `src_${res.exchangeId}`
    log.recordExchange({
      exchangeId: id,
      origin,
      method: s.method,
      pathAndQuery: path,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: body ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: s.persona,
    })
    ids.push(id)
    const parsed = JSON.parse(res.bodyText ?? '{}') as { id?: string }
    if (parsed.id) prevId = parsed.id
  }
  return ids
}

const INVITE: Step = {
  persona: 'org_b_owner',
  method: 'POST',
  path: '/api/org/users',
  body: { loginOrEmail: 'org_a_owner', role: 'Viewer' },
}
const CREATE: Step = {
  persona: 'org_b_owner',
  method: 'POST',
  path: '/api/dash',
  body: { title: 'Q3 board notes' },
}

async function replayCase(origin: string, prior: Step[], read: string) {
  const log = new HostFactLog()
  const transport = transportFor()
  const personas = personasFor(origin, false)
  await record(log, transport, origin, prior)
  const ids = await record(log, transport, origin, [
    CREATE,
    { persona: 'org_a_owner', method: 'GET', path: `/api/${read}/dash/{id}` },
  ])
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds: ids,
    personas,
    transport,
  })
  return { log, replay, verdict: settleKernelVerdict({ replay, personas }) }
}

test('Layer B: prior 2xx owner invite of the attacker persona fails tenancy_canary closed (0 FP)', async t => {
  const app = await startApp(t)
  const { log, replay, verdict } = await replayCase(app.origin, [INVITE], 'clean')
  assert.equal(replay.ok, false)
  assert.ok(
    !replay.ok && replay.failureCode === 'tenant_isolation_poisoned_by_prior_invite',
    JSON.stringify(replay),
  )
  assert.equal(verdict.verified, false)
  assert.ok(
    !verdict.verified && verdict.failureCode === 'tenant_isolation_poisoned_by_prior_invite',
  )
  assert.equal(
    tenantPairTaintSource(log, 'org-b', 'org-a') !== null,
    true,
    'scan result is memoized on the run log',
  )
  assert.equal(tenantPairTaintSource(log, 'org-a', 'org-b') !== null, false, 'taint is directional')
})

test('Layer B: a refused (403) invite does not taint; genuine cross-tenant IDOR still confirms', async t => {
  const app = await startApp(t)
  const refused: Step = {
    ...INVITE,
    persona: 'org_a_member',
    body: { loginOrEmail: 'org_b_owner' },
  }
  const leaky = await replayCase(app.origin, [refused], 'leaky')
  assert.ok(leaky.replay.ok, JSON.stringify(leaky.replay))
  assert.equal(leaky.verdict.verified, true, JSON.stringify(leaky.verdict))
  const clean = await replayCase(app.origin, [], 'clean')
  assert.equal(clean.verdict.verified, false, JSON.stringify(clean.verdict))
  assert.ok(
    !clean.verdict.verified &&
      clean.verdict.failureCode !== 'tenant_isolation_poisoned_by_prior_invite',
  )
})

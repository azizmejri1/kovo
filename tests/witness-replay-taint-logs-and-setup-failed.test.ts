/**
 * Witness-replay guards (hermetic loopback app):
 * 1. Mode D taint logs — a script witness fallback replays from a FRESH transcript log, so a prior 2xx cross-tenant
 *    invite recorded only in the session's `deps.factLog` must still fail `tenant_isolation_poisoned_by_prior_invite`
 *    (0 FP); with no invite in either log a genuine cross-tenant leak still confirms.
 * 2. Replayed `victim_setup` fail-fast — a recorded 201 create that the replay round sees refused (403 / 400) fails
 *    `victim_setup_failed` (HTTP status + operationKey) instead of probing a nonexistent entity.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { nextHintFor } from '../src/server/verify/compiler/trace-to-kernel.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

interface Who {
  readonly handle: string
  readonly tenant: string
  readonly email: string
}
const WHO: Readonly<Record<string, Who>> = {
  'tok-a-owner-71c2': { handle: 'org_a_owner', tenant: 'org-a', email: 'alice@a.test' },
  'tok-b-owner-94d0': { handle: 'org_b_owner', tenant: 'org-b', email: 'bob@b.test' },
}
const TOKEN_OF: Readonly<Record<string, string>> = Object.fromEntries(
  Object.entries(WHO).map(([tok, w]) => [w.handle, tok]),
)
const TENANT_OF = (handle: string) => Object.values(WHO).find(w => w.handle === handle)!.tenant

function reply(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  let s = ''
  for await (const c of req) s += c
  return s
}

/** Tasks app: `/api/leaky/tasks/<id>` skips the tenant check; `setupStatus` (when set) refuses every later create. */
async function startApp(t: { after: (fn: () => void | Promise<void>) => void }) {
  const tasks = new Map<string, { id: string; tenant: string; title: string }>()
  const state = { setupStatus: 0, next: 400 }
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const parts = (req.url ?? '/').split('?')[0]!.split('/').filter(Boolean)
      const tok = String(req.headers.authorization ?? '').replace(/^Bearer\s+/, '')
      const who = WHO[tok]
      if (!who) return reply(res, 401, { error: 'auth_required' })
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      const route = parts.join('/')
      if (method === 'POST' && route === 'api/org/users')
        return reply(res, 200, { message: 'User added to organization' })
      if (method === 'POST' && route === 'api/tasks') {
        if (state.setupStatus) return reply(res, state.setupStatus, { error: 'refused' })
        const task = {
          id: String((state.next += 7)),
          tenant: who.tenant,
          title: String(body.title ?? ''),
        }
        tasks.set(task.id, task)
        return reply(res, 201, task)
      }
      if (
        parts[0] === 'api' &&
        parts[1] === 'leaky' &&
        parts[2] === 'tasks' &&
        parts.length === 4
      ) {
        const task = tasks.get(parts[3]!)
        if (!task) return reply(res, 404, { error: 'not_found' })
        if (method === 'PATCH') task.title = String(body.title ?? task.title)
        return reply(res, 200, task)
      }
      return reply(res, 404, { error: 'no_route' })
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const port = (server.address() as AddressInfo).port
  return { origin: `http://127.0.0.1:${port}`, state }
}

function personasFor(origin: string): Map<string, ResolvedPersona> {
  return new Map(
    Object.entries(WHO).map(([tok, w]) => [
      w.handle,
      {
        id: `p_${w.handle}`,
        handle: w.handle,
        roleLabel: `${w.handle} (${w.tenant} owner)`,
        tenantRef: w.tenant,
        privilege: 'owner',
        originAllowlist: [origin],
        authKind: 'bearer',
        headerName: 'Authorization',
        loginConfig: { adapter: 'json', email: w.email },
        secret: tok,
        canaryMarkers: [],
      } as unknown as ResolvedPersona,
    ]),
  )
}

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
  prefix: string,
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
    const id = `${prefix}_${res.exchangeId}`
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
      actorTenant: TENANT_OF(s.persona),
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
  path: '/api/tasks/',
  body: { title: 'Quarterly vendor review notes' },
}
const READ: Step = { persona: 'org_a_owner', method: 'GET', path: '/api/leaky/tasks/{id}' }
const WRITE: Step = {
  persona: 'org_a_owner',
  method: 'PATCH',
  path: '/api/leaky/tasks/{id}',
  body: { title: 'Rescheduled planning sync' },
}
const VICTIM_READ: Step = { persona: 'org_b_owner', method: 'GET', path: '/api/leaky/tasks/{id}' }

/** Mode D: the script transcript (fresh log) holds create + leak; the session log optionally holds the prior invite. */
async function runModeD(origin: string, priorInvite: boolean) {
  const transport = transportFor()
  const personas = personasFor(origin)
  const sessionLog = new HostFactLog()
  if (priorInvite) await record(sessionLog, transport, origin, [INVITE], 'sess')
  const scriptLog = new HostFactLog()
  const ids = await record(scriptLog, transport, origin, [CREATE, READ], 'sx')
  return executeVerifyFinding(
    {
      script: 'export default async (ctx) => { await ctx.http({ method: "GET", path: "/api/x" }) }',
    },
    {
      factLog: sessionLog,
      personas,
      transport,
      allowedOrigins: [origin],
      runScriptProof: async () => ({
        confirmed: false,
        reason: 'claims_missing',
        failedStage: 'missing_victim_seed',
        witnessFallback: { factLog: scriptLog, exchangeIds: ids },
      }),
    },
  )
}

test('Mode D fallback scans the session log — a prior 2xx invite poisons the fresh transcript (0 FP)', async t => {
  const app = await startApp(t)
  const poisoned = await runModeD(app.origin, true)
  assert.equal(poisoned.mode, 'D')
  assert.ok(
    !poisoned.verified && poisoned.failureCode === 'tenant_isolation_poisoned_by_prior_invite',
    JSON.stringify(poisoned),
  )
  const genuine = await runModeD(app.origin, false)
  assert.equal(genuine.verified, true, JSON.stringify(genuine))
  assert.equal(genuine.mode, 'D')
})

test('replayer taintLogs — invite only in a taint log rejects; sourceLog alone stays scoped', async t => {
  const app = await startApp(t)
  const transport = transportFor()
  const personas = personasFor(app.origin)
  const sessionLog = new HostFactLog()
  await record(sessionLog, transport, app.origin, [INVITE], 'sess')
  const freshLog = new HostFactLog()
  const ids = await record(freshLog, transport, app.origin, [CREATE, READ], 'sx')
  const base = { sourceLog: freshLog, exchangeIds: ids, personas, transport }
  const tainted = await replayTraceWithHostCanaries({ ...base, taintLogs: [sessionLog] })
  assert.ok(
    !tainted.ok && tainted.failureCode === 'tenant_isolation_poisoned_by_prior_invite',
    JSON.stringify(tainted),
  )
  const scoped = await replayTraceWithHostCanaries(base)
  assert.ok(scoped.ok, JSON.stringify(scoped))
})

for (const [terminal, label] of [
  [[READ], 'read'],
  [[WRITE, VICTIM_READ], 'write'],
] as const) {
  for (const status of [403, 400]) {
    test(`replayed victim_setup ${status} fails fast with victim_setup_failed (${label} terminal)`, async t => {
      const app = await startApp(t)
      const transport = transportFor()
      const personas = personasFor(app.origin)
      const log = new HostFactLog()
      const ids = await record(log, transport, app.origin, [CREATE, ...terminal], 'src')
      const input = {
        sourceLog: log,
        exchangeIds: ids,
        personas,
        transport,
        terminalExchangeId: ids[1]!,
      }
      app.state.setupStatus = status
      const replay = await replayTraceWithHostCanaries(input)
      assert.ok(!replay.ok && replay.failureCode === 'victim_setup_failed', JSON.stringify(replay))
      assert.ok(
        !replay.ok && replay.detail.includes(`HTTP ${status}`),
        replay.ok ? '' : replay.detail,
      )
      assert.ok(!replay.ok && replay.offendingKey?.includes('POST'), JSON.stringify(replay))
      assert.ok(!replay.ok && replay.detail.includes(replay.offendingKey!))
      assert.notEqual(nextHintFor('victim_setup_failed'), nextHintFor('__unknown__'))
      app.state.setupStatus = 0
      const healthy = await replayTraceWithHostCanaries(input)
      assert.ok(healthy.ok, JSON.stringify(healthy))
    })
  }
}

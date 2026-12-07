/**
 * Protocol-native exploration REPL + JSON-array mass-assignment choreography (hermetic, <5s).
 *
 * - `SandboxRepl` `ex.json` decodes Next.js Flight (`text/x-component`) streams and surfaces SuperJSON / tRPC /
 *   next-safe-action envelopes as `ex.data` / `ex.action`.
 * - Catalog-seeded `ExploreRpcServer`: Turn-1 `ctx.actions()`, `ctx.nextAction(exportName, args)`, `ctx.ids()`,
 *   resolved tRPC mount + SuperJSON framing, `opts.authChannel` fail-fast, and owner-only `arm: 'setup'` tagging
 *   (a home-tenant member is never tagged setup).
 * - Server Action `[input]` array mass-assignment choreography: vulnerable twin confirms, clean twin rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import {
  createLocalLoopbackReplBackend,
  createSandboxReplPool,
  runSandboxScript,
} from '../src/server/engine/sandbox-repl.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { ExploreRpcServer } from '../src/server/verify/rpc/explore-rpc.ts'
import type { ExploreRpcServerOptions } from '../src/server/verify/rpc/explore-rpc.ts'
import { onOps, readOnlyPremises } from './helpers/mass-assign-premise.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SECRETS: Record<string, string> = {
  org_a_owner: `own-${randomBytes(12).toString('hex')}`,
  org_a_member: `mem-${randomBytes(12).toString('hex')}`,
}
const WHO = new Map(Object.entries(SECRETS).map(([handle, secret]) => [secret, handle]))
const ACTION_ID = randomBytes(20).toString('hex')
// R3-05: host-verified readOnly premise on the restricted field, bound to the decoded Server Action.
const MA_PREMISES = onOps(
  readOnlyPremises('POST', '/settings', ['role']),
  `next-action:${ACTION_ID}`,
)
const FLIGHT = 'text/x-component'
const flight = (data: unknown) => `0:{"a":"$@1","f":"","b":"dev"}\n1:${JSON.stringify(data)}\n`

// ---- Loopback app ---------------------------------------------------------------------------------------------

type Mode = 'vulnerable' | 'clean'
let mode: Mode = 'vulnerable'
const profiles = new Map<string, { displayName: string; role: string }>()
const resetProfiles = () => {
  for (const who of Object.keys(SECRETS)) profiles.set(who, { displayName: who, role: 'member' })
}
resetProfiles()

function send(res: ServerResponse, status: number, body: string, type = 'application/json'): void {
  res.writeHead(status, { 'content-type': type, 'content-length': Buffer.byteLength(body) })
  res.end(body)
}

async function readBody(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += chunk
  return body
}

async function route(req: IncomingMessage, who: string): Promise<[number, string, string?]> {
  const [pathname = '/', search = ''] = (req.url ?? '/').split('?')
  if (pathname === '/flight')
    return [200, flight({ data: { id: 'd1' }, serverError: null }), FLIGHT]
  if (pathname === '/flight-partial')
    return [200, `${flight({ data: { id: 'd2' } })}2:{"truncated\n`, FLIGHT]
  if (pathname === '/flight-malformed') return [200, '0:{"a":"$@1"\n1:[unterminated\n', FLIGHT]
  if (pathname === '/superjson')
    return [200, JSON.stringify({ result: { data: { json: { n: 1 }, meta: { values: {} } } } })]
  if (pathname.startsWith('/rpc/')) {
    const input = JSON.parse(new URLSearchParams(search).get('input') ?? 'null')
    return [200, JSON.stringify({ result: { data: { procedure: pathname.slice(5), input } } })]
  }
  if (pathname === '/drafts' && req.method === 'POST') {
    const args = JSON.parse(await readBody(req)) as unknown
    return [200, flight({ data: { action: req.headers['next-action'], args, who } }), FLIGHT]
  }
  if (pathname === '/profile') return [200, flight(profiles.get(who)), FLIGHT]
  if (pathname === '/settings' && req.method === 'POST') {
    if (req.headers['next-action'] !== ACTION_ID) return [404, '{"error":"unknown action"}']
    const [dto] = JSON.parse(await readBody(req)) as [Record<string, string>]
    const profile = profiles.get(who)!
    if (typeof dto.displayName === 'string') profile.displayName = dto.displayName
    if (mode === 'vulnerable' && typeof dto.role === 'string') profile.role = dto.role
    return [200, flight({ data: { ok: true } }), FLIGHT]
  }
  return [404, '{"error":"not found"}']
}

const app = createServer(async (req, res) => {
  const who = WHO.get(String(req.headers['x-user'] ?? ''))
  if (!who) return send(res, 401, '{"error":"unauthenticated"}')
  const [status, body, type] = await route(req, who)
  send(res, status, body, type)
})
await new Promise<void>(r => app.listen(0, '127.0.0.1', r))
const port = (app.address() as AddressInfo).port
const origin = `http://127.0.0.1:${port}`
test.after(() => new Promise<void>(r => app.close(() => r())))

// ---- Harness ---------------------------------------------------------------------------------------------------

function persona(handle: string, privilege: 'owner' | 'member'): ResolvedPersona {
  return {
    id: `persona-${handle}`,
    handle,
    roleLabel: handle,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-User',
    secret: SECRETS[handle]!,
    canaryMarkers: [],
    tenantRef: 'org-a',
    privilege,
  } as ResolvedPersona
}

function grant(): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: true,
    allowedPorts: [port],
    maxRpsPerOrigin: 1000,
    personas: new Map([
      ['org_a_owner', persona('org_a_owner', 'owner')],
      ['org_a_member', persona('org_a_member', 'member')],
    ]),
    canRead: candidate => candidate === origin,
    audit: () => {},
  }
}

function harness(extra: Partial<ExploreRpcServerOptions> = {}) {
  const factLog = new HostFactLog()
  const servers: ExploreRpcServer[] = []
  const pool = createSandboxReplPool({
    backend: createLocalLoopbackReplBackend(),
    assignmentId: 'repl-protocol',
    runId: 'run-repl-protocol',
    createServer: () => {
      const s = new ExploreRpcServer({
        broker: new RequestBroker(),
        grant: grant(),
        runId: 'run-repl-protocol',
        assignmentId: 'repl-protocol',
        targetOrigins: [origin],
        factLog,
        homeTenant: 'org-a',
        ownerPersonas: ['org_a_owner'],
        ...extra,
      })
      servers.push(s)
      return s
    },
  })
  return { pool, factLog, servers }
}

const signal = () => AbortSignal.timeout(15_000)

// ---- 1. Flight / SuperJSON decoding ----------------------------------------------------------------------------

test('SandboxRepl ex.json decodes a Next.js Flight stream and surfaces SuperJSON / next-safe-action envelopes', async () => {
  const { pool } = harness()
  try {
    const code = `async (ctx) => {
      const f = await ctx.http({ path: '/flight', persona: 'org_a_owner' })
      const s = await ctx.http({ path: '/superjson', persona: 'org_a_owner' })
      const p = await ctx.http({ path: '/flight-partial', persona: 'org_a_owner' })
      const m = await ctx.http({ path: '/flight-malformed', persona: 'org_a_owner' })
      return { json: f.json, data: f.data, action: f.action, flight: f.flight, sj: s.data, sjRaw: s.json,
        partial: { data: p.data, flight: p.flight }, malformed: { json: m.json, flight: m.flight } }
    }`
    const out = await runSandboxScript(pool, { code }, signal())
    assert.equal(out.ok, true, out.error ?? out.stderr)
    assert.deepEqual(out.result, {
      json: { data: { id: 'd1' }, serverError: null },
      data: { id: 'd1' },
      action: { data: { id: 'd1' }, serverError: null, validationErrors: null },
      flight: { rows: 2, error: null, malformedRows: 0 },
      sj: { n: 1 },
      sjRaw: { result: { data: { json: { n: 1 }, meta: { values: {} } } } },
      // A Flight row with an unparseable payload is counted, not silently dropped; an all-malformed stream still
      // reports a flight decode instead of collapsing to "not Flight".
      partial: { data: { id: 'd2' }, flight: { rows: 2, error: null, malformedRows: 1 } },
      malformed: { json: null, flight: { rows: 0, error: null, malformedRows: 2 } },
    })
  } finally {
    await pool.close()
  }
})

// ---- 2. Catalog-seeded Turn 1 ----------------------------------------------------------------------------------

test('Turn-1 catalog: ctx.actions(), ctx.nextAction(exportName), ctx.ids(), tRPC mount framing, owner-only setup arm', async () => {
  const ledgerRows = [
    {
      resourceId: 'doc_7f3a',
      entityKind: 'doc',
      ownerPersona: 'org_a_owner',
      tenant: 'org-a',
      fieldName: 'id',
    },
    {
      resourceId: 'doc_91bc',
      entityKind: 'doc',
      ownerPersona: 'org_a_member',
      tenant: 'org-a',
      fieldName: 'id',
    },
  ]
  const { pool } = harness({
    surface: {
      serverActions: [
        {
          actionId: ACTION_ID,
          exportName: 'updateDraft',
          page: '/drafts',
          paramShape: { paramNames: ['input'] },
        },
      ],
      trpcProcedures: [{ procedure: 'notes.list', kind: 'query' }],
      graphqlOperations: [{ type: 'mutation', field: 'renameDoc', mount: '/gql' }],
      trpcMount: '/rpc',
      trpcSuperjson: true,
    },
    personaLedger: {
      query: f => ledgerRows.filter(r => !f?.ownerPersona || r.ownerPersona === f.ownerPersona),
      listTenantHeaders: id =>
        id === 'org_a_owner'
          ? [
              {
                headerName: 'x-org-id',
                value: 'org-a-1',
                personaId: 'org_a_owner',
                tenant: 'org-a',
              },
            ]
          : [],
    },
  })
  try {
    const code = `async (ctx) => {
      const turn1 = (await ctx.actions()).actions
      const draft = await ctx.nextAction('updateDraft', [{ title: 'q3' }], { persona: 'org_a_owner' })
      const member = await ctx.nextAction(${JSON.stringify(ACTION_ID)}, { title: 'm' }, { persona: 'org_a_member' })
      const q = await ctx.trpc('org_a_owner', 'notes.list', { limit: 2 })
      const ids = await ctx.ids()
      const own = await ctx.ids('org_a_owner')
      const badChannel = await ctx.trpc('org_a_owner', 'notes.list', {}, { authChannel: 'bearer' }).then(() => 'sent', e => e.message)
      const okChannel = (await ctx.trpc('org_a_owner', 'notes.list', {}, { authChannel: 'apiKey' })).status
      const unknown = await ctx.nextAction('noSuchExport', []).then(() => 'sent', e => e.message)
      return { turn1, draft: draft.data, member: member.data, q: q.data, ids, own, badChannel, okChannel, unknown }
    }`
    const out = await runSandboxScript(pool, { code }, signal())
    assert.equal(out.ok, true, out.error ?? out.stderr)
    const r = out.result as Record<string, any>
    assert.deepEqual(
      r.turn1.map((a: any) => [a.transport, a.method, a.path, a.source, a.exportName ?? null]),
      [
        ['next-action', 'POST', '/drafts', 'catalog', 'updateDraft'],
        ['trpc', 'GET', '/rpc/notes.list', 'catalog', null],
        ['graphql', 'POST', '/gql', 'catalog', null],
      ],
    )
    assert.deepEqual(r.turn1[0].paramShape, { paramNames: ['input'] })
    assert.deepEqual(r.draft, { action: ACTION_ID, args: [{ title: 'q3' }], who: 'org_a_owner' })
    assert.deepEqual(r.member, { action: ACTION_ID, args: [{ title: 'm' }], who: 'org_a_member' })
    // Resolved mount + SuperJSON convention applied without opts.base / opts.superjson.
    assert.deepEqual(r.q, { procedure: 'notes.list', input: { json: { limit: 2 } } })
    assert.deepEqual(
      r.ids.personas.map((p: any) => [
        p.persona,
        p.ids.map((i: any) => i.resourceId),
        p.tenantHeaders.length,
      ]),
      [
        ['org_a_owner', ['doc_7f3a'], 1],
        ['org_a_member', ['doc_91bc'], 0],
      ],
    )
    assert.deepEqual(r.own.personas[0].tenantHeaders, [
      { headerName: 'x-org-id', value: 'org-a-1', tenant: 'org-a' },
    ])
    assert.ok(r.badChannel.includes('auth_channel_unavailable'), r.badChannel)
    assert.equal(r.okChannel, 200)
    assert.ok(r.unknown.includes('could not resolve "noSuchExport"'), r.unknown)

    // Owner-only setup arm: the home-tenant member probe is never tagged setup.
    const byPersona = out.exchanges.map(e => [e.persona, e.arm])
    assert.ok(byPersona.some(([p, a]) => p === 'org_a_owner' && a === 'setup'))
    assert.deepEqual(
      byPersona.filter(([p]) => p === 'org_a_member'),
      [['org_a_member', null]],
    )
    const returned = JSON.stringify(out)
    for (const secret of Object.values(SECRETS)) assert.equal(returned.includes(secret), false)
  } finally {
    await pool.close()
  }
})

// ---- 3. Server Action [input] array mass-assignment choreography ------------------------------------------------

let exchangeSeq = 0
const transport: LiveChoreographTransport = async req => {
  const handle = req.principalId && SECRETS[req.principalId] ? req.principalId : null
  const res = await fetch(`${req.origin}${req.path}`, {
    method: req.method,
    headers: { ...req.headers, ...(handle ? { 'x-user': SECRETS[handle]! } : {}) },
    ...(req.body !== undefined ? { body: req.body } : {}),
  })
  return {
    status: res.status,
    exchangeId: `gx-choreo-${++exchangeSeq}`,
    headers: Object.fromEntries(res.headers),
    bodyText: await res.text(),
  }
}

function citedServerActionTrace(): { factLog: HostFactLog; ids: string[] } {
  const factLog = new HostFactLog()
  const write = factLog.recordExchange({
    exchangeId: 'gx-cited-write',
    origin,
    method: 'POST',
    pathAndQuery: '/settings',
    status: 200,
    requestHeaders: {
      'next-action': ACTION_ID,
      'content-type': 'text/plain;charset=UTF-8',
      accept: FLIGHT,
    },
    rawRequestBody: JSON.stringify([{ displayName: 'Owner Renamed', role: 'admin' }]),
    responseHeaders: { 'content-type': FLIGHT },
    rawResponseBody: flight({ data: { ok: true } }),
    actor: 'org_a_member',
  })
  const read = factLog.recordExchange({
    exchangeId: 'gx-cited-read',
    origin,
    method: 'GET',
    pathAndQuery: '/profile',
    status: 200,
    requestHeaders: { accept: FLIGHT },
    rawRequestBody: null,
    responseHeaders: { 'content-type': FLIGHT },
    rawResponseBody: flight({ displayName: 'org_a_member', role: 'member' }),
    actor: 'org_a_member',
  })
  return { factLog, ids: [write.exchangeId, read.exchangeId] }
}

for (const [label, m, expected] of [
  ['vulnerable Server Action array frame confirms', 'vulnerable', true],
  ['clean twin rejects (0 FP)', 'clean', false],
] as const) {
  test(`mass_assignment over a Next-Action [input] array: ${label}`, async () => {
    mode = m
    resetProfiles()
    const { factLog, ids } = citedServerActionTrace()
    const verdict = await verifyNonAuthzFinding({
      restrictedFieldPremises: MA_PREMISES,
      oracle: 'mass_assignment',
      factLog,
      exchangeIds: ids,
      transport,
    })
    assert.equal(verdict.verified, expected, JSON.stringify(verdict))
    if (!expected) {
      assert.match(
        String((verdict as { failureCode?: string }).failureCode),
        /restricted_not_persisted$/,
      )
      assert.equal(profiles.get('org_a_member')!.role, 'member')
    } else {
      assert.equal(profiles.get('org_a_member')!.role, 'admin')
    }
  })
}

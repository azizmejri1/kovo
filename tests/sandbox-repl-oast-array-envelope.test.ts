/**
 * Protocol-native exploration REPL + JSON-array mass-assignment choreography + host OAST custody (hermetic, <5s).
 *
 * - `SandboxRepl` `ex.json` decodes Next.js Flight (`text/x-component`) streams and surfaces SuperJSON / tRPC /
 *   next-safe-action envelopes as `ex.data` / `ex.action`.
 * - Catalog-seeded `ExploreRpcServer`: Turn-1 `ctx.actions()`, `ctx.nextAction(exportName, args)`, `ctx.ids()`,
 *   resolved tRPC mount + SuperJSON framing, `opts.authChannel` fail-fast, and owner-only `arm: 'setup'` tagging
 *   (a home-tenant member is never tagged setup).
 * - Server Action `[input]` array mass-assignment choreography: vulnerable twin confirms, clean twin rejects (0 FP).
 * - `oob_custody` via `listOastCustodyRecords()`: verified HTTP callback + silent inert twin confirms; a missing,
 *   DNS-only, or forged-key callback rejects (0 FP).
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
import type { VerifyCanaryBroker, VerifyCanaryCheck } from '../src/server/verify-claims.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SECRETS: Record<string, string> = {
  org_a_owner: `own-${randomBytes(12).toString('hex')}`,
  org_a_member: `mem-${randomBytes(12).toString('hex')}`,
}
const WHO = new Map(Object.entries(SECRETS).map(([handle, secret]) => [secret, handle]))
const ACTION_ID = randomBytes(20).toString('hex')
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

/** Host-observed OAST collector: carriers minted by the fake broker, callbacks recorded when the app fetches. */
const oastHits = new Map<string, VerifyCanaryCheck['hits']>()
let oastProtocol = 'http'
const OAST_HOST = /\b([0-9a-f]{32})\.oast\.test\b/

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
  if (pathname === '/import' && req.method === 'POST') {
    const { url } = JSON.parse(await readBody(req)) as { url?: string }
    const carrier =
      mode === 'vulnerable' && /^https?:\/\//.test(url ?? '') ? OAST_HOST.exec(url!) : null
    if (carrier) {
      await new Promise(r => setTimeout(r, 5))
      const token = carrier[1]!
      oastHits.set(token, [
        ...(oastHits.get(token) ?? []),
        { protocol: oastProtocol, token, timestamp: Date.now() },
      ])
    }
    return [202, '{"queued":true}']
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

const canary: VerifyCanaryBroker = {
  mintCanary(_runId, label) {
    const token = randomBytes(16).toString('hex')
    const httpUrl = `http://${token}.oast.test/${label}`
    return { token, httpUrl, url: httpUrl, dnsHost: `${token}.oast.test` }
  },
  checkCanary(token) {
    const hits = oastHits.get(token.toLowerCase()) ?? []
    return { found: true, hit: hits.length > 0, triggered: hits.length > 0, hits }
  },
}

function harness(extra: Partial<ExploreRpcServerOptions> = {}) {
  const factLog = new HostFactLog()
  const servers: ExploreRpcServer[] = []
  const pool = createSandboxReplPool({
    backend: createLocalLoopbackReplBackend(),
    assignmentId: 'repl-oast',
    runId: 'run-repl-oast',
    createServer: () => {
      const s = new ExploreRpcServer({
        broker: new RequestBroker(),
        grant: grant(),
        runId: 'run-repl-oast',
        assignmentId: 'repl-oast',
        targetOrigins: [origin],
        factLog,
        homeTenant: 'org-a',
        ownerPersonas: ['org_a_owner'],
        canary,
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
      return { json: f.json, data: f.data, action: f.action, rows: f.flight.rows, sj: s.data, sjRaw: s.json }
    }`
    const out = await runSandboxScript(pool, { code }, signal())
    assert.equal(out.ok, true, out.error ?? out.stderr)
    assert.deepEqual(out.result, {
      json: { data: { id: 'd1' }, serverError: null },
      data: { id: 'd1' },
      action: { data: { id: 'd1' }, serverError: null, validationErrors: null },
      rows: 2,
      sj: { n: 1 },
      sjRaw: { result: { data: { json: { n: 1 }, meta: { values: {} } } } },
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

// ---- 4. Mode A oob_custody with listOastCustodyRecords() --------------------------------------------------------

async function oastTrace(m: Mode, protocol = 'http') {
  mode = m
  oastProtocol = protocol
  const { pool, factLog, servers } = harness()
  try {
    const code = `async (ctx) => {
      const live = await ctx.oast({ label: 'probe' })
      const inert = await ctx.oast({ label: 'control', carrier: 'inert' })
      const control = await ctx.http({ method: 'POST', path: '/import', persona: 'org_a_member', json: { url: inert.token } })
      const probe = await ctx.http({ method: 'POST', path: '/import', persona: 'org_a_member', json: { url: live.url } })
      return { roles: [live.carrierRole, inert.carrierRole], control: control.exchangeId, probe: probe.exchangeId }
    }`
    const out = await runSandboxScript(pool, { code }, signal())
    assert.equal(out.ok, true, out.error ?? out.stderr)
    const r = out.result as { roles: string[]; control: string; probe: string }
    assert.deepEqual(r.roles, ['live', 'inert'])
    return { factLog, ids: [r.control, r.probe], custody: servers[0]!.listOastCustodyRecords() }
  } finally {
    await pool.close()
  }
}

test('oob_custody Mode A: host-verified HTTP callback + silent inert twin confirms', async () => {
  const { factLog, ids, custody } = await oastTrace('vulnerable')
  assert.equal(custody.records.length, 2)
  assert.deepEqual(
    custody.records.map(rec => [
      rec.carrierRole,
      rec.bindings.length,
      rec.bindings[0]?.carrierSlot,
    ]),
    [
      ['live', 1, 'body:url'],
      ['inert', 1, 'body:url'],
    ],
  )
  const verdict = await verifyNonAuthzFinding({
    oracle: 'ssrf',
    factLog,
    exchangeIds: ids,
    oastCustody: custody,
  })
  assert.equal(verdict.verified, true, JSON.stringify(verdict))
})

test('oob_custody Mode A rejects (0 FP): no callback, DNS-only callback, forged key, no custody', async () => {
  const silent = await oastTrace('clean')
  const none = await verifyNonAuthzFinding({
    oracle: 'ssrf',
    factLog: silent.factLog,
    exchangeIds: silent.ids,
    oastCustody: silent.custody,
  })
  assert.equal(none.verified, false)
  assert.equal((none as { failureCode?: string }).failureCode, 'oob_no_hit')

  const dns = await oastTrace('vulnerable', 'dns')
  const dnsOnly = await verifyNonAuthzFinding({
    oracle: 'ssrf',
    factLog: dns.factLog,
    exchangeIds: dns.ids,
    oastCustody: dns.custody,
  })
  assert.equal(dnsOnly.verified, false)
  assert.equal((dnsOnly as { failureCode?: string }).failureCode, 'oob_dns_only')

  const live = await oastTrace('vulnerable')
  const forged = await verifyNonAuthzFinding({
    oracle: 'ssrf',
    factLog: live.factLog,
    exchangeIds: live.ids,
    oastCustody: { ...live.custody, hmacKey: randomBytes(32).toString('hex') },
  })
  assert.equal(forged.verified, false)
  assert.equal((forged as { failureCode?: string }).failureCode, 'oob_bad_signature')

  const noCustody = await verifyNonAuthzFinding({
    oracle: 'ssrf',
    factLog: live.factLog,
    exchangeIds: live.ids,
  })
  assert.equal(noCustody.verified, false)
})

/**
 * Captured-wire exploration SDK (`ctx.captured` / `ctx.replay`), auto-SuperJSON framing, and per-persona tenant-header
 * injection (hermetic, <5s).
 *
 * - `detectTrpcSuperjson` / `buildExploreProtocolSurface`: SuperJSON framing detected from captured tRPC wire.
 * - `shapeTrpc` / `shapeGql` / `shapeNextAction`: the acting persona's observed tenant headers ride every shaped
 *   request; an explicit caller header always wins (cross-tenant header swaps stay exact).
 * - `ctx.captured()`: concrete captured frames with numbers / booleans intact and cookies / credentials / CSRF gone.
 * - `ctx.replay(captureId, { persona, patch, headers })` against a loopback tRPC v11 + SuperJSON + tenant-header app:
 *   200 on the first call, `hostExchangeId` mirrored into `HostFactLog`, `autorize.repl.template_replays` counted.
 * - Persona World State renders the Live Wire Contract, persona tenant headers, and captured anomalies.
 * - `ctx.prove.*` request specs settle a captured template by `captureId`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { liveWireContractLanes } from '../src/server/engine/app-knowledge-briefing.ts'
import { buildExploreProtocolSurface } from '../src/server/engine/app-knowledge-unit-dossier.ts'
import { renderPersonaWorldState } from '../src/server/engine/prompt-views.ts'
import {
  createLocalLoopbackReplBackend,
  createSandboxReplPool,
  runSandboxScript,
} from '../src/server/engine/sandbox-repl.ts'
import { WireTemplateCatalog } from '../src/server/engine/wire-template-catalog.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCanaryVault } from '../src/server/verify/rpc/canary-vault.ts'
import {
  AUTORIZE_REPL_TEMPLATE_REPLAYS,
  buildCapturedReplay,
  scrubCapturedFrame,
  type ExploreCapturedFrame,
  type ExploreCapturedWireStore,
} from '../src/server/verify/rpc/explore-rpc-captured.ts'
import {
  detectTrpcSuperjson,
  shapeGql,
  shapeNextAction,
  shapeTrpc,
  tenantHeaderDefaults,
  type ExplorePersonaLedgerPort,
} from '../src/server/verify/rpc/explore-rpc-protocol.ts'
import {
  ExploreRpcServer,
  type ExploreRpcServerOptions,
  type ExploreSeamEvent,
} from '../src/server/verify/rpc/explore-rpc.ts'
import {
  handleUniversalProve,
  type UniversalProveHost,
} from '../src/server/verify/rpc/universal-prove-handlers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SECRETS: Record<string, string> = {
  org_a_owner: `own-a-${randomBytes(12).toString('hex')}`,
  org_b_owner: `own-b-${randomBytes(12).toString('hex')}`,
}
const TEAM: Record<string, string> = { org_a_owner: 'team-a1', org_b_owner: 'team-b1' }
const WHO = new Map(Object.entries(SECRETS).map(([handle, secret]) => [secret, handle]))
const STALE_CSRF = `csrf-${randomBytes(10).toString('hex')}`
const COOKIE = `sid=${randomBytes(10).toString('hex')}`

const ledger: ExplorePersonaLedgerPort = {
  query: () => [],
  listTenantHeaders: persona =>
    Object.entries(TEAM)
      .filter(([p]) => !persona || p === persona)
      .map(([personaId, value]) => ({
        headerName: 'x-team-id',
        value,
        personaId,
        tenant: personaId,
      })),
}

// ---- Loopback tRPC v11 + SuperJSON + tenant-header app ---------------------------------------------------------

function send(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body)
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(text),
  })
  res.end(text)
}

async function readBody(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += chunk
  return body
}

const isEnvelope = (v: unknown): v is { json: Record<string, unknown> } =>
  v !== null && typeof v === 'object' && 'json' in v

const app = createServer(async (req, res) => {
  const who = WHO.get(String(req.headers['x-user'] ?? ''))
  if (!who) return send(res, 401, { error: 'unauthenticated' })
  const team = String(req.headers['x-team-id'] ?? '')
  if (!team) return send(res, 400, { error: 'missing tenant header' })
  const url = new URL(req.url ?? '/', 'http://x')
  const raw = req.method === 'GET' ? url.searchParams.get('input') : await readBody(req)
  let input: unknown
  try {
    input = JSON.parse(raw ?? 'null')
  } catch {
    return send(res, 400, { error: 'bad json' })
  }
  if (!isEnvelope(input)) return send(res, 400, { error: 'expected superjson envelope' })
  const echo = { who, team, input: input.json, cookie: req.headers.cookie ?? null }
  const csrf = req.headers['x-csrf-token'] ?? null
  send(res, 200, { result: { data: { json: { ...echo, csrf }, meta: { values: {} } } } })
})
await new Promise<void>(r => app.listen(0, '127.0.0.1', r))
const port = (app.address() as AddressInfo).port
const origin = `http://127.0.0.1:${port}`
test.after(() => new Promise<void>(r => app.close(() => r())))

function persona(handle: string): ResolvedPersona {
  return {
    id: `persona-${handle}`,
    handle,
    roleLabel: 'owner',
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-User',
    secret: SECRETS[handle]!,
    canaryMarkers: [],
    tenantRef: TEAM[handle],
    privilege: 'owner',
  } as ResolvedPersona
}

function grant(): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: true,
    allowedPorts: [port],
    maxRpsPerOrigin: 1000,
    personas: new Map(Object.keys(SECRETS).map(h => [h, persona(h)])),
    canRead: candidate => candidate === origin,
    audit: () => {},
  }
}

/** A captured working tRPC SuperJSON query by org_a_owner (store-side: still carries credential headers). */
function capturedFrame(): ExploreCapturedFrame {
  return {
    captureId: 'cw-1',
    operationKey: 'GET /api/trpc/team.get',
    transport: 'trpc',
    origin,
    method: 'GET',
    pathAndQuery: `/api/trpc/team.get?input=${encodeURIComponent(JSON.stringify({ json: { teamId: 41, archived: false } }))}`,
    replayHeaders: {
      accept: 'application/json',
      'x-trpc-source': 'react',
      'x-team-id': 'team-a1',
      cookie: COOKIE,
      authorization: `Bearer ${SECRETS.org_a_owner}`,
      'X-User': SECRETS.org_a_owner!,
      'x-csrf-token': STALE_CSRF,
      'content-length': '0',
    },
    persona: 'org_a_owner',
    status: 200,
    diffClass: 'cross_persona_body_equal',
    anomaly: true,
    exchangeIds: ['ex-seed-1', 'ex-seed-2'],
  }
}

const store = (frames: ExploreCapturedFrame[]): ExploreCapturedWireStore => ({
  list: () => frames,
  get: id => frames.find(f => f.captureId === id),
})

function harness(extra: Partial<ExploreRpcServerOptions> = {}) {
  const factLog = new HostFactLog()
  const events: ExploreSeamEvent[] = []
  const servers: ExploreRpcServer[] = []
  const pool = createSandboxReplPool({
    backend: createLocalLoopbackReplBackend(),
    assignmentId: 'captured-replay',
    runId: 'run-captured-replay',
    createServer: () => {
      const s = new ExploreRpcServer({
        broker: new RequestBroker(),
        grant: grant(),
        runId: 'run-captured-replay',
        assignmentId: 'captured-replay',
        targetOrigins: [origin],
        factLog,
        personaLedger: ledger,
        onSeamEvent: ev => events.push(ev),
        ...extra,
      })
      servers.push(s)
      return s
    },
  })
  return { pool, factLog, events, servers }
}

const signal = () => AbortSignal.timeout(15_000)

// ---- 1. SuperJSON detection -------------------------------------------------------------------------------------

test('detectTrpcSuperjson + buildExploreProtocolSurface: SuperJSON framing comes from captured tRPC wire', () => {
  const sjGet = `/api/trpc/a.b?input=${encodeURIComponent('{"json":{"id":1}}')}`
  assert.equal(detectTrpcSuperjson([{ method: 'GET', pathAndQuery: sjGet }]), true)
  const sjPost = {
    method: 'POST',
    pathAndQuery: '/api/trpc/a.c',
    body: '{"json":{"id":1},"meta":{}}',
  }
  assert.equal(detectTrpcSuperjson([sjPost]), true)
  const batch = `/api/trpc/a.b?batch=1&input=${encodeURIComponent('{"0":{"json":{"id":1}}}')}`
  assert.equal(detectTrpcSuperjson([{ method: 'GET', pathAndQuery: batch }]), true)
  const sjResponse = JSON.stringify([{ result: { data: { json: [1], meta: {} } } }])
  assert.equal(
    detectTrpcSuperjson([
      { method: 'GET', pathAndQuery: '/api/trpc/a.list', responseBody: sjResponse },
    ]),
    true,
  )
  const plain = `/api/trpc/a.b?input=${encodeURIComponent('{"id":1}')}`
  assert.equal(detectTrpcSuperjson([{ method: 'GET', pathAndQuery: plain }]), false)
  assert.equal(detectTrpcSuperjson([{ method: 'GET', pathAndQuery: '/api/users?id=1' }]), undefined)

  const catalog = new WireTemplateCatalog()
  catalog.record({
    origin,
    method: 'POST',
    path: '/api/trpc/team.rename',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ json: { teamId: 3, name: 'n' } }),
    responseStatus: 200,
    personaLabel: 'org_a_owner',
  })
  const routes = [
    {
      routeKey: 'k',
      origin,
      method: 'POST',
      pathTemplate: '/api/trpc/team.rename',
      authSchemes: [],
      isMutation: true,
      isAuthInfra: false,
      authoritative: true,
    },
  ]
  assert.equal(
    buildExploreProtocolSurface({ routes, wireTemplates: catalog.snapshot() }).trpcSuperjson,
    true,
  )
  const plainFrame = { method: 'POST', pathAndQuery: '/api/trpc/team.rename', body: '{"teamId":3}' }
  assert.equal(
    buildExploreProtocolSurface({ routes, capturedFrames: [plainFrame] }).trpcSuperjson,
    false,
  )
  assert.equal(
    'trpcSuperjson' in buildExploreProtocolSurface({ routes }),
    false,
    'no signal => unset',
  )
})

// ---- 2. Tenant-header injection ---------------------------------------------------------------------------------

test('shapeTrpc / shapeGql / shapeNextAction attach observed persona tenant headers; explicit caller headers win', () => {
  const tenantHeaders = tenantHeaderDefaults(ledger, 'org_b_owner')
  assert.deepEqual(tenantHeaders, { 'x-team-id': 'team-b1' })
  assert.deepEqual(tenantHeaderDefaults(ledger, ''), {}, 'anonymous calls carry no tenant headers')
  const shape = { tenantHeaders }
  const headersOf = (r: Record<string, unknown>) => r.headers as Record<string, string>

  const trpc = shapeTrpc(
    { persona: 'org_b_owner', procedure: 'team.get', input: { id: 1 } },
    { trpcSuperjson: true },
    shape,
  )
  assert.equal(headersOf(trpc)['x-team-id'], 'team-b1')
  assert.ok(String(trpc.path).includes(encodeURIComponent('{"json":{"id":1}}')))
  const gql = shapeGql({ persona: 'org_b_owner', query: 'query { me { id } }' }, shape)
  assert.equal(headersOf(gql)['x-team-id'], 'team-b1')
  const action = shapeNextAction({ persona: 'org_b_owner', actionId: 'abc123', path: '/p' }, shape)
  assert.equal(headersOf(action)['x-team-id'], 'team-b1')
  assert.equal(headersOf(action)['next-action'], 'abc123', 'protocol-mandatory header stays')

  const swapped = shapeTrpc(
    {
      persona: 'org_b_owner',
      procedure: 'team.get',
      input: {},
      opts: { headers: { 'X-Team-Id': 'team-a1' } },
    },
    undefined,
    shape,
  )
  assert.equal(headersOf(swapped)['x-team-id'], 'team-a1', 'explicit caller override wins')
  const optOut = shapeGql({ query: 'query { a }', opts: { tenantHeaders: false } }, shape)
  assert.equal(headersOf(optOut)['x-team-id'], undefined)
})

// ---- 3. Secret-scrubbed captured frames -------------------------------------------------------------------------

test('scrubCapturedFrame keeps concrete numbers/booleans and strips cookies, credentials, CSRF, and persona secrets', () => {
  const frame: ExploreCapturedFrame = {
    ...capturedFrame(),
    method: 'POST',
    pathAndQuery: '/api/trpc/team.rename',
    concreteBody: {
      json: { teamId: 41, archived: false, password: 'hunter2-pass', note: SECRETS.org_a_owner },
    },
  }
  const scrub = (t: string) => t.split(SECRETS.org_a_owner!).join('[redacted:persona]')
  const view = scrubCapturedFrame(frame, new Set(['x-user']), scrub)
  const text = JSON.stringify(view)
  assert.deepEqual(view.replayHeaders, {
    accept: 'application/json',
    'x-trpc-source': 'react',
    'x-team-id': 'team-a1',
  })
  const body = (view.concreteBody as { json: Record<string, unknown> }).json
  assert.equal(body.teamId, 41)
  assert.equal(body.archived, false)
  for (const leaked of [SECRETS.org_a_owner!, COOKIE, STALE_CSRF])
    assert.ok(!text.includes(leaked), 'no credential / cookie / CSRF value in ctx.captured()')
  assert.equal(view.diffClass, 'cross_persona_body_equal')
  assert.deepEqual(view.exchangeIds, ['ex-seed-1', 'ex-seed-2'])
  assert.ok(!('responseBody' in view))

  const { request, patched } = buildCapturedReplay(
    frame,
    { patch: { teamId: 7 }, headers: { 'X-Extra': '1' } },
    {
      persona: 'org_b_owner',
      tenantHeaders: { 'x-team-id': 'team-b1' },
      credentialHeaders: new Set(['x-user']),
    },
  )
  assert.deepEqual(patched, ['body.json.teamId'])
  assert.equal(JSON.parse(String(request.body)).json.teamId, 7)
  assert.equal(JSON.parse(String(request.body)).json.archived, false)
  const headers = request.headers as Record<string, string>
  assert.equal(
    headers['x-team-id'],
    'team-b1',
    'target persona tenant header replaces the captured one',
  )
  assert.equal(headers['x-extra'], '1')
  assert.equal(headers['x-csrf-token'], undefined, 'stale CSRF never replayed')
  assert.throws(
    () =>
      buildCapturedReplay(
        frame,
        { patch: { nope: 1 } },
        {
          persona: null,
          tenantHeaders: {},
          credentialHeaders: new Set(),
        },
      ),
    /matches no captured slot/,
  )
})

// ---- 4. ctx.captured() / ctx.replay() over the live loopback ----------------------------------------------------

test('ctx.replay(captureId, { persona, patch }) hits a tRPC v11 + SuperJSON + tenant-header target 200 on the first call', async () => {
  const { pool, factLog, events, servers } = harness({
    capturedWireStore: store([capturedFrame()]),
  })
  try {
    const code = `async (ctx) => {
      const listed = await ctx.captured({ anomalyOnly: true })
      const id = listed.templates[0].captureId
      const asB = await ctx.replay(id, { persona: 'org_b_owner', patch: { teamId: 99 } })
      const swap = await ctx.replay(id, { persona: 'org_b_owner', headers: { 'x-team-id': 'team-a1' } })
      const viaTrpc = await ctx.trpc('org_b_owner', 'team.get', { teamId: 5 })
      return { listed, asB: { status: asB.status, data: asB.data, id: asB.exchangeId, patched: asB.patched,
        captureId: asB.captureId }, swap: swap.data, trpc: { status: viaTrpc.status, data: viaTrpc.data } }
    }`
    const out = await runSandboxScript(pool, { code }, signal())
    assert.equal(out.ok, true, out.error ?? out.stderr)
    const result = out.result as {
      listed: { templates: Array<Record<string, unknown>>; total: number }
      asB: {
        status: number
        data: Record<string, unknown>
        id: string
        patched: string[]
        captureId: string
      }
      swap: Record<string, unknown>
      trpc: { status: number; data: Record<string, unknown> }
    }
    const text = JSON.stringify(result.listed)
    for (const leaked of [SECRETS.org_a_owner!, COOKIE, STALE_CSRF])
      assert.ok(!text.includes(leaked))
    assert.equal(result.listed.total, 1)
    assert.equal(result.asB.status, 200, 'first replay call succeeds')
    assert.equal(result.asB.captureId, 'cw-1')
    assert.deepEqual(result.asB.patched, ['query.input.json.teamId'])
    assert.deepEqual(result.asB.data, {
      who: 'org_b_owner',
      team: 'team-b1',
      input: { teamId: 99, archived: false },
      cookie: null,
      csrf: null,
    })
    assert.equal(
      result.swap.team,
      'team-a1',
      'explicit header override drives the cross-tenant swap',
    )
    assert.equal(result.swap.who, 'org_b_owner')
    assert.equal(
      result.trpc.status,
      200,
      'ctx.trpc auto-detects SuperJSON from the captured frames',
    )
    assert.equal(
      result.trpc.data.team,
      'team-b1',
      'ctx.trpc auto-attaches the observed tenant header',
    )
    assert.ok(
      factLog.orderedExchanges([result.asB.id]).length === 1,
      'hostExchangeId mirrored into HostFactLog',
    )
    const replays = events.filter(e => e.name === AUTORIZE_REPL_TEMPLATE_REPLAYS)
    assert.equal(replays.length, 2)
    assert.equal(servers[0]!.getSeamCounters()[AUTORIZE_REPL_TEMPLATE_REPLAYS], 2)
  } finally {
    await pool.close()
  }
})

test('without a captured-wire store ctx.captured() lists recorded exchanges and ctx.replay re-sends them', async () => {
  const { pool } = harness()
  try {
    const code = `async (ctx) => {
      const first = await ctx.http({ path: '/api/trpc/team.get?input=' + encodeURIComponent('{"json":{"teamId":1}}'),
        persona: 'org_a_owner', headers: { 'x-team-id': 'team-a1' } })
      const listed = await ctx.captured({ transport: 'trpc' })
      const replay = await ctx.replay(listed.templates[0].captureId, { persona: 'org_b_owner' })
      let unknown = null
      try { await ctx.replay('wire:nope') } catch (e) { unknown = String(e.message) }
      return { first: first.exchangeId, listed, replay: { status: replay.status, data: replay.data }, unknown }
    }`
    const out = await runSandboxScript(pool, { code }, signal())
    assert.equal(out.ok, true, out.error ?? out.stderr)
    const r = out.result as {
      first: string
      listed: {
        templates: Array<{
          captureId: string
          exchangeIds: string[]
          replayHeaders: Record<string, string>
        }>
      }
      replay: { status: number; data: Record<string, unknown> }
      unknown: string
    }
    assert.equal(r.listed.templates[0]!.captureId, `wire:${r.first}`)
    assert.deepEqual(r.listed.templates[0]!.exchangeIds, [r.first])
    assert.ok(!JSON.stringify(r.listed).includes(SECRETS.org_a_owner!))
    assert.equal(r.replay.status, 200)
    assert.equal(r.replay.data.who, 'org_b_owner')
    assert.equal(r.replay.data.team, 'team-b1')
    assert.match(r.unknown, /unknown captureId/)
  } finally {
    await pool.close()
  }
})

// ---- 5. Turn-1 Live Wire Contract briefing ----------------------------------------------------------------------

test('Persona World State renders the Live Wire Contract, persona tenant headers, and captured anomalies', () => {
  const catalog = new WireTemplateCatalog()
  catalog.record({
    origin,
    method: 'GET',
    path: `/api/trpc/team.get?input=${encodeURIComponent('{"json":{"teamId":1}}')}`,
    requestHeaders: { 'x-trpc-source': 'react', cookie: COOKIE },
    responseStatus: 200,
    personaLabel: 'org_a_owner',
  })
  const fullLedger = {
    size: 0,
    list: () => [],
    listTenantHeaders: () => ledger.listTenantHeaders(),
  } as unknown as Parameters<typeof renderPersonaWorldState>[0]['personaLedger']
  const text = renderPersonaWorldState({
    personaLedger: fullLedger,
    wireCatalog: catalog,
    capturedAnomalies: [
      {
        captureId: 'cw-1',
        operationKey: 'GET /api/trpc/team.get',
        diffClass: 'cross_persona_body_equal',
        persona: 'org_b_owner',
        exchangeIds: ['ex-seed-1', 'ex-seed-2'],
      },
    ],
  })
  assert.ok(text.includes('tRPC transformer: superjson'), text)
  assert.ok(text.includes('org_a_owner: x-team-id=team-a1'))
  assert.ok(text.includes('org_b_owner: x-team-id=team-b1'))
  assert.ok(text.includes('captureId=cw-1 GET /api/trpc/team.get diff=cross_persona_body_equal'))
  assert.ok(text.includes('hostExchangeIds=ex-seed-1,ex-seed-2'))
  assert.ok(text.includes('ctx.replay("cw-1", { persona })'))
  assert.ok(!text.includes(COOKIE))
  const lanes = liveWireContractLanes({})
  assert.deepEqual(
    lanes.map(l => l.items.length),
    [0, 0, 0],
    'empty input renders no rows',
  )
})

// ---- 6. ctx.prove.* settles captured templates ------------------------------------------------------------------

test('ctx.prove request specs accept a captureId and explicit spec fields override the template', async () => {
  const sent: Record<string, unknown>[] = []
  const host = {
    canaryVault: createCanaryVault({ hmacKey: 'k'.repeat(32), freshStateId: 'fs' }),
    legacyHost: {},
    send: async (args: Record<string, unknown>) => {
      sent.push(args)
      throw new Error('stop-after-first-send')
    },
    race: async () => ({ results: [] }),
    wire: () => undefined,
    wireRecords: () => [],
    response: () => ({ body: null, headers: null }),
    promotedArm: () => undefined,
    promote: () => {
      throw new Error('unused')
    },
    capturedTemplate: (id: string) =>
      id === 'cw-1'
        ? { origin, method: 'GET', pathAndQuery: '/go?x=1', headers: { 'x-team-id': 'team-a1' } }
        : undefined,
    bump: () => {},
    scrubRecord: <T>(v: T) => v,
  } as unknown as UniversalProveHost
  await assert.rejects(
    handleUniversalProve(
      host,
      'prove.headerContract',
      {
        mode: 'open_redirect',
        persona: 'org_a_owner',
        captureId: 'cw-1',
        headers: { 'x-extra': '1' },
      },
      'nonce',
    ),
    /stop-after-first-send/,
  )
  assert.equal(sent[0]!.origin, origin)
  assert.equal(sent[0]!.method, 'GET')
  assert.ok(String(sent[0]!.path).startsWith('/go?x=1&next='))
  assert.deepEqual(sent[0]!.headers, { 'x-team-id': 'team-a1', 'x-extra': '1' })
  await assert.rejects(
    handleUniversalProve(
      host,
      'prove.headerContract',
      { mode: 'open_redirect', captureId: 'missing' },
      'n',
    ),
    /Unknown captured template/,
  )
})

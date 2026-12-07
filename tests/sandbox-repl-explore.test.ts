/**
 * C17 Phase 2A — `ExploreRpcServer` + `runSandboxScript` hermetic loopback E2E (<2s).
 *
 * One script turn does create -> read -> cross-persona read against a local app; the test locks verbatim
 * `hostExchangeId` capture (transcript + HostFactLog), full redacted JSON return, persona-secret redaction
 * in stdout/result/exchanges, home-tenant `arm: 'setup'` auto-tagging, verdict-op refusal, `ctx.repos`
 * containment, pool reuse, seam events, and the `--network none --read-only` container contract.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  ExploreRpcServer,
  SWARM_REPL_BROKER_EXCHANGES_RECORDED,
} from '../src/server/verify/rpc/explore-rpc.ts'
import type { ExploreSeamEvent } from '../src/server/verify/rpc/explore-rpc.ts'
import {
  RUN_SANDBOX_SCRIPT_PI_TOOL,
  SWARM_REPL_SCRIPTS_EXECUTED,
  buildReplScript,
  createLocalLoopbackReplBackend,
  createSandboxReplPool,
  runSandboxScript,
} from '../src/server/engine/sandbox-repl.ts'
import type {
  SandboxReplBackendPort,
  SandboxReplSeamEvent,
} from '../src/server/engine/sandbox-repl.ts'
import { workerContainerCreateArgs } from '../src/server/runtime/sandbox/worker-backend.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALICE_SECRET = 'alice-sk-7f3c9a2e5b8d1f4a6c0e9b2d'
const BOB_SECRET = 'bob-sk-1e8b4d7a2c5f9e3b6a0d8c4f'
const users = new Map([
  [ALICE_SECRET, 'alice'],
  [BOB_SECRET, 'bob'],
])
const notes = new Map<string, { id: string; owner: string; text: string }>()

function json(res: ServerResponse, status: number, body: unknown, type = 'application/json'): void {
  const text = JSON.stringify(body)
  res.writeHead(status, {
    'content-type': type,
    'content-length': Buffer.byteLength(text),
  })
  res.end(text)
}

async function readBody(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += chunk
  return body
}

const SESSION_TOKEN = randomBytes(20).toString('hex')

/** Protocol-helper endpoints: each echoes the framing it received so tests can assert host-side shaping. */
async function protocolHelperRoutes(
  req: IncomingMessage,
  url: string,
  who: string,
): Promise<{ status: number; body: unknown; type?: string } | null> {
  const [pathname = '/', search = ''] = url.split('?')
  if (pathname.startsWith('/api/trpc/')) {
    const procedure = pathname.slice('/api/trpc/'.length)
    const input =
      req.method === 'GET'
        ? JSON.parse(new URLSearchParams(search).get('input') ?? 'null')
        : JSON.parse((await readBody(req)) || 'null')
    return {
      status: 200,
      body: { result: { data: { procedure, method: req.method, who, input } } },
    }
  }
  if (pathname === '/graphql' && req.method === 'POST') {
    const env = JSON.parse(await readBody(req)) as { query?: string; variables?: unknown }
    const contentType = req.headers['content-type']
    return { status: 200, body: { data: { echo: { who, contentType, variables: env.variables } } } }
  }
  if (pathname === '/settings' && req.method === 'POST') {
    const body = {
      actionId: req.headers['next-action'] ?? null,
      accept: req.headers.accept ?? null,
      args: JSON.parse(await readBody(req)) as unknown,
      who,
    }
    return { status: 200, body, type: 'text/x-component' }
  }
  if (pathname === '/session') return { status: 200, body: { session: { token: SESSION_TOKEN } } }
  return null
}

const app = createServer(async (req, res) => {
  if (req.url === '/session/check') {
    // Session-token-authenticated route (the sealed capability replaces persona auth on the wire).
    const ok = req.headers['x-session-token'] === SESSION_TOKEN
    return json(res, ok ? 200 : 403, { valid: ok })
  }
  const key = String(req.headers['x-user'] ?? '')
  const who = users.get(key)
  if (!who) return json(res, 401, { error: 'unauthenticated' })
  const url = req.url ?? '/'
  if (url === '/me') return json(res, 200, { user: who, apiKey: key })
  if (req.method === 'POST' && url === '/notes') {
    const body = JSON.parse((await readBody(req)) || '{}') as { text?: string }
    const id = `n${notes.size + 1}`
    notes.set(id, { id, owner: who, text: body.text ?? '' })
    return json(res, 201, notes.get(id))
  }
  const helperReply = await protocolHelperRoutes(req, url, who)
  if (helperReply) return json(res, helperReply.status, helperReply.body, helperReply.type)
  const note = url.startsWith('/notes/') ? notes.get(url.slice('/notes/'.length)) : undefined
  return note ? json(res, 200, note) : json(res, 404, { error: 'not found' })
})
await new Promise<void>(r => app.listen(0, '127.0.0.1', r))
const port = (app.address() as AddressInfo).port
const origin = `http://127.0.0.1:${port}`
const reposDir = mkdtempSync(join(tmpdir(), 'kovo-repl-repos-'))
writeFileSync(join(reposDir, 'README.md'), 'demo repo\n')

test.after(async () => {
  await new Promise<void>(r => app.close(() => r()))
  rmSync(reposDir, { recursive: true, force: true })
})

function persona(handle: string, secret: string, tenantRef: string): ResolvedPersona {
  return {
    id: `persona-${handle}`,
    handle,
    roleLabel: handle,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-User',
    secret,
    canaryMarkers: [],
    tenantRef,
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
      ['alice', persona('alice', ALICE_SECRET, 't-home')],
      ['bob', persona('bob', BOB_SECRET, 't-other')],
    ]),
    canRead: candidate => candidate === origin,
    audit: () => {},
  }
}

function harness(backend: SandboxReplBackendPort = createLocalLoopbackReplBackend()) {
  const factLog = new HostFactLog()
  const seam: Array<ExploreSeamEvent | SandboxReplSeamEvent> = []
  const servers: ExploreRpcServer[] = []
  const pool = createSandboxReplPool({
    backend,
    assignmentId: 'c17-repl',
    runId: 'run-c17-repl',
    capacity: 1,
    onSeamEvent: e => seam.push(e),
    createServer: () => {
      const s = new ExploreRpcServer({
        broker: new RequestBroker(),
        grant: grant(),
        runId: 'run-c17-repl',
        assignmentId: 'c17-repl',
        targetOrigins: [origin],
        factLog,
        homeTenant: 't-home',
        reposDir,
        onSeamEvent: e => seam.push(e),
      })
      servers.push(s)
      return s
    },
  })
  return { pool, factLog, seam, servers }
}

const signal = () => AbortSignal.timeout(15_000)

test('one script turn: create -> read -> cross-persona probe with verbatim hostExchangeIds', async () => {
  const { pool, factLog, seam, servers } = harness()
  try {
    const code = `async function (ctx) {
      const me = await ctx.http({ path: '/me', persona: 'alice' })
      console.log('whoami', JSON.stringify(me.json))
      const created = await ctx.http({ method: 'POST', path: '/notes', persona: 'alice', json: { text: 'alice private' } })
      const own = await ctx.http({ path: '/notes/' + created.json.id, persona: 'alice' })
      const cross = await ctx.http({ path: '/notes/' + created.json.id, persona: 'bob' })
      return { me: me.json, created: created.json, own: own.status, cross: { status: cross.status, body: cross.json } }
    }`
    const out = await runSandboxScript(pool, { code }, signal())
    assert.equal(out.ok, true, out.error ?? out.stderr)
    assert.match(out.scriptRunId, /^repl-/)
    const result = out.result as {
      me: { user: string }
      created: { id: string }
      own: number
      cross: { status: number; body: { owner: string; text: string } }
    }
    assert.equal(result.me.user, 'alice')
    assert.equal(result.own, 200)
    assert.deepEqual(result.cross, {
      status: 200,
      body: { id: result.created.id, owner: 'alice', text: 'alice private' },
    })

    // Verbatim host exchange ids: transcript + HostFactLog carry every exchange under the same id.
    assert.equal(out.exchanges.length, 4)
    const server = servers[0]!
    for (const ex of out.exchanges) {
      assert.match(ex.hostExchangeId, /^gx-/)
      assert.ok(server.transcript.get(ex.hostExchangeId), 'exchange id is the real transcript id')
      const fact = factLog.getExchange(ex.hostExchangeId)
      assert.ok(fact, 'exchange mirrored into HostFactLog')
      assert.equal(fact.status, ex.status)
      assert.equal(fact.pathAndQuery, ex.path)
    }
    assert.deepEqual(
      out.exchanges.map(e => [e.method, e.persona, e.status]),
      [
        ['GET', 'alice', 200],
        ['POST', 'alice', 201],
        ['GET', 'alice', 200],
        ['GET', 'bob', 200],
      ],
    )
    // Home-tenant owner calls auto-tag as setup; the foreign-tenant probe stays untagged.
    assert.deepEqual(
      out.exchanges.map(e => e.arm),
      ['setup', 'setup', 'setup', null],
    )

    // Zero persona secrets in anything returned to the model.
    const returned = JSON.stringify(out)
    for (const secret of [ALICE_SECRET, BOB_SECRET]) assert.equal(returned.includes(secret), false)
    assert.match(out.stdout, /whoami/)

    const recorded = seam.filter(e => e.name === SWARM_REPL_BROKER_EXCHANGES_RECORDED)
    assert.equal(
      recorded.reduce((n, e) => n + (e as ExploreSeamEvent).count, 0),
      4,
    )
    const executed = seam.filter(
      e => e.name === SWARM_REPL_SCRIPTS_EXECUTED,
    ) as SandboxReplSeamEvent[]
    assert.deepEqual(
      executed.map(e => [e.ok, e.exchangeCount]),
      [[true, 4]],
    )

    // Warm reuse: the second run lands on the same pooled session and only reports its own exchanges.
    const again = await runSandboxScript(
      pool,
      { code: `return (await ctx.repos.list('/repos')).entries` },
      signal(),
    )
    assert.equal(again.ok, true, again.error ?? again.stderr)
    assert.deepEqual(again.result, [{ name: 'README.md', kind: 'file' }])
    assert.equal(again.exchanges.length, 0)
    assert.equal(pool.stats().created, 1)
  } finally {
    await pool.close()
  }
})

function rawRpc(
  server: ExploreRpcServer,
  op: string,
  args: Record<string, unknown> = {},
): Promise<{ ok: boolean; error?: string }> {
  const payload = JSON.stringify({ op, args })
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        socketPath: server.socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
          'x-kovo-rpc-token': server.token,
          'x-kovo-verify-nonce': server.nonce,
        },
      },
      res => {
        const chunks: Buffer[] = []
        res.on('data', (c: Buffer) => chunks.push(c))
        res.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))))
      },
    )
    req.once('error', reject)
    req.end(payload)
  })
}

test('exploration refuses verdict ops, escapes from /repos, and surfaces snippet errors redacted', async () => {
  const { pool, servers } = harness()
  try {
    const out = await runSandboxScript(
      pool,
      {
        code: `async (ctx) => {
        const bad = await ctx.repos.read('../../etc/hostname').then(() => 'read', e => e.message)
        const readme = await ctx.repos.read('README.md')
        throw new Error('stop after ' + readme.content.trim() + ' / ' + bad + ' / ${ALICE_SECRET}')
      }`,
      },
      signal(),
    )
    assert.equal(out.ok, false)
    assert.match(
      out.error ?? '',
      /stop after demo repo \/ ctx\.repos path escapes the repository snapshot\. \/ /,
    )
    assert.equal((out.error ?? '').includes(ALICE_SECRET), false)
    const server = servers[0]!
    for (const op of [
      'prove.accessBoundary',
      'composite.verify',
      'capability.seal',
      'transcript',
      'http',
    ]) {
      const res = await rawRpc(server, op)
      assert.equal(res.ok, false)
      assert.match(res.error ?? '', /never adjudicates/)
    }
  } finally {
    await pool.close()
  }
})

test('container contract: --network none --read-only, only the RPC mount dir crosses into the session', async () => {
  const args = workerContainerCreateArgs({
    name: 'kovo-test',
    image: 'kovo-worker:test',
    assignmentId: 'a',
    runLabel: 'r',
  } as Parameters<typeof workerContainerCreateArgs>[0])
  assert.equal(args[args.indexOf('--network') + 1], 'none')
  assert.ok(args.includes('--read-only'))
  assert.ok(args.includes('ALL'))

  const seen: unknown[] = []
  const local = createLocalLoopbackReplBackend()
  const spy: SandboxReplBackendPort = {
    openSession: (id, sig, opts) => {
      seen.push(opts)
      return local.openSession(id, sig, opts)
    },
  }
  const { pool, servers } = harness(spy)
  try {
    await runSandboxScript(pool, { code: `return 1` }, signal())
    assert.deepEqual(Object.keys(seen[0] as object).sort(), ['rpcMountDir', 'runId'])
    assert.equal((seen[0] as { rpcMountDir: string }).rpcMountDir, servers[0]!.hostDir)
    const opts = JSON.stringify(seen)
    for (const secret of [ALICE_SECRET, BOB_SECRET]) assert.equal(opts.includes(secret), false)
  } finally {
    await pool.close()
  }
  const script = buildReplScript('async (ctx) => 1')
  assert.equal(script.includes(ALICE_SECRET), false)
  assert.ok(script.includes('socketPath: __kovoSock'), 'the RPC socket is the only host channel')
  assert.equal(RUN_SANDBOX_SCRIPT_PI_TOOL.name, 'run_sandbox_script')
  assert.deepEqual(RUN_SANDBOX_SCRIPT_PI_TOOL.parameters.required, ['code'])
})

test('helper SDK: personas, protocol-shaped nextAction/trpc/gql, actions + world discovery', async () => {
  const { pool, factLog } = harness()
  try {
    const code = `async function (ctx) {
      const personas = await ctx.personas()
      const before = (await ctx.actions()).actions.length
      const q = await ctx.trpc('alice', 'notes.list', { limit: 2 })
      const m = await ctx.trpc('bob', 'notes.add', { text: 'hi' }, { mutation: true })
      const g = await ctx.gql('alice', '/graphql', 'query Viewer { viewer { id } }', { first: 1 })
      const a = await ctx.nextAction(null, '/settings', 'a1b2c3d4e5f6', [{ theme: 'dark' }], { headers: { 'x-user': 'unused' } })
      const a2 = await ctx.nextAction('alice', '/settings', 'a1b2c3d4e5f6', { theme: 'light' })
      return { personas, before, q: q.json, m: m.json, g: g.json, a: a.status, a2: a2.json,
        actions: (await ctx.actions()).actions, world: await ctx.world() }
    }`
    const out = await runSandboxScript(pool, { code }, signal())
    assert.equal(out.ok, true, out.error ?? out.stderr)
    const r = out.result as {
      personas: Array<Record<string, unknown>>
      before: number
      q: { result: { data: Record<string, unknown> } }
      m: { result: { data: Record<string, unknown> } }
      g: { data: { echo: Record<string, unknown> } }
      a: number
      a2: Record<string, unknown>
      actions: Array<{ transport: string; opId: string; method: string; path: string }>
      world: {
        exchangeCount: number
        totalObservedExchanges: number
        scannedObservedExchanges: number
        truncatedObservedExchanges: number
        origins: string[]
        personas: string[]
        routes: string[]
        recentExchanges: Array<{ hostExchangeId: string }>
      }
    }
    assert.deepEqual(r.personas, [
      { handle: 'alice', roleLabel: 'alice', tenantRef: 't-home', privilege: null },
      { handle: 'bob', roleLabel: 'bob', tenantRef: 't-other', privilege: null },
    ])
    assert.equal(r.before, 0)
    // tRPC query -> GET ?input=; mutation -> POST JSON body.
    assert.deepEqual(r.q.result.data, {
      procedure: 'notes.list',
      method: 'GET',
      who: 'alice',
      input: { limit: 2 },
    })
    assert.deepEqual(r.m.result.data, {
      procedure: 'notes.add',
      method: 'POST',
      who: 'bob',
      input: { text: 'hi' },
    })
    assert.deepEqual(r.g.data.echo, {
      who: 'alice',
      contentType: 'application/json',
      variables: { first: 1 },
    })
    // Anonymous Server Action call never gets a persona credential; the persona call is framed correctly.
    assert.equal(r.a, 401)
    assert.deepEqual(r.a2, {
      actionId: 'a1b2c3d4e5f6',
      accept: 'text/x-component',
      args: [{ theme: 'light' }],
      who: 'alice',
    })

    assert.deepEqual(r.actions.map(x => [x.transport, x.method, x.path]).sort(), [
      ['graphql', 'POST', '/graphql'],
      ['next-action', 'POST', '/settings'],
      ['trpc', 'GET', '/api/trpc/notes.list'],
      ['trpc', 'POST', '/api/trpc/notes.add'],
    ])
    assert.ok(r.actions.some(x => x.opId === 'next-action:a1b2c3d4e5f6'))

    assert.deepEqual(r.world.origins, [origin])
    // Under the scan cap: every observed exchange decoded, zero truncation surfaced.
    assert.deepEqual(
      [
        r.world.exchangeCount,
        r.world.totalObservedExchanges,
        r.world.scannedObservedExchanges,
        r.world.truncatedObservedExchanges,
      ],
      [5, 5, 5, 0],
    )
    assert.deepEqual(r.world.personas, ['alice', 'bob'])
    assert.ok(r.world.routes.includes('GET /api/trpc/notes.list'))
    assert.ok(r.world.routes.includes('POST /settings'))
    assert.deepEqual(
      r.world.recentExchanges.map(e => e.hostExchangeId),
      out.exchanges.map(e => e.hostExchangeId),
    )

    // Every helper call is a brokered, recorded exchange with a real host id.
    assert.deepEqual(
      out.exchanges.map(e => [e.method, e.path.split('?')[0], e.persona]),
      [
        ['GET', '/api/trpc/notes.list', 'alice'],
        ['POST', '/api/trpc/notes.add', 'bob'],
        ['POST', '/graphql', 'alice'],
        ['POST', '/settings', null],
        ['POST', '/settings', 'alice'],
      ],
    )
    for (const ex of out.exchanges) {
      assert.match(ex.hostExchangeId, /^gx-/)
      assert.ok(factLog.getExchange(ex.hostExchangeId), 'helper exchange mirrored into HostFactLog')
    }
    const returned = JSON.stringify(out)
    for (const secret of [ALICE_SECRET, BOB_SECRET]) assert.equal(returned.includes(secret), false)
  } finally {
    await pool.close()
  }
})

test('ctx.world / ctx.actions surface the observed-exchange scan cap instead of silently slicing', async () => {
  const { pool, factLog } = harness()
  const seeded = 8_005
  for (let i = 0; i < seeded; i++)
    factLog.recordExchange({
      exchangeId: `seed_${i}`,
      origin,
      method: 'GET',
      pathAndQuery: `/api/items/${i}`,
      status: 200,
      requestHeaders: {},
      rawRequestBody: null,
      responseHeaders: {},
      rawResponseBody: null,
      actor: 'alice',
    })
  try {
    const code = `async function (ctx) {
      const w = await ctx.world()
      const a = await ctx.actions()
      return {
        world: [w.exchangeCount, w.totalObservedExchanges, w.scannedObservedExchanges, w.truncatedObservedExchanges],
        actions: [a.totalObservedExchanges, a.scannedObservedExchanges, a.truncatedObservedExchanges],
      }
    }`
    const out = await runSandboxScript(pool, { code }, signal())
    assert.equal(out.ok, true, out.error ?? out.stderr)
    const r = out.result as { world: number[]; actions: number[] }
    assert.deepEqual(r.world, [seeded, seeded, 8_000, seeded - 8_000])
    assert.deepEqual(r.actions, [seeded, 8_000, seeded - 8_000])
  } finally {
    await pool.close()
  }
})

test('ctx.seal mints a cap: handle usable in later calls without returning the raw value', async () => {
  const { pool, servers } = harness()
  try {
    const code = `async (ctx) => {
      const src = await ctx.http({ path: '/session', persona: 'alice' })
      const sealed = await ctx.seal(src.exchangeId, '$.session.token')
      const again = await ctx.seal(src.exchangeId, '$.session.token')
      const check = await ctx.http({ path: '/session/check', persona: 'alice', headers: { 'x-session-token': sealed.handle } })
      console.log('sealed', JSON.stringify(sealed))
      return { sealed, same: again.handle === sealed.handle, check: check.status }
    }`
    const out = await runSandboxScript(pool, { code }, signal())
    assert.equal(out.ok, true, out.error ?? out.stderr)
    const r = out.result as {
      sealed: { handle: string; exchangeId: string; jsonPath: string }
      same: boolean
      check: number
    }
    assert.match(r.sealed.handle, /^cap:hop_gx-[^:]+:session_token$/)
    assert.equal(r.sealed.jsonPath, '$.session.token')
    assert.equal(r.sealed.exchangeId, out.exchanges[0]!.hostExchangeId)
    assert.equal(r.same, true)
    assert.equal(r.check, 200, 'the sealed handle resolves host-side on a later brokered call')
    assert.equal(out.result && JSON.stringify(out.result).includes(SESSION_TOKEN), false)
    assert.equal(out.stdout.includes(SESSION_TOKEN), false)
    assert.match(out.stdout, /sealed/)
    assert.equal(JSON.stringify(out).includes(SESSION_TOKEN), false)
    // Raw capability.seal stays refused even though the ctx.seal helper is served.
    const raw = await rawRpc(servers[0]!, 'capability.seal', { exchangeId: r.sealed.exchangeId })
    assert.equal(raw.ok, false)
  } finally {
    await pool.close()
  }
})

test('REPL-1: a pooled server whose start() fails is closed so its hostDir never leaks', async () => {
  let closed = 0
  const failingServer = {
    hostDir: '/nonexistent-kovo-repl-hostdir',
    start: async () => {
      throw new Error('listen EADDRINUSE')
    },
    close: async () => {
      closed++
    },
  } as unknown as ExploreRpcServer
  let opened = 0
  const pool = createSandboxReplPool({
    backend: {
      async openSession() {
        opened++
        throw new Error('must not open a session for a server that failed to start')
      },
    },
    assignmentId: 'repl-start-failure',
    runId: 'run-repl-start-failure',
    capacity: 1,
    createServer: () => failingServer,
  })
  try {
    await assert.rejects(pool.acquire(signal()), /EADDRINUSE/)
    assert.equal(closed, 1)
    assert.equal(opened, 0)
  } finally {
    await pool.close()
  }
})

test('REPL-2: the model-supplied purpose is recorded (bounded, single-line, redacted) on the seam event', async () => {
  const { pool, seam } = harness()
  try {
    const purpose = `  map  note\nownership  ${ALICE_SECRET} ${'x'.repeat(600)}`
    await runSandboxScript(pool, { code: 'async () => 1', purpose }, signal())
    await runSandboxScript(pool, { code: 'async () => 2', purpose: '   ' }, signal())
    const events = seam.filter(
      (e): e is SandboxReplSeamEvent => e.name === SWARM_REPL_SCRIPTS_EXECUTED,
    )
    assert.equal(events.length, 2)
    const recorded = events[0]!.purpose ?? ''
    assert.match(recorded, /^map note ownership /)
    assert.equal(recorded.includes('\n'), false)
    assert.equal(recorded.includes(ALICE_SECRET), false)
    assert.ok(recorded.length <= 200)
    assert.equal('purpose' in events[1]!, false)
  } finally {
    await pool.close()
  }
})

/**
 * C17 Phase 2A — `ExploreRpcServer` + `runSandboxScript` hermetic loopback E2E (<2s).
 *
 * One script turn does create -> read -> cross-persona read against a local app; the test locks verbatim
 * `hostExchangeId` capture (transcript + HostFactLog), full redacted JSON return, persona-secret redaction
 * in stdout/result/exchanges, home-tenant `arm: 'setup'` auto-tagging, verdict-op refusal, `ctx.repos`
 * containment, pool reuse, seam events, and the `--network none --read-only` container contract.
 */
import assert from 'node:assert/strict'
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

function json(res: ServerResponse, status: number, body: unknown): void {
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

const app = createServer(async (req, res) => {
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

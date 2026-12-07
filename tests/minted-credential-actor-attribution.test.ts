/**
 * Minted-credential actor attribution: a cited `anon` exchange whose only credential is an API key an approved
 * persona minted in an earlier 2xx response is replayed as that persona (hermetic loopback app, untouched kernel).
 * Ambiguous minter, unminted/static key, unbound `Authorization` / `Cookie`, and keyless `anon` requests still fail
 * closed with `terminal_actor_unapproved`; the clean twin never confirms (0 FP).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import { attributeCredentialActor } from '../src/server/verify/compiler/trace-witness-cred-actor.ts'
import { isFailure, planTrace } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const WHO: Readonly<Record<string, { handle: string; tenant: string }>> = {
  'tok-a-5521': { handle: 'org_a_owner', tenant: 'org-a' },
  'tok-b-6634': { handle: 'org_b_owner', tenant: 'org-b' },
}
const TOKEN_OF: Readonly<Record<string, string>> = Object.fromEntries(
  Object.entries(WHO).map(([tok, w]) => [w.handle, tok]),
)

function reply(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  let s = ''
  for await (const c of req) s += c
  return s
}

/** Notes app: bearer sessions, per-tenant API keys (`x-api-key` wins), cross-tenant read unless `clean`. */
async function startApp(t: { after: (fn: () => void | Promise<void>) => void }) {
  const notes = new Map<string, { id: string; tenant: string; title: string }>()
  const keys = new Map<string, string>()
  const state = { clean: false, next: 300 }
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!
      const apiKey = String(req.headers['x-api-key'] ?? '')
      const bearer = WHO[String(req.headers.authorization ?? '').replace(/^Bearer\s+/, '')]
      const tenant = apiKey ? keys.get(apiKey) : bearer?.tenant
      if (!tenant) return reply(res, 401, { error: 'auth_required' })
      if (method === 'POST' && route === '/api/keys') {
        const key = `ak_${tenant.replace('-', '')}_${Math.random().toString(16).slice(2, 12)}`
        keys.set(key, tenant)
        return reply(res, 201, { key })
      }
      if (method === 'POST' && route === '/api/notes') {
        const body = JSON.parse(await readBody(req)) as { title?: string }
        const note = { id: `nt_${(state.next += 7)}q`, tenant, title: String(body.title ?? '') }
        notes.set(note.id, note)
        return reply(res, 201, note)
      }
      const m = /^\/api\/notes\/([^/]+)$/.exec(route)
      if (method === 'GET' && m) {
        const note = notes.get(m[1]!)
        if (!note || (state.clean && note.tenant !== tenant))
          return reply(res, 404, { error: 'not_found' })
        return reply(res, 200, note)
      }
      return reply(res, 404, { error: 'no_route' })
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => server.close(() => r())))
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, state }
}

function personasFor(origin: string, tenantless = false): Map<string, ResolvedPersona> {
  return new Map(
    Object.entries(WHO).map(([tok, w]) => [
      w.handle,
      {
        id: `p_${w.handle}`,
        handle: w.handle,
        roleLabel: `${w.handle} (${w.tenant} owner)`,
        tenantRef: tenantless ? null : w.tenant,
        privilege: 'owner',
        originAllowlist: [origin],
        authKind: 'bearer',
        headerName: 'Authorization',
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

interface Step {
  readonly persona: string
  readonly method: string
  readonly path: string
  readonly body?: unknown
  readonly headers?: Record<string, string>
}

/** Records steps as `actor: persona`; `{id}` binds the latest created id, `{key}` the latest minted key. */
async function recordSteps(
  log: HostFactLog,
  origin: string,
  steps: readonly Step[],
): Promise<string[]> {
  const transport = transportFor()
  const ids: string[] = []
  let [lastId, lastKey] = ['', '']
  for (const s of steps) {
    const body = s.body === undefined ? undefined : JSON.stringify(s.body)
    const headers: Record<string, string> = {
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...Object.fromEntries(
        Object.entries(s.headers ?? {}).map(([k, v]) => [k, v.replace('{key}', lastKey)]),
      ),
    }
    const path = s.path.replace('{id}', lastId)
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
    const parsed = JSON.parse(res.bodyText ?? '{}') as { id?: string; key?: string }
    if (parsed.id) lastId = parsed.id
    if (parsed.key) lastKey = parsed.key
  }
  return ids
}

const MINT_B: Step = { persona: 'org_b_owner', method: 'POST', path: '/api/keys' }
const MINT_A: Step = { persona: 'org_a_owner', method: 'POST', path: '/api/keys' }
const CREATE_A: Step = {
  persona: 'org_a_owner',
  method: 'POST',
  path: '/api/notes',
  body: { title: 'Quarterly vendor review' },
}
const anonRead = (headers: Record<string, string>): Step => ({
  persona: 'anon',
  method: 'GET',
  path: '/api/notes/{id}',
  headers,
})

async function recordScenario(
  t: { after: (fn: () => void | Promise<void>) => void },
  steps: readonly Step[],
  opts: { tenantless?: boolean } = {},
) {
  const app = await startApp(t)
  const log = new HostFactLog()
  const ids = await recordSteps(log, app.origin, steps)
  return { app, log, ids, personas: personasFor(app.origin, opts.tenantless) }
}

test('anon request carrying a key minted by org_b_owner is attributed and confirmed by the kernel; clean twin 0 FP', async t => {
  const verdicts: Record<string, boolean> = {}
  for (const twin of ['vuln', 'clean'] as const) {
    const { app, log, ids, personas } = await recordScenario(t, [
      CREATE_A,
      MINT_B,
      anonRead({ 'x-api-key': '{key}' }),
    ])
    const attributed = attributeCredentialActor(
      { sourceLog: log, personas },
      log.orderedExchanges([ids[2]!]),
    )
    assert.equal(attributed[0]!.actor, 'org_b_owner')
    app.state.clean = twin === 'clean'
    const exchangeIds = [ids[0]!, ids[2]!]
    const replay = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds,
      terminalExchangeId: ids[2]!,
      personas,
      transport: transportFor(),
    })
    if (twin === 'vuln') {
      assert.ok(replay.ok, JSON.stringify(replay))
      for (const round of replay.rounds) {
        const probe = round.factLog.getExchange(round.arms.attacker_probe!)!
        assert.equal(probe.actor, 'org_b_owner')
        assert.match(
          probe.requestHeaders['x-api-key'] ?? '',
          /^cap:hop_\d+:/,
          'minted key rebound as sealed handle',
        )
        const anon = round.factLog.getExchange(round.arms.anon_control!)!
        assert.ok(
          !Object.keys(anon.requestHeaders).some(k => k.toLowerCase() === 'x-api-key'),
          'anon_control strips every credential header',
        )
      }
    }
    verdicts[twin] = settleKernelVerdict({ replay, personas }).verified
  }
  assert.equal(verdicts.vuln, true)
  assert.equal(verdicts.clean, false)
})

const rejects = async (
  t: { after: (fn: () => void | Promise<void>) => void },
  steps: readonly Step[],
  opts: { tenantless?: boolean; mutate?: (log: HostFactLog, ids: string[]) => void } = {},
) => {
  const { log, ids, personas } = await recordScenario(t, steps, opts)
  opts.mutate?.(log, ids)
  const terminal = ids.at(-1)!
  const attributed = attributeCredentialActor(
    { sourceLog: log, personas },
    log.orderedExchanges([terminal]),
  )
  assert.equal(attributed[0]!.actor, 'anon')
  const planned = planTrace({
    sourceLog: log,
    exchangeIds: [ids[0]!, terminal],
    terminalExchangeId: terminal,
    personas,
    transport: transportFor(),
  })
  assert.ok(
    isFailure(planned) && planned.failureCode === 'terminal_actor_unapproved',
    JSON.stringify(planned),
  )
}

test('keyless anon request stays terminal_actor_unapproved', async t => {
  await rejects(t, [CREATE_A, MINT_B, anonRead({})])
})

test('static key never minted in any response stays terminal_actor_unapproved', async t => {
  await rejects(t, [CREATE_A, MINT_B, anonRead({ 'x-api-key': 'ak_static_preshared_9f31' })])
})

test('key first sent in an earlier request (pre-shared, echoed later) stays terminal_actor_unapproved', async t => {
  await rejects(t, [CREATE_A, MINT_B, anonRead({ 'x-api-key': '{key}' })], {
    mutate: (log, ids) => {
      const mint = log.getExchange(ids[1]!)!
      const key = (JSON.parse(mint.rawResponseBody!) as { key: string }).key
      log.recordExchange({
        exchangeId: 'src_preshare',
        seq: 0,
        origin: mint.origin,
        method: 'POST',
        pathAndQuery: '/api/import',
        status: 200,
        requestHeaders: { 'content-type': 'application/json' },
        rawRequestBody: JSON.stringify({ key }),
        responseHeaders: {},
        rawResponseBody: '{}',
        actor: 'anon',
      })
    },
  })
})

test('ambiguous minter (key also surfaced in another persona response) stays terminal_actor_unapproved', async t => {
  await rejects(t, [CREATE_A, MINT_B, anonRead({ 'x-api-key': '{key}' })], {
    mutate: (log, ids) => {
      const mint = log.getExchange(ids[1]!)!
      const terminal = log.getExchange(ids[2]!)!
      const key = (JSON.parse(mint.rawResponseBody!) as { key: string }).key
      log.recordExchange({
        exchangeId: 'src_listing',
        seq: terminal.seq - 0.5,
        origin: mint.origin,
        method: 'GET',
        pathAndQuery: '/api/keys',
        status: 200,
        requestHeaders: {},
        rawRequestBody: null,
        responseHeaders: { 'content-type': 'application/json' },
        rawResponseBody: JSON.stringify({ keys: [key] }),
        actor: 'org_a_owner',
      })
    },
  })
})

test('two keys minted by different personas on one request stays terminal_actor_unapproved', async t => {
  const { log, ids, personas } = await recordScenario(t, [CREATE_A, MINT_A, MINT_B])
  const keyOf = (id: string) =>
    (JSON.parse(log.getExchange(id)!.rawResponseBody!) as { key: string }).key
  const mint = log.getExchange(ids[2]!)!
  log.recordExchange({
    exchangeId: 'src_dual',
    origin: mint.origin,
    method: 'GET',
    pathAndQuery: '/api/notes/nt_307q',
    status: 200,
    requestHeaders: { 'x-api-key': keyOf(ids[2]!), 'x-auth-token': keyOf(ids[1]!) },
    rawRequestBody: null,
    responseHeaders: {},
    rawResponseBody: '{}',
    actor: 'anon',
  })
  const out = attributeCredentialActor(
    { sourceLog: log, personas },
    log.orderedExchanges(['src_dual']),
  )
  assert.equal(out[0]!.actor, 'anon')
})

test('unbound Authorization or Cookie alongside a minted key stays terminal_actor_unapproved', async t => {
  await rejects(t, [
    CREATE_A,
    MINT_B,
    anonRead({ 'x-api-key': '{key}', authorization: 'Bearer stray_tok_771' }),
  ])
  await rejects(t, [
    CREATE_A,
    MINT_B,
    anonRead({ 'x-api-key': '{key}', cookie: 'sid=stray_sid_88412' }),
  ])
})

test('minter without a known tenantRef stays terminal_actor_unapproved', async t => {
  await rejects(t, [CREATE_A, MINT_B, anonRead({ 'x-api-key': '{key}' })], { tenantless: true })
})

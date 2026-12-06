/**
 * Witness replay back-resolution of an uncited, client-named victim upsert (`PUT /spaces/S/pages/P`) followed by the
 * attacker's read of the very same path. The identifiers ride the victim's REQUEST (never minted in its response), so
 * only the strict same-path resolver binds them: cross-tenant personas, same origin, REST, a 2xx upsert on EXACTLY the
 * terminal path, and a terminal response returning a victim-authored body string the attacker never sent. The leaky
 * twin confirms with a fresh canary per round; every clean twin and near-miss shape rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { nextHintFor, settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS: Readonly<Record<string, { tenant: string }>> = {
  'tok-upsert-a-owner-1111': { tenant: 'org-a' },
  'tok-upsert-b-owner-2222': { tenant: 'org-b' },
  'tok-upsert-b-editor-3333': { tenant: 'org-b' },
}
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-upsert-a-owner-1111',
  org_b_owner: 'tok-upsert-b-owner-2222',
  org_b_editor: 'tok-upsert-b-editor-3333',
}

interface Page {
  id: string
  tenant: string
  space: string
  slug: string
  title: string
  content: string
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

const view = (p: Page) => ({
  id: p.id,
  space: p.space,
  slug: p.slug,
  title: p.title,
  content: p.content,
})

/**
 * Wiki fixture: client-named page upserts per variant (the server assigns a stable page id). `leaky` reads ignore tenancy, `secure` denies (403), `hidden`
 * conceals (404), `public` serves anyone (anon too), `self` only lists the caller's own pages (never echoes others).
 */
async function startApp(t: { after: (fn: () => void | Promise<void>) => void }): Promise<string> {
  const pages = new Map<string, Page>()
  let seq = 0x5a1f
  const idFor = (key: string): string =>
    pages.get(key)?.id ?? `pg_${(seq += 0x1d).toString(16)}e7c4`
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const url = new URL(req.url ?? '/', 'http://fixture.local')
      const parts = url.pathname.split('/').filter(Boolean)
      const auth = req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''
      const actor = TOKENS[auth] ?? null
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      const [api, variant = '', spacesSeg, space = '', pagesSeg, slugSeg] = parts
      if (api !== 'api' || spacesSeg !== 'spaces' || pagesSeg !== 'pages')
        return sendJson(res, 404, { error: 'no_route' })
      // Collection create: the slug rides the body; a prefix of the item path only.
      if (method === 'POST' && parts.length === 5) {
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        const slug = String(body.slug ?? '')
        const page: Page = {
          id: idFor(`${variant}/${space}/${slug}`),
          tenant: actor.tenant,
          space,
          slug,
          title: String(body.title ?? ''),
          content: String(body.content ?? ''),
        }
        pages.set(`${variant}/${space}/${slug}`, page)
        return sendJson(res, 201, view(page))
      }
      if (parts.length !== 6 || !slugSeg) return sendJson(res, 404, { error: 'no_route' })
      const key = `${variant}/${space}/${slugSeg}`
      if (method === 'PUT') {
        if (!actor) return sendJson(res, 401, { error: 'auth_required' })
        if (req.headers['if-none-match'] === '*' && pages.has(key))
          return sendJson(res, 412, { error: 'precondition_failed' })
        const page: Page = {
          id: idFor(key),
          tenant: actor.tenant,
          space,
          slug: slugSeg,
          title: String(body.title ?? ''),
          content: String(body.content ?? ''),
        }
        pages.set(key, page)
        return sendJson(res, 200, view(page))
      }
      if (method !== 'GET') return sendJson(res, 405, { error: 'method_not_allowed' })
      const page = pages.get(key)
      if (variant === 'public')
        return page ? sendJson(res, 200, view(page)) : sendJson(res, 404, {})
      if (!actor) return sendJson(res, 401, { error: 'auth_required' })
      if (variant === 'self') {
        const own = [...pages.values()].filter(p => p.tenant === actor.tenant).map(p => p.slug)
        return sendJson(res, 200, { viewer: actor.tenant, ownSlugs: own })
      }
      if (!page) return sendJson(res, 404, { error: 'not_found' })
      if (variant === 'secure' && page.tenant !== actor.tenant)
        return sendJson(res, 403, { error: 'forbidden' })
      if (variant === 'hidden' && page.tenant !== actor.tenant)
        return sendJson(res, 404, { error: 'not_found' })
      return sendJson(res, 200, view(page))
    })().catch(() => sendJson(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef})`,
      tenantRef,
      privilege: 'owner',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner', 'org-a')],
    ['org_b_owner', mk('org_b_owner', 'org-b')],
    ['org_b_editor', mk('org_b_editor', 'org-b')],
  ])
}

/** Broker stand-in: injects the persona bearer (never from the frame) and returns a host exchange id. */
function makeTransport(): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? PERSONA_TOKEN[req.principalId] : undefined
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

interface WireCall {
  readonly persona: string
  readonly method: string
  readonly path: string
  readonly headers?: Record<string, string>
  readonly body?: string
}

const JSON_CT = { 'content-type': 'application/json' }
const PAGE_BODY = JSON.stringify({
  title: 'Roadmap planning 2027',
  content: 'Acquisition shortlist draft',
})

function harness(origin: string) {
  const transport = makeTransport()
  const personas = makePersonas(origin)
  const log = new HostFactLog()
  const call = (c: WireCall) =>
    transport({
      origin,
      method: c.method,
      path: c.path,
      headers: c.headers ?? {},
      ...(c.body ? { body: c.body } : {}),
      principalId: c.persona,
    })
  const record = async (c: WireCall): Promise<string> => {
    const res = await call(c)
    const id = `src_${res.exchangeId}`
    log.recordExchange({
      exchangeId: id,
      origin,
      method: c.method,
      pathAndQuery: c.path,
      status: res.status,
      requestHeaders: c.headers ?? {},
      rawRequestBody: c.body ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: c.persona,
    })
    return id
  }
  const upsert = (variant: string, persona = 'org_a_owner', headers: Record<string, string> = {}) =>
    record({
      persona,
      method: 'PUT',
      path: `/api/${variant}/spaces/eng/pages/roadmap-2027`,
      headers: { ...JSON_CT, ...headers },
      body: PAGE_BODY,
    })
  const attackerRead = (variant: string) =>
    record({
      persona: 'org_b_owner',
      method: 'GET',
      path: `/api/${variant}/spaces/eng/pages/roadmap-2027`,
    })
  const replay = async (exchangeIds: readonly string[]) => {
    const replayed = await replayTraceWithHostCanaries({
      sourceLog: log,
      exchangeIds,
      personas,
      transport,
    })
    return { replay: replayed, verdict: settleKernelVerdict({ replay: replayed, personas }) }
  }
  return { call, record, upsert, attackerRead, replay }
}

test('leaky twin: uncited victim PUT upsert back-resolves and confirms with a fresh canary per round', async t => {
  const h = harness(await startApp(t))
  await h.upsert('leaky')
  const terminal = await h.attackerRead('leaky')
  const res = await h.replay([terminal])
  assert.ok(res.replay.ok, JSON.stringify(res.replay))
  assert.equal(res.replay.witnessMode, 'victim_seed')
  assert.equal(res.replay.victimPersona, 'org_a_owner')
  const [r0, r1] = res.replay.rounds
  assert.notEqual(r0!.victimCanary, r1!.victimCanary, 'fresh canary per round')
  const setup0 = r0!.factLog.getExchange(r0!.arms.victim_setup!)!
  assert.equal(setup0.method, 'PUT')
  assert.equal(setup0.actor, 'org_a_owner')
  assert.ok(setup0.rawRequestBody?.includes(r0!.victimCanary), 'replayed upsert carries the canary')
  assert.equal(res.verdict.verified, true, JSON.stringify(res.verdict))
})

test('clean twins: 403 and 404 reads of a victim upsert never confirm (0 FP)', async t => {
  const h = harness(await startApp(t))
  for (const twin of ['secure', 'hidden']) {
    await h.upsert(twin)
    const res = await h.replay([await h.attackerRead(twin)])
    assert.equal(res.verdict.verified, false, `${twin}: ${JSON.stringify(res.verdict)}`)
  }
})

test('public route: anon control also reads the seeded page => public_route_or_anon_canary_leak', async t => {
  const h = harness(await startApp(t))
  await h.upsert('public')
  const res = await h.replay([await h.attackerRead('public')])
  assert.ok(res.replay.ok, JSON.stringify(res.replay))
  assert.ok(!res.verdict.verified, JSON.stringify(res.verdict))
  assert.equal(res.verdict.failureCode, 'public_route_or_anon_canary_leak')
})

test('self endpoint that never echoes the victim body stays no_victim_setup', async t => {
  const h = harness(await startApp(t))
  await h.upsert('self')
  const res = await h.replay([await h.attackerRead('self')])
  assert.ok(
    !res.replay.ok && res.replay.failureCode === 'no_victim_setup',
    JSON.stringify(res.replay),
  )
  assert.equal(res.verdict.verified, false)
})

test('same-tenant victim upsert is not a cross-tenant witness (no_victim_setup)', async t => {
  const h = harness(await startApp(t))
  await h.upsert('leaky', 'org_b_editor')
  const res = await h.replay([await h.attackerRead('leaky')])
  assert.ok(
    !res.replay.ok && res.replay.failureCode === 'no_victim_setup',
    JSON.stringify(res.replay),
  )
  assert.equal(res.verdict.verified, false)
})

test('victim upsert answered with a 4xx never back-resolves (no_victim_setup)', async t => {
  const h = harness(await startApp(t))
  // Out-of-band (unrecorded) victim write creates the page; the recorded conditional PUT is then refused (412).
  await h.call({
    persona: 'org_a_owner',
    method: 'PUT',
    path: '/api/leaky/spaces/eng/pages/roadmap-2027',
    headers: JSON_CT,
    body: PAGE_BODY,
  })
  await h.upsert('leaky', 'org_a_owner', { 'if-none-match': '*' })
  const res = await h.replay([await h.attackerRead('leaky')])
  assert.ok(
    !res.replay.ok && res.replay.failureCode === 'no_victim_setup',
    JSON.stringify(res.replay),
  )
  assert.equal(res.verdict.verified, false)
})

test('collection POST matching only a path prefix never back-resolves (no_victim_setup)', async t => {
  const h = harness(await startApp(t))
  await h.record({
    persona: 'org_a_owner',
    method: 'POST',
    path: '/api/leaky/spaces/eng/pages',
    headers: JSON_CT,
    body: JSON.stringify({
      slug: 'roadmap-2027',
      title: 'Roadmap planning 2027',
      content: 'Acquisition shortlist draft',
    }),
  })
  const res = await h.replay([await h.attackerRead('leaky')])
  assert.ok(
    !res.replay.ok && res.replay.failureCode === 'no_victim_setup',
    JSON.stringify(res.replay),
  )
  assert.equal(res.verdict.verified, false)
})

test('secondary_fk_unplannable carries an actionable Mode 3 hint (not the generic default)', () => {
  const hint = nextHintFor('secondary_fk_unplannable')
  assert.notEqual(hint, nextHintFor('__unknown_failure_code__'))
  assert.match(hint, /victim listing/)
})

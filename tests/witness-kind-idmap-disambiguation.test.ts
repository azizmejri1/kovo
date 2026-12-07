/**
 * Wave #9 Lane A: kind-scoped entity-id disambiguation in witness replay (`entity_slot_ambiguous`).
 *
 * Per-table auto-increment primary keys collide across entity kinds (every table starts at `1`), so a flat
 * `recorded -> fresh` id map cannot rebind a dual-kind URL (`/boards/1/reports/1`). The hermetic loopback app below
 * gives every table its own sequence and stride; each vulnerable trace confirms through the UNTOUCHED kernel, the clean
 * twin (tenant-enforcing) rejects (0 FP), non-entity small-int scalars (`?page=1`, `?with_ids=1`, `priority: 1`) ride
 * verbatim, and a genuine same-kind collision still fails closed.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  compileVariant,
  decodeTemplate,
  type CompiledRequestTemplate,
} from '../src/server/protocol/request-compiler.ts'
import {
  createKindIdRegistry,
  learnKindIds,
  slotAmbiguity,
} from '../src/server/verify/compiler/trace-witness-kind-idmap.ts'
import { jsonLeaves } from '../src/server/verify/compiler/trace-witness-plan.ts'
import {
  idRebindings,
  replayTraceWithHostCanaries,
} from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS: Readonly<Record<string, string>> = { 'tok-a-1111': 'org-a', 'tok-b-2222': 'org-b' }
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-1111',
  org_b_owner: 'tok-b-2222',
}

type Rec = Record<string, unknown>
interface Row {
  id: number
  tenant: string
  title: string
  parent: number
}

function reply(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

/** Independent per-table sequences, all starting at `1` with distinct strides (cross-kind small-int collisions). */
function table(stride: number) {
  const rows = new Map<number, Row>()
  let next = 1 - stride
  return {
    rows,
    add(tenant: string, title: string, parent: number): Row {
      const row = { id: (next += stride), tenant, title, parent }
      rows.set(row.id, row)
      return row
    },
  }
}

/** Multi-tenant nested-resource REST app; `enforce` = the clean twin (tenant check on every read). */
async function startApp(
  t: { after: (fn: () => void | Promise<void>) => void },
  enforce: boolean,
): Promise<string> {
  const boards = table(1)
  const reports = table(2)
  const imports = table(3)
  const uploads = table(5)
  const cards = table(4)
  const notes = table(6)
  // Standalone creates attach to the caller's latest parent (their request never carries the parent id).
  const latest = new Map<string, Row>()
  let innerSeq = 0
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const url = new URL(req.url ?? '/', 'http://x')
      const p = url.pathname.split('/').filter(Boolean)
      const tenant = TOKENS[req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''] ?? null
      if (!tenant) return reply(res, 401, { detail: 'auth_required' })
      const raw = method === 'GET' ? '' : await readBody(req)
      const body = (raw ? JSON.parse(raw) : {}) as Rec
      const title = String(body.title ?? '')
      const visible = (r: Row | undefined): r is Row => !!r && (!enforce || r.tenant === tenant)
      const notFound = () => reply(res, 404, { detail: 'not_found' })
      const route = `${method} ${p.map(s => (/^\d+$/.test(s) ? ':id' : s)).join('/')}`
      const parent = (kind: string) => latest.get(`${tenant}:${kind}`)
      const created = (kind: string, row: Row) => (latest.set(`${tenant}:${kind}`, row), row)
      if (route === 'POST api/boards') {
        const b = created('board', boards.add(tenant, title, 0))
        return reply(res, 201, { id: b.id, title, team: 1, priority: 1 })
      }
      if (route === 'POST api/reports' || route === 'POST api/imports') {
        const board = parent('board')
        if (!board) return reply(res, 400, { detail: 'no_board' })
        if (route === 'POST api/reports') {
          const r = reports.add(tenant, title, board.id)
          return reply(res, 201, { id: r.id, board: board.id, title })
        }
        const imp = imports.add(tenant, title, board.id)
        const u = uploads.add(tenant, title, imp.id)
        return reply(res, 201, { id: imp.id, title, row_count: 1, upload_ids: [u.id] })
      }
      const board = boards.rows.get(Number(p[2]))
      if (
        route === 'GET api/boards/:id/reports/:id' ||
        route === 'GET api/boards/:id/imports/:id'
      ) {
        const isReport = p[3] === 'reports'
        const r = (isReport ? reports : imports).rows.get(Number(p[4]))
        if (!visible(board) || !visible(r) || r.parent !== board.id) return notFound()
        if (isReport) return reply(res, 200, { id: r.id, board: board.id, title: r.title })
        const withIds = url.searchParams.get('with_ids')
        if (withIds !== '0' && withIds !== '1') return reply(res, 400, { detail: 'with_ids' })
        const ups = [...uploads.rows.values()].filter(u => u.parent === r.id).map(u => u.id)
        return reply(res, 200, {
          id: r.id,
          title: r.title,
          ...(withIds === '1' ? { upload_ids: ups } : {}),
        })
      }
      if (route === 'POST api/boards/:id/cards') {
        if (!visible(board)) return notFound()
        const c = created('card', cards.add(tenant, title, board.id))
        return reply(res, 201, { id: c.id, board: board.id, inner_id: (innerSeq += 1), title })
      }
      if (route === 'POST api/notes') {
        const card = parent('card')
        if (!card) return reply(res, 400, { detail: 'no_card' })
        const n = notes.add(tenant, title, card.id)
        return reply(res, 201, { id: n.id, card: card.id, priority: 1, title })
      }
      if (route === 'GET api/cards/:id/notes/:id') {
        const card = cards.rows.get(Number(p[2]))
        const n = notes.rows.get(Number(p[4]))
        if (!visible(card) || !visible(n) || n.parent !== card.id) return notFound()
        if (url.searchParams.get('page') !== '1') return reply(res, 400, { detail: 'page' })
        return reply(res, 200, { id: n.id, card: card.id, priority: 1, title: n.title })
      }
      return reply(res, 404, { detail: 'not_found' })
    })().catch((err: unknown) => reply(res, 500, { detail: String(err) }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  if (!addr || typeof addr === 'string') throw new Error('no address')
  return `http://127.0.0.1:${addr.port}`
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} owner)`,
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
  ])
}

/** Broker stand-in: injects the persona bearer; `retarget` replays the recorded frames against another twin. */
function makeTransport(retarget?: string): LiveChoreographTransport {
  let n = 0
  return async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? PERSONA_TOKEN[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const r = await fetch(`${retarget ?? req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: r.status,
      exchangeId: `hx_${retarget ? 'twin_' : ''}${n}`,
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
}

async function recordTrace(log: HostFactLog, origin: string, steps: readonly Step[]) {
  const transport = makeTransport()
  const ids: string[] = []
  for (const s of steps) {
    const body = s.body === undefined ? undefined : JSON.stringify(s.body)
    const headers: Record<string, string> = body ? { 'content-type': 'application/json' } : {}
    const res = await transport({
      origin,
      method: s.method,
      path: s.path,
      headers,
      ...(body ? { body } : {}),
      principalId: s.persona,
    })
    const id = `src_${ids.length}_${res.exchangeId}`
    log.recordExchange({
      exchangeId: id,
      origin,
      method: s.method,
      pathAndQuery: s.path,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: body ?? null,
      responseHeaders: res.headers ?? {},
      rawResponseBody: res.bodyText ?? null,
      actor: s.persona,
    })
    ids.push(id)
  }
  return ids
}

const victim = (method: string, path: string, title?: string): Step => ({
  persona: 'org_a_owner',
  method,
  path,
  ...(title !== undefined ? { body: { title } } : {}),
})
const attacker = (path: string): Step => ({ persona: 'org_b_owner', method: 'GET', path })

/**
 * [vulnerable, clean twin recorded, vulnerable recording replayed against the clean twin] verdicts, each on fresh apps
 * (every table restarts at `1`, so the recorded trace collides across kinds), plus the vulnerable replay probe paths.
 */
async function verifyOn(t: { after: (fn: () => void | Promise<void>) => void }, steps: Step[]) {
  const verdicts = []
  for (const [enforce, retargetTwin] of [
    [false, false],
    [true, false],
    [false, true],
  ] as const) {
    const origin = await startApp(t, enforce)
    const retarget = retargetTwin ? await startApp(t, true) : undefined
    const log = new HostFactLog()
    const exchangeIds = await recordTrace(log, origin, steps)
    verdicts.push(
      await executeVerifyFinding(
        { exchangeIds },
        { factLog: log, personas: makePersonas(origin), transport: makeTransport(retarget) },
      ),
    )
  }
  const leaky = await startApp(t, false)
  const log = new HostFactLog()
  const exchangeIds = await recordTrace(log, leaky, steps)
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds,
    personas: makePersonas(leaky),
    transport: makeTransport(),
  })
  assert.ok(replay.ok, JSON.stringify(replay))
  const probePaths = replay.rounds.map(
    r => r.factLog.getExchange(r.arms.attacker_probe!)!.pathAndQuery,
  )
  return { verdicts, probePaths }
}

function assertTwinVerdicts(verdicts: readonly { verified: boolean }[]) {
  const [leaky, twin, crossTwin] = verdicts
  assert.equal(leaky!.verified, true, JSON.stringify(leaky))
  assert.equal(twin!.verified, false, JSON.stringify(twin))
  assert.equal(crossTwin!.verified, false, JSON.stringify(crossTwin))
}

test('dual-kind URL /boards/1/reports/1 rebinds each segment by its own kind; clean twin rejects (0 FP)', async t => {
  const { verdicts, probePaths } = await verifyOn(t, [
    victim('POST', '/api/boards', 'Quarterly planning board'),
    victim('POST', '/api/reports', 'Confidential revenue forecast'),
    attacker('/api/boards/1/reports/1'),
  ])
  assertTwinVerdicts(verdicts)
  // Board stride 1 (1 -> 2, 3), report stride 2 (1 -> 3, 5): one recorded `1`, two distinct fresh kinds per round.
  assert.deepEqual(probePaths, ['/api/boards/2/reports/3', '/api/boards/3/reports/5'])
})

test('import with upload_ids array + row_count: both kinds rebind, ?with_ids=1 rides verbatim; 0 FP', async t => {
  const { verdicts, probePaths } = await verifyOn(t, [
    victim('POST', '/api/boards', 'Import target board'),
    victim('POST', '/api/imports', 'Payroll export batch'),
    attacker('/api/boards/1/imports/1?with_ids=1'),
  ])
  assertTwinVerdicts(verdicts)
  // Board stride 1, import stride 3, upload stride 5: `row_count: 1` is an identity observation, never a rebinding.
  assert.deepEqual(probePaths, [
    '/api/boards/2/imports/4?with_ids=1',
    '/api/boards/3/imports/7?with_ids=1',
  ])
})

test('3-level chain: card + note rebind through board/inner_id collisions, ?page=1 untouched; 0 FP', async t => {
  const { verdicts, probePaths } = await verifyOn(t, [
    victim('POST', '/api/boards', 'Chain root board'),
    victim('POST', '/api/boards/1/cards', 'Hiring pipeline card'),
    victim('POST', '/api/notes', 'Candidate salary negotiation notes'),
    attacker('/api/cards/1/notes/1?page=1'),
  ])
  assertTwinVerdicts(verdicts)
  // Card stride 4 (1 -> 5, 9), note stride 6 (1 -> 7, 13); board and inner_id sequences also re-mint the recorded `1`.
  assert.deepEqual(probePaths, ['/api/cards/5/notes/7?page=1', '/api/cards/9/notes/13?page=1'])
})

// ---- Pure resolver units (decoded templates + recorded/fresh response leaves) ----

const ORIGIN = 'http://wire.local'
const tplOf = (method: string, path: string, body?: unknown): CompiledRequestTemplate =>
  decodeTemplate({
    origin: ORIGIN,
    method,
    path,
    headers: body === undefined ? {} : { 'content-type': 'application/json' },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
const leaves = (v: unknown) => jsonLeaves(JSON.stringify(v)).leaves

function freshState() {
  return {
    kindIds: createKindIdRegistry(),
    idMap: new Map<string, string>(),
    idPaths: new Map<string, string>(),
    ambiguous: new Map<string, string[]>(),
    pinned: new Set<string>(),
  }
}

type State = ReturnType<typeof freshState>
const learn = (s: State, tpl: CompiledRequestTemplate, rec: unknown, fresh: unknown, pin = '') =>
  learnKindIds(s, leaves(rec), leaves(fresh), tpl, pin)

function chainState(): State {
  const s = freshState()
  learn(s, tplOf('POST', '/api/boards', { title: 'x' }), { id: 1, team: 1 }, { id: 2, team: 1 })
  learn(
    s,
    tplOf('POST', '/api/boards/1/cards', { title: 'x' }),
    { id: 1, board: 1, inner_id: 1 },
    { id: 5, board: 2, inner_id: 2 },
  )
  learn(
    s,
    tplOf('POST', '/api/cards/1/notes', { title: 'x' }),
    { id: 1, card: 1, priority: 1 },
    { id: 7, card: 5, priority: 1 },
  )
  return s
}

test('PATCH /cards/1 rebinds path + body FK by kind; identity-observed and unrelated small ints stay verbatim', () => {
  const s = chainState()
  assert.equal(s.ambiguous.has('1'), true, 'fixture: flat map sees the cross-kind collision')
  const patch = tplOf('PATCH', '/api/cards/1', { board: 1, team: 1, priority: 1, title: 'x' })
  assert.equal(slotAmbiguity(patch, s), null)
  const compiled = compileVariant(patch, idRebindings(patch, s.idMap, [], s))
  assert.ok(compiled.ok, JSON.stringify(compiled))
  assert.equal(compiled.request.path, '/api/cards/5')
  assert.deepEqual(JSON.parse(compiled.request.body!), {
    board: 2,
    team: 1,
    priority: 1,
    title: 'x',
  })
  for (const [path, want] of [
    ['/api/notes/1', '/api/notes/7'],
    ['/api/boards/1', '/api/boards/2'],
    ['/api/cards/1/notes?page=1', '/api/cards/5/notes?page=1'],
  ] as const) {
    const tpl = tplOf(path === '/api/cards/1/notes?page=1' ? 'GET' : 'DELETE', path)
    assert.equal(slotAmbiguity(tpl, s), null, path)
    const c = compileVariant(tpl, idRebindings(tpl, s.idMap, [], s))
    assert.ok(c.ok && c.request.path === want, `${path} -> ${c.ok ? c.request.path : 'error'}`)
  }
})

test('genuine same-kind collision fails closed (entity_slot_ambiguous) until entitySlot pins it', () => {
  const s = freshState()
  const create = tplOf('POST', '/api/boards', { title: 'x' })
  learn(s, create, { id: 1 }, { id: 2 })
  learn(s, create, { id: 1 }, { id: 3 })
  const ingest = tplOf('POST', '/api/boards/1/ingest', { title: 'x' })
  const amb = slotAmbiguity(ingest, s)
  assert.ok(amb && amb.failureCode === 'entity_slot_ambiguous', JSON.stringify(amb))
  assert.ok(amb.detail.includes('board entity slots'), amb.detail)
  const pinned = freshState()
  learn(pinned, create, { id: 1 }, { id: 2 })
  learn(pinned, create, { id: 1 }, { id: 3 }, '/id')
  assert.equal(slotAmbiguity(ingest, pinned), null)
  const c = compileVariant(ingest, idRebindings(ingest, pinned.idMap, [], pinned))
  assert.ok(c.ok && c.request.path === '/api/boards/3/ingest')
})

test('unrecognized cross-kind alias on an entity-ref path segment still fails closed', () => {
  const s = freshState()
  learn(s, tplOf('POST', '/api/folders', { name: 'x' }), { folderId: 1002 }, { folderId: 1003 })
  learn(
    s,
    tplOf('POST', '/api/folders/1002/docs', { title: 'x' }),
    { id: 1002, folderId: 1002 },
    { id: 1004, folderId: 1003 },
  )
  const amb = slotAmbiguity(tplOf('GET', '/api/folder-docs/1002'), s)
  assert.ok(amb && amb.failureCode === 'entity_slot_ambiguous', JSON.stringify(amb))
  assert.ok(amb.detail.includes('/folderId') && amb.detail.includes('/id'), amb.detail)
  const docs = tplOf('GET', '/api/folders/1002/docs')
  const c = compileVariant(docs, idRebindings(docs, s.idMap, [], s))
  assert.ok(
    c.ok && c.request.path === '/api/folders/1003/docs',
    'kind-matched folder segment rebinds',
  )
})

test('without a kind scope idRebindings keeps the flat legacy projection', () => {
  const tpl = tplOf('GET', '/api/items/abc123/parts?page=abc123')
  const b = idRebindings(tpl, new Map([['abc123', 'abc999']]))
  assert.deepEqual(
    b.map(x => x.slotPath),
    ['path.2', 'query.page'],
  )
})

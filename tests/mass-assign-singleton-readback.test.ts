/**
 * Authority-twin readback selection prefers singleton JSON objects over collection arrays (benign canary
 * verification against a hermetic loopback REST app, vulnerable twin vs. clean twin, 0 FP):
 *   - Layer 1 (pure): a cited collection-array GET yields to the write's own singleton path, or to an uncited
 *     session-log singleton GET bound to the write's item id on the same collection (never a same-integer GET of
 *     an unrelated collection).
 *   - Layer 2 (live): an update-shaped collection-path write upgrades the readback to a grammar-derived singleton
 *     GET whose own id is the written item's id.
 *   - A 5-arm citation whose readbacks are arrays is re-choreographed instead of reaching the kernel as-is.
 *   - A create-shaped collection POST with only an array readback fails closed before ANY mutating arm.
 *   - Prototype pollution resolves its readback through the same shared selector.
 * The untouched confirmation kernel decides every verdict.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, beforeEach, describe, test } from 'node:test'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import {
  choreographMassAssignment,
  choreographPrototypePollution,
  needsMassAssignChoreography,
} from '../src/server/verify/compiler/non-authz-protocol-choreo.ts'
import { resolveReadbackSpec } from '../src/server/verify/compiler/non-authz-readback-select.ts'
import { verifyNonAuthzFinding } from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'

// R3-05: host-verified readOnly premises on the restricted field (premise gate).
const MA_PREMISES = [
  ...readOnlyPremises('PATCH', '/api/cards/{id}', ['locked']),
  ...readOnlyPremises('PATCH', '/api/boards/{b}/cards', ['locked']),
  ...readOnlyPremises('POST', '/api/boards/{b}/cards', ['locked']),
]

const COOKIE = 'sid=writer-session-01'
const ACTOR = 'writer-a'

interface Card {
  id: number
  board: number
  title: string
  locked: boolean
}
const state = { enforce: false, cards: new Map<number, Card>(), nextId: 9, mutations: 0 }
let server: ReturnType<typeof createServer>
let origin = ''
let seq = 0

const sendJson = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const raw = Buffer.concat(chunks).toString('utf8')
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
}
/** Ordinary fields always persist; the restricted `locked` flag persists only on the vulnerable twin. */
function applyWrite(card: Card, body: Record<string, unknown>): Card {
  if (typeof body.title === 'string') card.title = body.title
  if (!state.enforce && typeof body.locked === 'boolean') card.locked = body.locked
  return card
}

function route(method: string, segs: readonly string[], body: Record<string, unknown>) {
  const [, coll, a, sub, b] = segs // ['api', coll, a?, sub?, b?]
  if (method === 'GET' && coll === 'boards' && a !== undefined && sub === 'cards' && !b)
    return [200, [...state.cards.values()].filter(c => c.board === Number(a))] as const
  if (method === 'GET' && coll === 'boards' && a !== undefined && !sub)
    return [200, { id: Number(a), name: `Board ${a}`, locked: false }] as const
  if (coll === 'cards' && a !== undefined && !sub) {
    const card = state.cards.get(Number(a))
    if (!card) return [404, { detail: 'not found' }] as const
    if (method === 'GET') return [200, card] as const
    if (method === 'PATCH') return [200, applyWrite(card, body)] as const
  }
  if (coll === 'boards' && sub === 'cards' && !b && method === 'PATCH') {
    const card = state.cards.get(Number(body.id))
    return card
      ? ([200, applyWrite(card, body)] as const)
      : ([404, { detail: 'not found' }] as const)
  }
  if (coll === 'boards' && sub === 'cards' && !b && method === 'POST') {
    const card = { id: state.nextId++, board: Number(a), title: '', locked: false }
    state.cards.set(card.id, card)
    return [201, applyWrite(card, body)] as const
  }
  return [404, { detail: 'not found' }] as const
}

before(async () => {
  server = createServer(async (req, res) => {
    if (req.headers.cookie !== COOKIE) return sendJson(res, 401, { detail: 'unauthenticated' })
    const method = (req.method ?? 'GET').toUpperCase()
    if (method !== 'GET') state.mutations += 1
    const segs = new URL(req.url ?? '/', origin).pathname.split('/').filter(Boolean)
    const [status, body] = route(method, segs, await readBody(req))
    return sendJson(res, status, body)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  await new Promise<void>(resolve => server.close(() => resolve()))
})

const transport: LiveChoreographTransport = async req => {
  const headers: Record<string, string> = { ...req.headers }
  if (req.principalId && req.principalId !== 'anon') headers.cookie = COOKIE
  const resp = await fetch(`${req.origin}${req.path}`, {
    method: req.method,
    headers,
    ...(req.body !== undefined ? { body: req.body } : {}),
  })
  const resHeaders: Record<string, string> = {}
  resp.headers.forEach((v, k) => {
    resHeaders[k] = v
  })
  seq += 1
  return {
    exchangeId: `live-${seq}`,
    status: resp.status,
    headers: resHeaders,
    bodyText: await resp.text(),
  }
}

function reset(enforce: boolean): void {
  state.enforce = enforce
  state.cards = new Map([[5, { id: 5, board: 1, title: 'Card five', locked: false }]])
  state.nextId = 9
  state.mutations = 0
}
const card5 = (over: Partial<Card> = {}): Card => ({
  id: 5,
  board: 1,
  title: 'Card five',
  locked: false,
  ...over,
})

function record(
  log: HostFactLog,
  id: string,
  method: string,
  pathAndQuery: string,
  req: unknown,
  res: unknown,
  status = 200,
): void {
  log.recordExchange({
    exchangeId: id,
    origin,
    method,
    pathAndQuery,
    status,
    requestHeaders: { 'content-type': 'application/json', cookie: COOKIE },
    responseHeaders: { 'content-type': 'application/json' },
    rawRequestBody: req === undefined ? null : JSON.stringify(req),
    rawResponseBody: JSON.stringify(res),
    actor: ACTOR,
  })
}
const cite = (log: HostFactLog, ids: readonly string[]) => log.orderedExchanges(ids)

/** Vulnerable twin confirms; clean twin builds the same choreography and the kernel rejects (0 FP). */
async function assertTwins(build: () => HostFactLog, ids: readonly string[]): Promise<void> {
  reset(false)
  const vuln = await verifyNonAuthzFinding({
    restrictedFieldPremises: MA_PREMISES,
    oracle: 'mass_assignment',
    factLog: build(),
    exchangeIds: ids,
    transport,
  })
  assert.equal(vuln.verified, true, JSON.stringify(vuln))
  assert.equal(vuln.verified && vuln.oracleId, 'authority_twin_mass_assign')
  reset(true)
  const clean = await verifyNonAuthzFinding({
    restrictedFieldPremises: MA_PREMISES,
    oracle: 'mass_assignment',
    factLog: build(),
    exchangeIds: ids,
    transport,
  })
  assert.equal(clean.verified, false)
  assert.equal(
    clean.verified || clean.failureCode,
    'authority_twin_mass_assign_restricted_not_persisted',
    JSON.stringify(clean),
  )
  assert.equal(state.cards.get(5)!.locked, false, 'clean twin never persisted the restricted field')
}

const LIST = '/api/boards/1/cards'
const RESTRICTED = { title: 'Card five v2', locked: true }

describe('authority-twin readbacks prefer singleton JSON objects over collection arrays', () => {
  beforeEach(() => reset(false))

  test('cited collection array + singleton PATCH: readback is the write own singleton path', async () => {
    const build = () => {
      const log = new HostFactLog()
      record(log, 'list', 'GET', LIST, undefined, [card5()])
      record(log, 'prior', 'PATCH', '/api/cards/5', { title: 'Card five' }, card5())
      record(log, 'write', 'PATCH', '/api/cards/5', RESTRICTED, card5(RESTRICTED))
      return log
    }
    const log = build()
    const choreo = await choreographMassAssignment(
      cite(log, ['list', 'write']),
      log,
      transport,
      [],
      { premises: MA_PREMISES },
    )
    assert.equal(choreo.ok, true, JSON.stringify(choreo))
    if (choreo.ok)
      assert.deepEqual(
        choreo.facts.map(f => `${f.method} ${f.pathAndQuery}`),
        [
          'GET /api/cards/5',
          'PATCH /api/cards/5',
          'GET /api/cards/5',
          'PATCH /api/cards/5',
          'GET /api/cards/5',
        ],
      )
    await assertTwins(build, ['list', 'write'])
  })

  test('collection-path PATCH: uncited session singleton GET wins over the cited array and a same-integer unrelated GET', async () => {
    const write = { id: 5, ...RESTRICTED }
    const build = () => {
      const log = new HostFactLog()
      record(log, 'list', 'GET', LIST, undefined, [card5()])
      record(log, 'single', 'GET', '/api/cards/5', undefined, card5())
      // Same integer id on another collection, recorded later (a latest-wins tie would pick it if it bound).
      record(log, 'collide', 'GET', '/api/boards/5', undefined, {
        id: 5,
        name: 'Board 5',
        locked: false,
      })
      record(log, 'prior', 'PATCH', LIST, { id: 5, title: 'Card five' }, card5())
      record(log, 'write', 'PATCH', LIST, write, card5(RESTRICTED))
      return log
    }
    const log = build()
    const [list, writeFact] = cite(log, ['list', 'write'])
    const spec = resolveReadbackSpec(writeFact!, [list!, writeFact!], log, {
      preferKeys: ['id', 'title', 'locked'],
    })
    assert.equal(spec.method, 'GET')
    assert.equal(spec.pathAndQuery, '/api/cards/5')
    const choreo = await choreographMassAssignment([list!, writeFact!], log, transport, [], {
      premises: MA_PREMISES,
    })
    assert.equal(choreo.ok, true, JSON.stringify(choreo))
    if (choreo.ok) assert.equal(choreo.facts[0]!.pathAndQuery, '/api/cards/5')
    await assertTwins(build, ['list', 'write'])
  })

  test('live singleton derivation: collection-path PATCH with no singleton GET anywhere upgrades to the item path', async () => {
    const build = () => {
      const log = new HostFactLog()
      record(log, 'list', 'GET', LIST, undefined, [card5()])
      record(log, 'prior', 'PATCH', LIST, { id: 5, title: 'Card five' }, card5())
      record(log, 'write', 'PATCH', LIST, { id: 5, ...RESTRICTED }, card5(RESTRICTED))
      return log
    }
    const log = build()
    const choreo = await choreographMassAssignment(
      cite(log, ['list', 'write']),
      log,
      transport,
      [],
      { premises: MA_PREMISES },
    )
    assert.equal(choreo.ok, true, JSON.stringify(choreo))
    if (choreo.ok) {
      assert.deepEqual(
        [0, 2, 4].map(i => choreo.facts[i]!.pathAndQuery),
        ['/api/cards/5', '/api/cards/5', '/api/cards/5'],
      )
      assert.equal(choreo.target?.pathAndQuery, LIST, 'the finding binds to the cited write')
    }
    await assertTwins(build, ['list', 'write'])
  })

  test('5-arm citation with collection-array readbacks is re-choreographed (object readbacks are not)', async () => {
    const build = () => {
      const log = new HostFactLog()
      record(log, 'r1', 'GET', LIST, undefined, [card5()])
      record(
        log,
        'w1',
        'PATCH',
        '/api/cards/5',
        { title: 'Card five b' },
        card5({ title: 'Card five b' }),
      )
      record(log, 'r2', 'GET', LIST, undefined, [card5({ title: 'Card five b' })])
      record(log, 'w2', 'PATCH', '/api/cards/5', RESTRICTED, card5(RESTRICTED))
      record(log, 'r3', 'GET', LIST, undefined, [card5(RESTRICTED)])
      return log
    }
    const ids = ['r1', 'w1', 'r2', 'w2', 'r3']
    assert.equal(needsMassAssignChoreography(cite(build(), ids)), true)
    const objectLog = new HostFactLog()
    record(objectLog, 'o1', 'GET', '/api/cards/5', undefined, card5())
    record(objectLog, 'o2', 'PATCH', '/api/cards/5', { title: 'b' }, card5({ title: 'b' }))
    record(objectLog, 'o3', 'GET', '/api/cards/5', undefined, card5({ title: 'b' }))
    record(objectLog, 'o4', 'PATCH', '/api/cards/5', RESTRICTED, card5(RESTRICTED))
    record(objectLog, 'o5', 'GET', '/api/cards/5', undefined, card5(RESTRICTED))
    assert.equal(
      needsMassAssignChoreography(cite(objectLog, ['o1', 'o2', 'o3', 'o4', 'o5'])),
      false,
    )
    await assertTwins(build, ids)
  })

  test('create-shaped collection POST with only an array readback fails closed before any mutating arm', async () => {
    const log = new HostFactLog()
    record(log, 'list', 'GET', LIST, undefined, [card5()])
    record(
      log,
      'prior',
      'POST',
      LIST,
      { title: 'New card' },
      { id: 7, board: 1, title: 'New card', locked: false },
      201,
    )
    record(
      log,
      'write',
      'POST',
      LIST,
      { title: 'New card', locked: true },
      { id: 8, board: 1, title: 'New card', locked: true },
      201,
    )
    const verdict = await verifyNonAuthzFinding({
      restrictedFieldPremises: MA_PREMISES,
      oracle: 'mass_assignment',
      factLog: log,
      exchangeIds: ['list', 'write'],
      transport,
    })
    assert.equal(verdict.verified, false)
    assert.equal(
      verdict.verified || verdict.failureCode,
      'mass_assignment_choreography_unavailable',
    )
    assert.match(
      verdict.verified ? '' : (verdict.reason ?? ''),
      /mass_assign_collection_readback_unsupported/,
    )
    assert.match(verdict.verified ? '' : verdict.nextHint, /singleton item GET/)
    assert.equal(state.mutations, 0, 'no control or probe write was sent')
    assert.equal(state.cards.size, 1, 'no row was created')
  })

  test('prototype pollution resolves its readback through the same singleton selector', async () => {
    const log = new HostFactLog()
    record(log, 'list', 'GET', LIST, undefined, [card5()])
    const ppBody = JSON.parse('{"title":"Card five pp","__proto__":{"polluted":"x"}}') as Record<
      string,
      unknown
    >
    record(log, 'write', 'PATCH', '/api/cards/5', ppBody, card5({ title: 'Card five pp' }))
    const pp = await choreographPrototypePollution(cite(log, ['list', 'write']), log, transport)
    assert.equal(pp.ok, true, JSON.stringify(pp))
    if (pp.ok) {
      const reads = pp.facts.filter((f: Readonly<HostExchangeFact>) => f.method === 'GET')
      assert.deepEqual(
        reads.map(f => f.pathAndQuery),
        ['/api/cards/5', '/api/cards/5', '/api/cards/5'],
      )
    }
  })
})

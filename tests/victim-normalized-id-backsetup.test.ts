/**
 * Victim back-setup on normalized path ids and request-carried client ids, on synthetic REST wire fixtures:
 *   1. a URL-encoded, whitespace-padded terminal id (`/items/%20<uuid>%20`) binds the victim create that minted `<uuid>`,
 *      and the replayer's id rebinding swaps only the token (padding rides verbatim);
 *   2. a client-generated UUID upsert (`PUT /items/<uuid>`, or `POST /items` with a body self id) binds the attacker's
 *      read of that id, and the replayer pre-binds the id to a fresh per-round UUID;
 *   3. same-tenant, attacker-owned, tenant-ref, seen-before, un-mintable, and off-path ids stay `no_victim_setup` (0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { HostExchangeFact, HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { idRebindings } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import {
  freshIdLike,
  normalizeEntityId,
  requestCarriedIdVictimWrite,
  seedRequestCarriedIds,
} from '../src/server/verify/compiler/trace-witness-request-id-backsetup.ts'
import { resolveVictimBackSetup } from '../src/server/verify/compiler/trace-witness-victim-resolve.ts'

const ORIGIN = 'http://wire.local'
const ITEM = '6f1c2a7e-3b9d-4c58-9a11-0d2e4f6a8b3c'
const OTHER = '0a9b8c7d-6e5f-4a3b-8c2d-1e0f9a8b7c6d'
const json = (v: unknown): string => JSON.stringify(v)
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

let seq = 0
function step(
  persona: string,
  method: string,
  path: string,
  body: unknown,
  response: unknown,
  status = 200,
): TraceStep {
  seq += 1
  const headers = { 'content-type': 'application/json', accept: 'application/json' }
  const rawRequestBody = body === undefined ? null : json(body)
  const fact = {
    exchangeId: `x${seq}`,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    status,
    requestHeaders: headers,
    rawRequestBody,
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: json(response),
    actor: persona,
  } as unknown as HostExchangeFact
  const tpl = decodeTemplate({
    origin: ORIGIN,
    method,
    path,
    headers,
    ...(rawRequestBody !== null ? { body: rawRequestBody } : {}),
  })
  return { fact, persona, tpl }
}

const persona = (handle: string, tenantRef: string): ResolvedPersona =>
  ({
    id: `p_${handle}`,
    handle,
    tenantRef,
    privilege: 'owner',
    canaryMarkers: [],
  }) as unknown as ResolvedPersona
const PERSONAS = new Map([
  ['vic', persona('vic', 'tenant-a')],
  ['vic2', persona('vic2', 'tenant-a')],
  ['att', persona('att', 'tenant-b')],
])
const none = (): ReadonlySet<string> => new Set()

function resolve(terminal: TraceStep, earlierWrites: readonly TraceStep[], overrides = {}) {
  return resolveVictimBackSetup({
    personas: PERSONAS,
    steps: [terminal],
    terminal,
    earlierWrites,
    uncitedOk: () => [],
    attackerOwned: none,
    tenantHeadersByTenant: new Map(),
    ...overrides,
  })
}

test('normalizeEntityId: safe decode + trim, malformed escapes keep the raw text', () => {
  assert.equal(normalizeEntityId(`%20${ITEM}%20`), ITEM)
  assert.equal(normalizeEntityId(` ${ITEM}\t`), ITEM)
  assert.equal(normalizeEntityId('%E0%A4%A'), '%E0%A4%A')
  assert.equal(freshIdLike('item-42'), null, 'a non-UUID client id is not re-mintable')
  const upper = freshIdLike(ITEM.toUpperCase())
  assert.ok(upper && upper === upper.toUpperCase() && upper !== ITEM.toUpperCase())
})

test('padded DELETE id binds the victim POST create that minted it; rebinding keeps the padding', () => {
  const create = step('vic', 'POST', '/api/items', { title: 'Quarterly plan draft' }, { id: ITEM })
  const terminal = step('att', 'DELETE', `/api/items/%20${ITEM}%20`, undefined, { ok: true })
  assert.equal(resolve(terminal, [create])?.fact.exchangeId, create.fact.exchangeId)
  const fresh = '11111111-2222-4333-8444-555555555555'
  const bindings = idRebindings(terminal.tpl, new Map([[ITEM, fresh]]))
  const pathBinding = bindings.find(b => String(b.value).includes(fresh))
  assert.equal(pathBinding?.value, ` ${fresh} `)
})

test('client-UUID upsert binds the attacker read of that id and is re-minted per round', () => {
  const upsert = step('vic', 'PUT', `/api/items/${ITEM}`, { title: 'Victim item' }, { ok: true })
  const terminal = step('att', 'GET', `/api/items/${ITEM}`, undefined, { status: 'ok' })
  assert.equal(resolve(terminal, [upsert])?.fact.exchangeId, upsert.fact.exchangeId)
  const bodyCreate = step(
    'vic',
    'POST',
    '/api/items',
    { id: ITEM, title: 'Victim item' },
    { ok: true },
  )
  const term2 = step('att', 'GET', `/api/items/%20${ITEM}`, undefined, { status: 'ok' })
  assert.equal(resolve(term2, [bodyCreate])?.fact.exchangeId, bodyCreate.fact.exchangeId)

  const ctx = { idMap: new Map<string, string>(), pinned: new Set<string>() }
  const plan = { prelude: [upsert], hops: [], victimPersona: 'vic' }
  const emptyLog = { orderedExchanges: () => [] } as unknown as HostFactLog
  seedRequestCarriedIds(ctx, plan, emptyLog)
  const freshId = ctx.idMap.get(ITEM)
  assert.ok(freshId && UUID_RE.test(freshId) && freshId !== ITEM)
  assert.ok(ctx.pinned.has(ITEM))
  const termBinding = idRebindings(terminal.tpl, ctx.idMap).find(b => b.value === freshId)
  assert.ok(termBinding, 'the terminal addresses the fresh per-round id')
  // An id the log already saw before the write is never re-minted.
  const seen = { idMap: new Map<string, string>(), pinned: new Set<string>() }
  const priorRead = step('vic', 'GET', '/api/items', undefined, [{ id: ITEM }])
  const log = { orderedExchanges: () => [priorRead.fact] } as unknown as HostFactLog
  const later = step('vic', 'PUT', `/api/items/${ITEM}`, { title: 'Victim item' }, { ok: true })
  seedRequestCarriedIds(seen, { ...plan, prelude: [later] }, log)
  assert.equal(seen.idMap.size, 0)
})

test('same-tenant, attacker-owned, tenant-ref, seen-before, un-mintable, off-path ids fail closed', () => {
  const terminal = step('att', 'GET', `/api/items/${ITEM}`, undefined, { status: 'ok' })
  const base = {
    personas: PERSONAS,
    terminal,
    attackerOwned: none,
    tenantHeadersByTenant: new Map<string, ReadonlyMap<string, string>>(),
    priorSteps: [] as TraceStep[],
  }
  const upsert = step('vic', 'PUT', `/api/items/${ITEM}`, { title: 'Victim item' }, { ok: true })
  assert.equal(requestCarriedIdVictimWrite({ ...base, earlierLatestFirst: [upsert] }), upsert)

  const sameTenant = step('att', 'PUT', `/api/items/${ITEM}`, { title: 'Own item' }, { ok: true })
  assert.equal(resolve(terminal, [sameTenant]), null, 'same-tenant writer')
  assert.equal(
    resolve(terminal, [upsert], { attackerOwned: () => new Set([ITEM]) }),
    null,
    'attacker-owned id',
  )
  const tenantPersonas = new Map([...PERSONAS, ['vic', persona('vic', ITEM)]])
  assert.equal(resolve(terminal, [upsert], { personas: tenantPersonas }), null, 'tenant-ref id')
  const hdrs = new Map([['tenant-a', new Map([['x-tenant', ITEM]])]])
  assert.equal(
    resolve(terminal, [upsert], { tenantHeadersByTenant: hdrs }),
    null,
    'tenant header id',
  )

  const priorRead = step('vic', 'GET', '/api/items', undefined, [{ id: ITEM }])
  const lateUpsert = step(
    'vic',
    'PUT',
    `/api/items/${ITEM}`,
    { title: 'Victim item' },
    { ok: true },
  )
  const lateTerminal = step('att', 'GET', `/api/items/${ITEM}`, undefined, { status: 'ok' })
  assert.equal(resolve(lateTerminal, [priorRead, lateUpsert]), null, 'id seen before the write')

  const slugUpsert = step(
    'vic',
    'PUT',
    '/api/items/item-42',
    { title: 'Victim item' },
    { ok: true },
  )
  const slugTerminal = step('att', 'GET', '/api/items/item-42', undefined, { status: 'ok' })
  assert.equal(resolve(slugTerminal, [slugUpsert]), null, 'un-mintable client id')

  const offPath = step('vic', 'PUT', `/api/other/${ITEM}`, { title: 'Victim item' }, { ok: true })
  const nested = step('vic', 'POST', `/api/items/${OTHER}/notes`, { id: ITEM }, { ok: true })
  assert.equal(resolve(terminal, [offPath, nested]), null, 'different path / non-parent collection')
  const failed = step(
    'vic',
    'PUT',
    `/api/items/${ITEM}`,
    { title: 'Victim item' },
    { error: 'x' },
    500,
  )
  assert.equal(resolve(terminal, [failed]), null, 'non-2xx write')
})

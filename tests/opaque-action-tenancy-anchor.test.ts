/**
 * Opaque-action (Server Action / Flight) tenancy anchoring pins, on synthetic wire fixtures:
 *   1. a victim readback anchor on an opaque-action transport must be 2xx, canary-free in its request and echo the
 *      victim canary in its response; a non-echoing page action never becomes `beforeRead` (the echoing create stays);
 *   2. an uncited victim opaque-action write back-resolves by page-route shape + shared action-body argument id, never
 *      by the caller's own page-path id, an attacker-owned value, or a different page shape;
 *   3. RSC page props keep an entity element's own id beside the record fields its child elements render, so the
 *      kernel binds the entity (scoped share scan) while a genuinely shared entity still vetoes (0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { type HostExchangeFact } from '../src/server/host-fact-log.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/index.ts'
import { innermostCanaryObjectId } from '../src/server/kernel/oracles/tenancy-context-swap.ts'
import {
  buildOracleFactGraph,
  isShareOrGrantFact,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { opaqueActionVictimWrite } from '../src/server/verify/compiler/trace-witness-action-backsetup.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { resolveVictimBackSetup } from '../src/server/verify/compiler/trace-witness-victim-resolve.ts'
import {
  isOpaqueActionTransport,
  isOpaqueReadbackAnchor,
  isTenancyReadbackCandidate,
} from '../src/server/verify/inline/live-tenancy-opaque-readback.ts'
import { pickTenancyReadbackPair } from '../src/server/verify/inline/live-tenancy-write-readback.ts'
import { projectRscFlightProps } from '../src/server/verify/inline/rsc-flight-projection.ts'
import { structuredResponseField } from '../src/server/verify/inline/xml-response-projection.ts'

const ORIGIN = 'http://wire.local'
const CANARY = 'kovo_tc_0123456789abcdef0123456789abcdef'
const LIST_ACTION = 'c3'.repeat(20) + 'f00d'
const NAV_ACTION = 'd4'.repeat(20) + 'f00d'
const CREATE_ACTION = 'e5'.repeat(20) + 'f00d'
const UPDATE_ACTION = 'f6'.repeat(20) + 'f00d'
const json = (v: unknown): string => JSON.stringify(v)
type Ex = TenancyCanaryExchange

// ---------------------------------------------------------------------------------------------------------------
// 1. Opaque-action readback anchor
// ---------------------------------------------------------------------------------------------------------------

const meta = new Map<string, { transport: string; operationKey: string }>()
const keyOf = (action: string): string => `POST /boards/b1#next-action:${action}`
function actionEx(o: Partial<Ex> & { exchangeId: string; seq: number }, action: string): Ex {
  meta.set(o.exchangeId, { transport: 'next-action', operationKey: keyOf(action) })
  return {
    origin: ORIGIN,
    method: 'POST',
    path: '/boards/b1',
    status: 200,
    actorPersona: 'vic',
    actorTenant: 'tenant-a',
    ...o,
  } as Ex
}
const has = (e: Ex, c: string, where: 'req' | 'res'): boolean =>
  String(where === 'req' ? json(e.requestBody ?? '') : (e.responseBody ?? '')).includes(c)
const deps = {
  echoes: (e: Ex, c: string) => has(e, c, 'res'),
  requestHas: (e: Ex, c: string) => has(e, c, 'req'),
}

const create = actionEx(
  {
    exchangeId: 'c',
    seq: 1,
    requestBody: [{ title: CANARY }],
    responseBody: `1:{"title":"${CANARY}"}`,
  },
  CREATE_ACTION,
)
const nav = actionEx(
  { exchangeId: 'n', seq: 2, requestBody: [{ tab: 'home' }], responseBody: '1:{}' },
  NAV_ACTION,
)
const probe = actionEx(
  {
    exchangeId: 'p',
    seq: 4,
    actorPersona: 'att',
    actorTenant: 'tenant-b',
    requestBody: [{ boardId: 'b1', title: 'kovo_tc_ffffffffffffffffffffffffffffffff' }],
  },
  UPDATE_ACTION,
)
const navAfter = actionEx(
  { exchangeId: 'n2', seq: 5, requestBody: [{ tab: 'home' }], responseBody: '1:{}' },
  NAV_ACTION,
)
const base = {
  mode: 'write' as const,
  probe,
  anchor: create,
  secFk: null,
  canary: CANARY,
  isRead: () => false,
  ...deps,
  metaOf: (e: Ex) => meta.get(e.exchangeId)!,
  probeOpKey: keyOf(UPDATE_ACTION),
  mintedInExchangeId: 'c',
}

test('opaque readback anchor: 2xx + canary-free request + canary-echoing response, nothing else', () => {
  assert.equal(isOpaqueActionTransport('next-action'), true)
  assert.equal(isOpaqueActionTransport('rest'), false)
  const list = actionEx(
    { exchangeId: 'l', seq: 3, requestBody: [{ boardId: 'b1' }], responseBody: `1:["${CANARY}"]` },
    LIST_ACTION,
  )
  assert.equal(isOpaqueReadbackAnchor(list, CANARY, deps), true)
  assert.equal(
    isOpaqueReadbackAnchor(create, CANARY, deps),
    false,
    'the authoring create carries the canary',
  )
  assert.equal(isOpaqueReadbackAnchor(nav, CANARY, deps), false, 'a non-echoing page action')
  assert.equal(isOpaqueReadbackAnchor({ ...list, status: 500 }, CANARY, deps), false)
  assert.equal(isOpaqueReadbackAnchor(list, '', deps), false)
  const action = { transport: 'next-action', isReadOperation: false }
  assert.equal(isTenancyReadbackCandidate(list, CANARY, action, deps), true)
  assert.equal(isTenancyReadbackCandidate(nav, CANARY, action, deps), false)
  const restWrite = { transport: 'rest', isReadOperation: false }
  assert.equal(isTenancyReadbackCandidate(list, CANARY, restWrite, deps), false)
  const restRead = { transport: 'rest', isReadOperation: true }
  assert.equal(isTenancyReadbackCandidate(list, CANARY, restRead, deps), true)
  assert.equal(isTenancyReadbackCandidate(nav, CANARY, restRead, deps), false)
})

test('write mode: a non-echoing page action with a post-probe twin never becomes beforeRead', () => {
  const pair = pickTenancyReadbackPair({ ...base, allExchanges: [create, nav, probe, navAfter] })
  assert.equal(pair.beforeRead?.exchangeId, 'c', 'the echoing create stays the anchor')
  assert.equal(pair.afterRead, undefined)
})

test('write mode: an echoing victim list action with a same-target twin pairs as the readback', () => {
  const list = actionEx(
    { exchangeId: 'l', seq: 3, requestBody: [{ boardId: 'b1' }], responseBody: `1:["${CANARY}"]` },
    LIST_ACTION,
  )
  const listAfter = actionEx(
    { exchangeId: 'l2', seq: 6, requestBody: [{ boardId: 'b1' }], responseBody: `1:["${CANARY}"]` },
    LIST_ACTION,
  )
  const pair = pickTenancyReadbackPair({
    ...base,
    allExchanges: [create, nav, list, probe, navAfter, listAfter],
  })
  assert.equal(pair.beforeRead?.exchangeId, 'l')
  assert.equal(pair.afterRead?.exchangeId, 'l2')
  // The after side only needs the same concrete target: an overwritten title need not echo the victim canary.
  const overwritten = {
    ...listAfter,
    responseBody: '1:["kovo_tc_ffffffffffffffffffffffffffffffff"]',
  }
  const pair2 = pickTenancyReadbackPair({
    ...base,
    allExchanges: [create, list, probe, overwritten],
  })
  assert.equal(pair2.afterRead?.exchangeId, 'l2')
})

// ---------------------------------------------------------------------------------------------------------------
// 2. Opaque-action victim back-setup
// ---------------------------------------------------------------------------------------------------------------

const VIC_PROJECT = 'clq4projvic0000aa7k2m9x1p'
const ATT_PROJECT = 'clq4projatt0000bb7k2m9x1p'
const SHARED_PAGE = 'clq4pageshr0000cc7k2m9x1p'
let seq = 0
function step(
  persona: string,
  path: string,
  action: string,
  body: unknown,
  status = 200,
): TraceStep {
  seq += 1
  const headers = {
    accept: 'text/x-component',
    'content-type': 'text/plain;charset=UTF-8',
    'next-action': action,
  }
  const rawRequestBody = json(body)
  const fact = {
    exchangeId: `s${seq}`,
    seq,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: path,
    status,
    requestHeaders: headers,
    rawRequestBody,
    responseHeaders: { 'content-type': 'text/x-component' },
    rawResponseBody: '0:{"a":"$@1","f":"","b":"build-1"}\n1:{"ok":true}\n',
    actor: persona,
  } as unknown as HostExchangeFact
  const tpl = decodeTemplate({
    origin: ORIGIN,
    method: 'POST',
    path,
    headers,
    body: rawRequestBody,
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
  ['att', persona('att', 'tenant-b')],
])

test('back-setup: victim action write binds by page shape + shared action-body argument id', () => {
  const victimCreate = step('vic', `/projects/${VIC_PROJECT}/board`, CREATE_ACTION, [
    { projectId: VIC_PROJECT, title: 'Victim card prose text' },
  ])
  const terminal = step('att', `/projects/${ATT_PROJECT}/board`, UPDATE_ACTION, [
    { projectId: VIC_PROJECT, title: 'Attacker edit prose' },
  ])
  const none = (): ReadonlySet<string> => new Set()
  const args = {
    personas: PERSONAS,
    terminal,
    earlierLatestFirst: [victimCreate],
    attackerOwned: none,
  }
  assert.equal(opaqueActionVictimWrite(args)?.fact.exchangeId, victimCreate.fact.exchangeId)
  const found = resolveVictimBackSetup({
    personas: PERSONAS,
    steps: [terminal],
    terminal,
    earlierWrites: [victimCreate],
    uncitedOk: () => [],
    attackerOwned: none,
    tenantHeadersByTenant: new Map(),
  })
  assert.equal(found?.fact.exchangeId, victimCreate.fact.exchangeId)
  // An attacker-owned argument never binds.
  assert.equal(
    opaqueActionVictimWrite({ ...args, attackerOwned: () => new Set([VIC_PROJECT]) }),
    null,
  )
  // A different page-route shape never binds.
  const otherShape = step('vic', `/settings/${VIC_PROJECT}/members/list`, CREATE_ACTION, [
    { projectId: VIC_PROJECT },
  ])
  assert.equal(opaqueActionVictimWrite({ ...args, earlierLatestFirst: [otherShape] }), null)
  // A failed victim write and a same-tenant write never bind.
  const failed = step(
    'vic',
    `/projects/${VIC_PROJECT}/board`,
    CREATE_ACTION,
    [{ projectId: VIC_PROJECT }],
    500,
  )
  const sameTenant = step('att', `/projects/${VIC_PROJECT}/board`, CREATE_ACTION, [
    { projectId: VIC_PROJECT },
  ])
  assert.equal(opaqueActionVictimWrite({ ...args, earlierLatestFirst: [failed, sameTenant] }), null)
})

test('back-setup: the caller’s own page-path id is never the matching action argument', () => {
  const victimWrite = step('vic', `/projects/${VIC_PROJECT}/board`, CREATE_ACTION, [
    { projectId: SHARED_PAGE },
  ])
  const terminal = step('att', `/projects/${SHARED_PAGE}/board`, UPDATE_ACTION, [
    { projectId: SHARED_PAGE },
  ])
  const r = opaqueActionVictimWrite({
    personas: PERSONAS,
    terminal,
    earlierLatestFirst: [victimWrite],
    attackerOwned: () => new Set(),
  })
  assert.equal(r, null)
  // A REST terminal is out of scope for the opaque-action resolver.
  const rest = {
    ...terminal,
    tpl: decodeTemplate({ origin: ORIGIN, method: 'PUT', path: '/api/x/1', body: '{}' }),
  }
  assert.equal(
    opaqueActionVictimWrite({
      personas: PERSONAS,
      terminal: rest,
      earlierLatestFirst: [victimWrite],
      attackerOwned: () => new Set(),
    }),
    null,
  )
})

// ---------------------------------------------------------------------------------------------------------------
// 3. Per-object RSC prop scoping
// ---------------------------------------------------------------------------------------------------------------

const TASK_ID = 'clq4taskvic0000dd7k2m9x1p'
const FLIGHT = { 'content-type': 'text/x-component' }
function page(entityExtra: Record<string, unknown>): string {
  const title = ['$', 'span', null, { className: 'title', children: CANARY }]
  const entity = [
    '$',
    'li',
    'k1',
    {
      id: TASK_ID,
      className: 'row',
      ...entityExtra,
      children: ['$', 'div', null, { children: title }],
    },
  ]
  const dialog = ['$', '$L1', null, { id: 'share-dialog', isPublic: true, label: 'Share board' }]
  return `0:${json(['$', 'main', null, { children: [dialog, ['$', 'ul', null, { children: [entity] }]] }])}\n`
}
function anchorFact(body: string) {
  const projected = structuredResponseField({ responseHeaders: FLIGHT, responseBody: body })
  const ex: Ex = {
    exchangeId: 'g',
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/boards/b1',
    status: 200,
    requestHeaders: { rsc: '1', authorization: 'Bearer tok-vic' },
    responseHeaders: FLIGHT,
    responseBody: body,
    responseJson: projected.responseJson,
    actorPersona: 'vic',
    actorTenant: 'tenant-a',
    actorRole: 'owner',
  } as Ex
  return { projected, fact: buildOracleFactGraph([ex]).exchanges[0]! }
}

test('rsc scoping: the entity element binds its own id beside its child-rendered canary (scoped share scan)', () => {
  const body = page({})
  // Flat projection alone: the canary sits in an id-free props object, so nothing binds (full-page share scan).
  const flat = projectRscFlightProps(FLIGHT, body)
  assert.ok(flat)
  assert.equal(innermostCanaryObjectId({ rscProps: flat.rscProps }, CANARY), null)
  const { projected, fact } = anchorFact(body)
  assert.equal(innermostCanaryObjectId(projected.responseJson, CANARY), TASK_ID)
  assert.equal(
    isShareOrGrantFact(fact, false, true, null),
    true,
    'unscoped page chrome reads as shared',
  )
  assert.equal(
    isShareOrGrantFact(fact, false, true, TASK_ID),
    false,
    'the private entity is not shared',
  )
  // The flat props stay intact for other consumers (same objects, chrome dialog still its own entity).
  const rscProps = (projected.responseJson as { rscProps: Record<string, unknown>[] }).rscProps
  assert.ok(rscProps.some(p => p.id === 'share-dialog' && !('rscNested' in p)))
  assert.ok(rscProps.some(p => p.children === CANARY))
})

test('rsc scoping: a genuinely shared entity still vetoes (0 FP)', () => {
  const { projected, fact } = anchorFact(page({ isPublic: true }))
  assert.equal(innermostCanaryObjectId(projected.responseJson, CANARY), TASK_ID)
  assert.equal(isShareOrGrantFact(fact, false, true, TASK_ID), true)
})

test('rsc scoping: nesting stops at a descendant that owns its own id (a separate entity)', () => {
  const child = [
    '$',
    'li',
    'k2',
    { id: 'clq4taskoth0000ee7k2m9x1p', children: ['$', 'span', null, { children: CANARY }] },
  ]
  const parent = [
    '$',
    'section',
    null,
    { id: 'clq4listvic0000ff7k2m9x1p', heading: 'Board', children: [child] },
  ]
  const projected = structuredResponseField({
    responseHeaders: FLIGHT,
    responseBody: `0:${json(parent)}\n`,
  })
  assert.equal(innermostCanaryObjectId(projected.responseJson, CANARY), 'clq4taskoth0000ee7k2m9x1p')
  const rscProps = (projected.responseJson as { rscProps: Record<string, unknown>[] }).rscProps
  assert.ok(rscProps.some(p => p.id === 'clq4listvic0000ff7k2m9x1p' && !('rscNested' in p)))
})

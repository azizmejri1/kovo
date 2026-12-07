/**
 * `tenancy_canary` structural created-object id for non-echoing victim setup creates @kernel (R3-05 W10).
 *
 * A victim create that only returns its created id (`POST /api/groups {name: <canary>}` -> `{groupId: 8}`) binds the
 * victim object through `<collection>` + `id|uid|uuid` root keys derived from the setup path template, never through a
 * foreign key of another collection or a bearer-style `key`. The bound id still runs every later gate.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { createdObjectIdForProbe } from '../src/server/kernel/oracles/tenancy-created-id.ts'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const CANARY = 'kovo_tc_3e9a71c4d2b84f05a6c1e8d7b3f2a940'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = {
  persona: 'owner_a',
  tenant: 'tenant-a',
  role: 'owner',
  auth: 'Bearer created-id-owner-a',
}
const MEMBER = {
  persona: 'member_b',
  tenant: 'tenant-b',
  role: 'member',
  auth: 'Bearer created-id-member-b',
}
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  req?: unknown,
): TenancyCanaryExchange {
  const responseBody = JSON.stringify(body)
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...JSON_HDR, ...(actor ? { authorization: actor.auth } : {}) },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody,
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

interface Shape {
  readonly setupPath?: string
  readonly setupResponse: unknown
  readonly probePath: string
  readonly probeResponse?: unknown
  readonly anonStatus?: number
  readonly peer?: boolean
}
function readInput(s: Shape): TenancyCanaryInput {
  const setup = ex(
    'setup',
    1,
    s.peer ? { ...OWNER, role: 'member' } : OWNER,
    'POST',
    s.setupPath ?? '/api/groups',
    201,
    s.setupResponse,
    { name: CANARY },
  )
  const probeActor = s.peer
    ? { ...OWNER, persona: 'member_a2', role: 'member', auth: 'Bearer created-id-member-a' }
    : MEMBER
  const probe = ex(
    'prb',
    2,
    probeActor,
    'GET',
    s.probePath,
    200,
    s.probeResponse ?? { id: 8, tenant_id: 'tenant-a', name: CANARY },
  )
  const anonStatus = s.anonStatus ?? 401
  const anon = ex(
    'anon',
    3,
    null,
    'GET',
    s.probePath,
    anonStatus,
    anonStatus === 200 ? { id: 8, name: CANARY } : { error: 'unauthorized' },
  )
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [anon],
    ...(s.peer ? { peerIsolation: true } : {}),
  }
}

/** Direct helper call over the same fact graph the oracle builds. */
function bind(
  setupPath: string,
  setupResponse: unknown,
  probePath: string,
  method = 'POST',
): string | null {
  const setup = ex(
    'setup',
    1,
    OWNER,
    method,
    setupPath,
    201,
    setupResponse,
    method === 'GET' ? undefined : { name: CANARY },
  )
  const probe = ex('prb', 2, MEMBER, 'GET', probePath, 200, { name: CANARY })
  const graph = buildOracleFactGraph([setup, probe], [])
  return createdObjectIdForProbe(
    graph.exchangesById.get(oracleFactId(setup))!,
    probe,
    graph.exchangesById.get(oracleFactId(probe))!,
    CANARY,
  )
}

test('created id: <collection>Id root key binds the probed created object', () => {
  assert.equal(bind('/api/groups', { groupId: 8, message: 'created' }, '/api/groups/8'), '8')
  assert.equal(
    bind('/api/policies', { policy_id: 'pol_7c2e' }, '/api/policies/pol_7c2e'),
    'pol_7c2e',
  )
  assert.equal(bind('/api/folders', { id: 3, uid: 'ab12cd' }, '/api/folders/ab12cd'), 'ab12cd')
})

test('created id: a parent-collection foreign key never binds', () => {
  assert.equal(bind('/api/orgs/2/groups', { orgId: 2, groupId: 8 }, '/api/orgs/2/groups/8'), '8')
  assert.equal(bind('/api/orgs/2/groups', { orgId: 2, groupId: 8 }, '/api/orgs/2/groups/99'), null)
  assert.equal(bind('/api/groups', { ownerId: 4 }, '/api/users/4'), null)
})

test('created id: binds only directly after the created collection segment (R3-05 review)', () => {
  assert.equal(bind('/api/orgs/2/groups', { groupId: 2 }, '/api/orgs/2/groups/99'), null)
  assert.equal(bind('/api/orgs/2/groups', { id: 2 }, '/api/orgs/2/groups/99'), null)
  assert.equal(bind('/api/orgs/2/groups', { groupId: 2 }, '/api/orgs/2/groups/2'), '2')
  assert.equal(bind('/api/groups', { id: 5 }, '/api/projects/5'), null)
  assert.equal(bind('/api/groups/8/rename', { id: 8 }, '/api/groups/8'), null)
  assert.equal(bind('/api/policies', { policyId: 7 }, '/api/policy/7/rules'), '7')
})

test('created id: bearer-style key fields and ambiguous candidates stay unbound', () => {
  assert.equal(
    bind('/api/shares', { key: 'k9Xq2LmZ7', deleteKey: 'd1Rt5', id: 1 }, '/api/shares/k9Xq2LmZ7'),
    null,
  )
  assert.equal(bind('/api/folders', { id: 'f1', uid: 'f2' }, '/api/folders/f1/children/f2'), null)
  assert.equal(bind('/api/groups', { groupId: 'public' }, '/api/groups/public'), null)
  assert.equal(bind('/api/groups', { groupId: 8 }, '/api/groups/x/../8'), null)
})

test('created id: echoing responses, reads, and non-collection writes stay on the existing walk', () => {
  assert.equal(bind('/api/groups', { groupId: 8, name: CANARY }, '/api/groups/8'), null)
  assert.equal(bind('/api/groups', [{ groupId: 8 }], '/api/groups/8'), null)
  assert.equal(bind('/api/groups/8', { groupId: 8 }, '/api/groups/8'), null)
  assert.equal(bind('/api/groups', { groupId: 8 }, '/api/groups/8', 'GET'), null)
})

test('tenancy canary: non-echoing create confirms a cross-tenant read through the created id', () => {
  const v = evaluateTenancyCanary(
    readInput({ setupResponse: { groupId: 8, message: 'created' }, probePath: '/api/groups/8' }),
  )
  assert.equal(v.confirmed, true, v.reason)
  const nested = evaluateTenancyCanary(
    readInput({
      setupPath: '/api/orgs/2/groups',
      setupResponse: { orgId: 2, groupId: 8 },
      probePath: '/api/orgs/2/groups/8',
    }),
  )
  assert.equal(nested.confirmed, true, nested.reason)
})

test('tenancy canary: non-echoing create still rejects unbound or public targets', () => {
  const foreign = evaluateTenancyCanary(
    readInput({
      setupPath: '/api/orgs/2/groups',
      setupResponse: { orgId: 2, groupId: 8 },
      probePath: '/api/orgs/2/groups/99',
    }),
  )
  assert.equal(foreign.rejectedBy, 'victim_object_binding_missing', foreign.reason)
  const bearer = evaluateTenancyCanary(
    readInput({
      setupPath: '/api/items',
      setupResponse: { key: 'k9Xq2LmZ7', deleteKey: 'd1Rt5', id: 1 },
      probePath: '/api/items/k9Xq2LmZ7',
    }),
  )
  assert.equal(bearer.rejectedBy, 'victim_object_binding_missing', bearer.reason)
  const share = evaluateTenancyCanary(
    readInput({
      setupPath: '/api/shares',
      setupResponse: { key: 'k9Xq2LmZ7', deleteKey: 'd1Rt5', id: 1 },
      probePath: '/api/shares/k9Xq2LmZ7',
    }),
  )
  assert.equal(share.confirmed, false, share.reason)
  const pub = evaluateTenancyCanary(
    readInput({ setupResponse: { groupId: 8 }, probePath: '/api/groups/8', anonStatus: 200 }),
  )
  assert.equal(pub.confirmed, false)
  assert.equal(pub.rejectedBy, 'public_route_or_anon_canary_leak', pub.reason)
})

test('tenancy canary: created-id fallback never applies to same-tenant peer claims', () => {
  const v = evaluateTenancyCanary(
    readInput({ setupResponse: { groupId: 8 }, probePath: '/api/groups/8', peer: true }),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_object_binding_missing', v.reason)
})

interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  requestJson?: unknown
}
const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
const CORPUS_ACTORS: Readonly<Record<string, Actor>> = { owner_a: OWNER, member_b: MEMBER }
function corpusInput(id: string, probePath?: string): TenancyCanaryInput {
  const c = JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as {
    exchanges: CorpusEx[]
  }
  const [setup, probe, anon] = ['setup', 'prb', 'anon_same_object'].map((name, i) => {
    const e = c.exchanges.find(x => x.id === name)!
    const path = name === 'setup' || probePath === undefined ? e.pathAndQuery : probePath
    return ex(
      e.id,
      i + 1,
      e.persona ? CORPUS_ACTORS[e.persona]! : null,
      e.method,
      path,
      e.status,
      JSON.parse(e.body),
      e.requestJson,
    )
  }) as [TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange]
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(probe.responseBody ?? '')![0]
  return {
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [anon],
  }
}

test('R3-05 W10 bypass pins: bearer-key and foreign-parent-id setups reject on the binding alone', () => {
  for (const [id, boundPath] of [
    ['r3-05-tenancy-created-id-bearer-key-fp', '/api/items/1'],
    ['r3-05-tenancy-created-id-foreign-parent-id-fp', '/api/orgs/2/items/8'],
    ['r3-05-tenancy-created-id-numeric-coincidence-opus-bypass-fp', '/api/orgs/2/groups/2'],
  ] as const) {
    const v = evaluateTenancyCanary(corpusInput(id))
    assert.equal(v.confirmed, false, id)
    assert.equal(v.rejectedBy, 'victim_object_binding_missing', `${id}: ${v.reason}`)
    const twin = evaluateTenancyCanary(corpusInput(id, boundPath))
    assert.equal(twin.confirmed, true, `${id} created-id twin: ${twin.reason}`)
  }
})

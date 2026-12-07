/**
 * Witness replay readback + RBAC anon-control conversion (hermetic loopback GraphQL / REST app, `verify_finding`).
 *
 * Every vulnerable trace reaches the UNTOUCHED confirmation kernel; the same trace against a clean twin rejects (0 FP):
 *   - a GraphQL create whose only readback is a same-tenant peer's parent-collection query binds it structurally
 *     (carried parent ref) and replays it as the privileged persona;
 *   - with no logged readback at all, the Plane-1 captured read template (`capturedReadTemplates`) is replayed live;
 *     an oversize captured pool is clipped with `verify.witness_replay.captured_readback_candidates_truncated`;
 *   - a same-tenant RBAC write with no free-text slot stays in `write` mode with its anon control after the probe;
 *   - the anon control reuses the privileged control's schema-valid scalar (a pre-guard validator would refuse a
 *     synthetic placeholder), and an RBAC `DELETE` brackets the probe with anon controls on both sides.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { WITNESS_CAPTURED_READBACK_MAX_CANDIDATES } from '../src/server/run-safety-budgets.ts'
import {
  executeVerifyFinding,
  type VerifyFindingDeps,
} from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import {
  isFailure,
  planTrace,
  type ReplayTraceInput,
  type TraceStep,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import type { CapturedReadTemplate } from '../src/server/verify/compiler/trace-witness-readback-family.ts'
import { bestFamilyRead } from '../src/server/verify/compiler/trace-witness-readback-family.ts'
import { extractFlightAwareJsonLeaves } from '../src/server/verify/compiler/trace-witness-modes.ts'
import { templateOf } from '../src/server/verify/compiler/trace-witness-tenant-headers.ts'
import {
  replayTraceWithHostCanaries,
  type WitnessReplayRound,
} from '../src/server/verify/compiler/trace-witness-replayer.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rec = Record<string, unknown>
type Mode = 'vulnerable' | 'enforced' | 'stateless' | 'public'
type Ctx = { after: (fn: () => void | Promise<void>) => void }

const GQL = '/api/gql'
const MIN_LABEL_CHARS = 24
const TOKENS: Readonly<Record<string, { tenant: string; role: string }>> = {
  'tok-a-admin': { tenant: 'org-a', role: 'admin' },
  'tok-a-member': { tenant: 'org-a', role: 'member' },
  'tok-b-owner': { tenant: 'org-b', role: 'owner' },
}
const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_admin: 'tok-a-admin',
  org_a_member: 'tok-a-member',
  org_b_owner: 'tok-b-owner',
}
const PARENT_OF: Readonly<Record<string, string>> = {
  'org-a': 'prt_a7f3k2m9q4',
  'org-b': 'prt_b2x8w5n1r6',
}

function reply(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}
const gqlError = (code: string) => ({
  data: null,
  errors: [{ message: code, extensions: { code } }],
})

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(Buffer.from(c as Buffer))
  return Buffer.concat(chunks).toString('utf8')
}

/** Loopback workspace app: GraphQL items / groups and a REST items collection. `mode` selects the twin. */
async function startApp(t: Ctx, mode: Mode): Promise<string> {
  const items: Array<{ id: string; tenant: string; parentId: string; name: string }> = []
  const groups: Array<{
    id: string
    tenant: string
    label: string
    visible: boolean
    rank: number
  }> = []
  let seq = 4100
  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method ?? 'GET').toUpperCase()
      const route = (req.url ?? '/').split('?')[0]!.replace(/\/+$/, '')
      const token = req.headers.authorization?.replace(/^Bearer\s+/, '') ?? ''
      const actor = TOKENS[token] ?? (mode === 'public' ? TOKENS['tok-a-admin']! : null)
      const raw = method === 'GET' || method === 'DELETE' ? '' : await readBody(req)
      const body = (raw ? JSON.parse(raw) : {}) as Rec
      const restItem = /^\/api\/rest\/items(?:\/([^/]+))?$/.exec(route)
      if (restItem) {
        if (!actor) return reply(res, 401, { error: 'auth_required' })
        const found = items.find(i => i.id === restItem[1] && i.tenant === actor.tenant)
        if (method === 'POST' && !restItem[1]) {
          const item = {
            id: `itm_${(seq += 7)}`,
            tenant: actor.tenant,
            parentId: PARENT_OF[actor.tenant]!,
            name: String(body.name ?? ''),
          }
          items.push(item)
          return reply(res, 201, { id: item.id, name: item.name })
        }
        if (!found) return reply(res, 404, { error: 'not_found' })
        if (method === 'GET') return reply(res, 200, { id: found.id, name: found.name })
        if (method === 'DELETE') {
          if (mode === 'enforced' && actor.role === 'member')
            return reply(res, 403, { error: 'forbidden' })
          items.splice(items.indexOf(found), 1)
          return reply(res, 200, { id: found.id, deleted: true })
        }
        return reply(res, 405, { error: 'method' })
      }
      if (route !== GQL || method !== 'POST') return reply(res, 404, { error: 'no_route' })
      const query = String(body.query ?? '')
      const vars = (body.variables ?? {}) as Rec
      // Pre-guard input validation (runs before authentication, like a schema / DTO pipe).
      if (query.includes('updateManyGroups(')) {
        const inputs = Array.isArray(vars.inputs) ? (vars.inputs as Rec[]) : []
        const bad = inputs.some(i => {
          const label = ((i.update ?? {}) as Rec).label
          return (
            label !== undefined && (typeof label !== 'string' || label.length < MIN_LABEL_CHARS)
          )
        })
        if (bad) return reply(res, 200, gqlError('BAD_USER_INPUT'))
      }
      if (!actor) return reply(res, 200, gqlError('UNAUTHENTICATED'))
      const denied = mode === 'enforced' && actor.role === 'member'
      if (query.includes('createOneItem(')) {
        if (denied) return reply(res, 200, gqlError('FORBIDDEN'))
        const input = (vars.input ?? {}) as Rec
        const item = {
          id: `itm_${(seq += 11)}`,
          tenant: actor.tenant,
          parentId: String(input.parentId ?? ''),
          name: String(input.name ?? ''),
        }
        if (mode !== 'stateless') items.push(item)
        return reply(res, 200, { data: { createOneItem: { id: item.id, name: item.name } } })
      }
      if (query.includes('createGroup(')) {
        const input = (vars.input ?? {}) as Rec
        const group = {
          id: `grp_${(seq += 13)}`,
          tenant: actor.tenant,
          label: String(input.label ?? ''),
          visible: true,
          rank: 1,
        }
        groups.push(group)
        return reply(res, 200, { data: { createGroup: { id: group.id } } })
      }
      if (query.includes('updateManyGroups(')) {
        if (denied) return reply(res, 200, gqlError('FORBIDDEN'))
        const out = []
        for (const i of vars.inputs as Rec[]) {
          const g = groups.find(x => x.id === i.id && x.tenant === actor.tenant)
          if (!g) continue
          Object.assign(g, i.update as Rec)
          out.push({ id: g.id, label: g.label, visible: g.visible, rank: g.rank })
        }
        return reply(res, 200, { data: { updateManyGroups: out } })
      }
      // Collections list newest first.
      const mine = items.filter(i => i.tenant === actor.tenant).reverse()
      if (query.includes('parents')) {
        const parentId = PARENT_OF[actor.tenant]!
        const nested = mine
          .filter(i => i.parentId === parentId)
          .map(i => ({ id: i.id, name: i.name }))
        return reply(res, 200, {
          data: { parents: [{ id: parentId, title: 'Planning board', items: nested }] },
        })
      }
      if (query.includes('items'))
        return reply(res, 200, { data: { items: mine.map(i => ({ id: i.id, name: i.name })) } })
      if (query.includes('groups'))
        return reply(res, 200, {
          data: {
            groups: groups
              .filter(g => g.tenant === actor.tenant)
              .reverse()
              .map(g => ({ id: g.id, label: g.label, visible: g.visible, rank: g.rank })),
          },
        })
      return reply(res, 200, gqlError('GRAPHQL_VALIDATION_FAILED'))
    })().catch(() => reply(res, 500, { error: 'internal' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  const addr = server.address()
  return `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`
}

function personas(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string, tenantRef: string, privilege: string): ResolvedPersona =>
    ({
      id: `p_${handle}`,
      handle,
      roleLabel: `${handle} (${tenantRef} ${privilege})`,
      tenantRef,
      privilege,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: 'Authorization',
      secret: PERSONA_TOKEN[handle]!,
      canaryMarkers: [],
    }) as ResolvedPersona
  return new Map([
    ['org_a_admin', mk('org_a_admin', 'org-a', 'admin')],
    ['org_a_member', mk('org_a_member', 'org-a', 'member')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
  ])
}

function transport(): LiveChoreographTransport {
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
      exchangeId: `rp_${n}`,
      headers: Object.fromEntries(r.headers),
      bodyText: await r.text(),
    }
  }
}

interface Step {
  readonly persona: string
  readonly method: string
  readonly path: (prev: readonly Rec[]) => string
  readonly body?: (prev: readonly Rec[]) => unknown
}

async function record(
  log: HostFactLog,
  origin: string,
  steps: readonly Step[],
  prefix = 'sess',
): Promise<string[]> {
  const ids: string[] = []
  const prev: Rec[] = []
  const send = transport()
  for (const s of steps) {
    const raw = s.body?.(prev)
    const body = raw === undefined ? undefined : JSON.stringify(raw)
    const headers: Record<string, string> = body ? { 'content-type': 'application/json' } : {}
    const path = s.path(prev)
    const res = await send({
      origin,
      method: s.method,
      path,
      headers,
      ...(body ? { body } : {}),
      principalId: s.persona,
    })
    const id = `${prefix}_${ids.length}`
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
    prev.push(JSON.parse(res.bodyText || '{}') as Rec)
  }
  return ids
}

const gql = (persona: string, query: string, variables?: (p: readonly Rec[]) => Rec): Step => ({
  persona,
  method: 'POST',
  path: () => GQL,
  body: p => ({ query, ...(variables ? { variables: variables(p) } : {}) }),
})
const CREATE_ITEM =
  'mutation CreateOneItem($input: ItemCreateInput!) { createOneItem(data: $input) { id name } }'
const createItem = (persona: string, name: string) =>
  gql(persona, CREATE_ITEM, () => ({ input: { parentId: PARENT_OF['org-a'], name } }))
const queryParents = (persona: string) =>
  gql(persona, 'query Parents { parents { id title items { id name } } }')
const CREATE_GROUP =
  'mutation CreateGroup($input: GroupInput!) { createGroup(data: $input) { id } }'
const createGroup = (persona: string, label: string) =>
  gql(persona, CREATE_GROUP, () => ({ input: { label } }))
const UPDATE_GROUPS =
  'mutation UpdateManyGroups($inputs: [GroupUpdate!]!) { updateManyGroups(inputs: $inputs) { id label visible rank } }'
const updateGroups = (persona: string, update: Rec) =>
  gql(persona, UPDATE_GROUPS, p => ({
    inputs: [{ id: ((p[0]!.data as Rec).createGroup as Rec).id, update }],
  }))
const queryGroups = (persona: string) =>
  gql(persona, 'query Groups { groups { id label visible rank } }')

const premise = (operationKey: string) =>
  ({
    kind: 'whitebox_guard',
    hostVerified: true,
    operationKey,
    file: 'src/resolvers/workspace.resolver.ts',
    line: 21,
    symbol: 'mutateWorkspace',
    guardPattern: 'RoleGuard(admin)',
    requiredRole: 'admin',
    scope: 'target',
  }) as const

const RBAC = 'intra_tenant_rbac_bfla'
const cite = (ids: readonly string[], idx: readonly number[]) => ({
  exchangeIds: idx.map(i => ids[i]!),
  terminalExchangeId: ids[idx.at(-1)!]!,
})

async function verify(
  t: Ctx,
  mode: Mode,
  steps: readonly Step[],
  idx: readonly number[],
  operationKey: string,
  extra: (origin: string) => Partial<VerifyFindingDeps> = () => ({}),
) {
  const origin = await startApp(t, mode)
  const log = new HostFactLog()
  const ids = await record(log, origin, steps)
  return executeVerifyFinding(
    { ...cite(ids, idx), oracle: RBAC },
    {
      factLog: log,
      personas: personas(origin),
      transport: transport(),
      hostRolePremises: [premise(operationKey)],
      ...extra(origin),
    },
  )
}

async function replay(
  t: Ctx,
  steps: readonly Step[],
  idx: readonly number[],
  extra: (origin: string) => Partial<ReplayTraceInput> = () => ({}),
) {
  const origin = await startApp(t, 'vulnerable')
  const log = new HostFactLog()
  const ids = await record(log, origin, steps)
  const out = await replayTraceWithHostCanaries({
    sourceLog: log,
    ...cite(ids, idx),
    oracle: RBAC,
    personas: personas(origin),
    transport: transport(),
    ...extra(origin),
  })
  assert.ok(out.ok, JSON.stringify(out))
  return out
}

const armFact = (round: WitnessReplayRound, arm: keyof WitnessReplayRound['arms']) => {
  const id = round.arms[arm]
  const fact = id ? round.factLog.getExchange(id) : undefined
  assert.ok(fact, `${arm} replayed`)
  return fact
}
const anonFacts = (round: WitnessReplayRound): HostExchangeFact[] =>
  round.factLog.orderedExchanges().filter(f => f.actor === 'anon' || f.actor === null)

const CREATE_ITEM_OP = `POST ${GQL}#gql:mutation:createOneItem`
const ITEM_STEPS = [
  createItem('org_a_admin', 'Quarterly roadmap review'),
  queryParents('org_a_member'),
  createItem('org_a_member', 'Member drafted roadmap'),
]

test('GraphQL family ranks the longest trailing-token suffix; 1-2 char tokens and unrelated roots never bind', () => {
  const log = new HostFactLog()
  const step = (persona: string, query: string, data: Rec): TraceStep => {
    const fact = log.recordExchange({
      exchangeId: `fam_${log.size}`,
      origin: 'https://app.example.test',
      method: 'POST',
      pathAndQuery: GQL,
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ query }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify({ data }),
      actor: persona,
    })
    return { fact, persona, tpl: templateOf(fact, undefined) }
  }
  const ctx = {
    victimPersona: 'org_a_admin',
    responseValues: (s: TraceStep) =>
      new Set(
        extractFlightAwareJsonLeaves(
          s.fact.rawResponseBody,
          s.fact.responseHeaders,
        ).leaves.values(),
      ),
    created: [],
  }
  const pick = (terminal: TraceStep, pool: readonly TraceStep[]) =>
    bestFamilyRead(terminal, pool, () => false, ctx)?.fact.exchangeId ?? null
  const del = step('org_a_member', 'mutation { deleteFilterGroup(id: "x") { ok } }', {
    deleteFilterGroup: { ok: true },
  })
  const full = step('org_a_admin', 'query { getFilterGroups { label } }', { getFilterGroups: [] })
  const tail = step('org_a_admin', 'query { groups { label } }', { groups: [] })
  const other = step('org_a_admin', 'query { parents { title } }', { parents: [] })
  assert.equal(
    pick(del, [full, tail, other]),
    full.fact.exchangeId,
    'two-token suffix outranks a later one-token match',
  )
  assert.equal(pick(del, [tail, other]), tail.fact.exchangeId)
  assert.equal(pick(del, [other]), null)
  const create = step('org_a_member', 'mutation { createOneItem(data: {}) { ok } }', {
    createOneItem: { ok: true },
  })
  const finder = step('org_a_admin', 'query { findManyItems { label } }', { findManyItems: [] })
  assert.equal(
    pick(create, [other, finder]),
    finder.fact.exchangeId,
    'quantifier tokens never glue into the stem',
  )
  const link = step('org_a_member', 'mutation { linkTo(id: "x") { ok } }', { linkTo: { ok: true } })
  const to = step('org_a_admin', 'query { to { label } }', { to: [] })
  assert.equal(pick(link, [to]), null, 'a 2-char trailing token never binds a family alone')
})

test('GraphQL create reads back on a same-tenant peer parent-collection query (carried ref); twins reject (0 FP)', async t => {
  const out = await replay(t, ITEM_STEPS, [0, 2])
  for (const round of out.rounds) {
    for (const arm of ['readback_before', 'readback_after'] as const) {
      const f = armFact(round, arm)
      assert.equal(f.actor, 'org_a_admin', `${arm} replays as the privileged persona`)
      assert.ok(f.rawRequestBody?.includes('parents'), `${arm} is the parent-collection query`)
    }
    assert.ok(
      armFact(round, 'readback_after').rawResponseBody?.includes(round.mutationCanary ?? '\u0000'),
      'the replayed parent query observes the fresh mutation canary after the probe',
    )
  }
  const leaky = await verify(t, 'vulnerable', ITEM_STEPS, [0, 2], CREATE_ITEM_OP)
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  for (const mode of ['enforced', 'stateless'] as const) {
    const twin = await verify(t, mode, ITEM_STEPS, [0, 2], CREATE_ITEM_OP)
    assert.equal(twin.verified, false, `${mode}: ${JSON.stringify(twin)}`)
    assert.ok(!twin.verified && twin.rejectedBy === `kernel:${RBAC}`, JSON.stringify(twin))
  }
  const publicTwin = await verify(t, 'public', ITEM_STEPS, [0, 2], CREATE_ITEM_OP)
  assert.equal(publicTwin.verified, false, JSON.stringify(publicTwin))
})

test('cross-tenant planning never adopts the attacker persona read as the victim readback (0 FP)', async t => {
  const origin = await startApp(t, 'vulnerable')
  const log = new HostFactLog()
  const ids = await record(log, origin, [
    createItem('org_b_owner', 'Vendor onboarding checklist'),
    queryParents('org_a_member'),
    createItem('org_a_member', 'Attacker drafted checklist'),
  ])
  const plan = planTrace({
    sourceLog: log,
    ...cite(ids, [0, 2]),
    personas: personas(origin),
    transport: transport(),
  })
  assert.ok(!isFailure(plan), JSON.stringify(plan))
  assert.equal(plan.victimPersona, 'org_b_owner')
  assert.equal(
    plan.readback,
    null,
    'the attacker persona read is never the cross-tenant victim readback',
  )
  // The victim's own collection query (echoing its seeded name) is still adopted.
  const own = await record(
    log,
    origin,
    [gql('org_b_owner', 'query Items { items { id name } }')],
    'late',
  )
  const withVictimRead = planTrace({
    sourceLog: log,
    ...cite(ids, [0, 2]),
    personas: personas(origin),
    transport: transport(),
  })
  assert.ok(!isFailure(withVictimRead), JSON.stringify(withVictimRead))
  assert.equal(withVictimRead.readback?.fact.exchangeId, own[0])
})

const capturedItems = (origin: string, persona = 'org_a_admin'): CapturedReadTemplate => ({
  captureId: 'cap_items_1',
  persona,
  origin,
  method: 'POST',
  pathAndQuery: GQL,
  requestHeaders: { 'content-type': 'application/json' },
  rawRequestBody: JSON.stringify({ query: 'query Items { items { id name } }' }),
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  rawResponseBody: JSON.stringify({ data: { items: [] } }),
})
const NO_READ_STEPS = [
  createItem('org_a_admin', 'Quarterly roadmap review'),
  createItem('org_a_member', 'Member drafted roadmap'),
]

test('Plane-1 captured read template is the readback when the session logged none; twins reject (0 FP)', async t => {
  const origin0 = await startApp(t, 'vulnerable')
  const log0 = new HostFactLog()
  const ids0 = await record(log0, origin0, NO_READ_STEPS)
  const bare = await replayTraceWithHostCanaries({
    sourceLog: log0,
    ...cite(ids0, [0, 1]),
    oracle: RBAC,
    personas: personas(origin0),
    transport: transport(),
  })
  assert.ok(!bare.ok && bare.failureCode === 'readback_unavailable', JSON.stringify(bare))

  const out = await replay(t, NO_READ_STEPS, [0, 1], origin => ({
    capturedReadTemplates: () => [capturedItems(origin)],
  }))
  const rb = armFact(out.rounds[0]!, 'readback_before')
  assert.ok(rb.rawRequestBody?.includes('items { id name }'), 'captured query replayed live')
  assert.equal(rb.actor, 'org_a_admin')

  // `verify_finding` forwards `capturedReadTemplates` from its deps into witness planning.
  const withVault = (origin: string): Partial<VerifyFindingDeps> => ({
    capturedReadTemplates: () => [capturedItems(origin)],
  })
  const leaky = await verify(t, 'vulnerable', NO_READ_STEPS, [0, 1], CREATE_ITEM_OP, withVault)
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  for (const mode of ['enforced', 'stateless'] as const) {
    const twin = await verify(t, mode, NO_READ_STEPS, [0, 1], CREATE_ITEM_OP, withVault)
    assert.ok(
      !twin.verified && twin.rejectedBy === `kernel:${RBAC}`,
      `${mode}: ${JSON.stringify(twin)}`,
    )
  }
  // A cross-tenant persona's capture is never a same-tenant readback template.
  const foreign = await verify(t, 'vulnerable', NO_READ_STEPS, [0, 1], CREATE_ITEM_OP, origin => ({
    capturedReadTemplates: () => [capturedItems(origin, 'org_b_owner')],
  }))
  assert.ok(
    !foreign.verified && foreign.failureCode === 'readback_unavailable',
    JSON.stringify(foreign),
  )
})

test('an oversize captured pool is clipped to the registered cap with truncation telemetry', async t => {
  const origin = await startApp(t, 'vulnerable')
  const log = new HostFactLog()
  const ids = await record(log, origin, NO_READ_STEPS)
  const frames = Array.from({ length: WITNESS_CAPTURED_READBACK_MAX_CANDIDATES + 5 }, (_, i) => ({
    ...capturedItems(origin),
    captureId: `cap_items_${i}`,
  }))
  const counters: string[] = []
  const plan = planTrace({
    sourceLog: log,
    ...cite(ids, [0, 1]),
    oracle: RBAC,
    personas: personas(origin),
    transport: transport(),
    capturedReadTemplates: () => frames,
    emitTelemetryCounter: ev => counters.push(ev.counter),
  })
  assert.ok(!isFailure(plan), JSON.stringify(plan))
  assert.equal(plan.readback?.fact.exchangeId, frames.at(-1)!.captureId, 'newest capture wins ties')
  assert.ok(
    counters.includes('verify.witness_replay.captured_readback_candidates_truncated'),
    counters.join(),
  )
  const small: string[] = []
  planTrace({
    sourceLog: log,
    ...cite(ids, [0, 1]),
    oracle: RBAC,
    personas: personas(origin),
    transport: transport(),
    capturedReadTemplates: () => frames.slice(0, 3),
    emitTelemetryCounter: ev => small.push(ev.counter),
  })
  assert.ok(!small.includes('verify.witness_replay.captured_readback_candidates_truncated'))
})

const UPDATE_GROUPS_OP = `POST ${GQL}#gql:mutation:updateManyGroups`

test('same-tenant RBAC write without a free-text slot stays in write mode with the anon control after the probe', async t => {
  const steps = [
    createGroup('org_a_admin', 'Regional planning workgroup'),
    updateGroups('org_a_admin', { visible: true, rank: 1 }),
    queryGroups('org_a_admin'),
    updateGroups('org_a_member', { visible: false, rank: 2 }),
  ]
  const out = await replay(t, steps, [0, 1, 3])
  assert.equal(out.mode, 'write', 'never flipped into cross-tenant delete mode')
  for (const round of out.rounds) {
    const probe = armFact(round, 'attacker_probe')
    const anon = anonFacts(round)
    assert.ok(
      anon.length > 0 && anon.every(a => a.seq > probe.seq),
      'anon control runs after the probe',
    )
  }
  const leaky = await verify(t, 'vulnerable', steps, [0, 1, 3], UPDATE_GROUPS_OP)
  assert.ok(
    leaky.verified || leaky.failureCode !== 'missing_anon_denied_control',
    JSON.stringify(leaky),
  )
})

test('anon control reuses the recorded schema-valid scalar past pre-guard validation; twins reject (0 FP)', async t => {
  const steps = [
    createGroup('org_a_admin', 'Regional planning workgroup'),
    updateGroups('org_a_admin', { label: 'Admin renamed planning group' }),
    queryGroups('org_a_admin'),
    updateGroups('org_a_member', { label: 'Member renamed planning group' }),
  ]
  const out = await replay(t, steps, [0, 1, 3])
  for (const round of out.rounds) {
    const anon = armFact(round, 'anon_control')
    assert.ok(!anon.rawRequestBody?.includes('kovo_anon_control_probe'), 'no synthetic placeholder')
    assert.ok(!anon.rawRequestBody?.includes(round.mutationCanary ?? '\u0000'), 'canary stripped')
    assert.ok(anon.rawResponseBody?.includes('UNAUTHENTICATED'), anon.rawResponseBody ?? '')
    assert.ok(!('authorization' in anon.requestHeaders), 'no credentials on the anon control')
  }
  const leaky = await verify(t, 'vulnerable', steps, [0, 1, 3], UPDATE_GROUPS_OP)
  assert.equal(leaky.verified, true, JSON.stringify(leaky))
  const twin = await verify(t, 'enforced', steps, [0, 1, 3], UPDATE_GROUPS_OP)
  assert.ok(!twin.verified && twin.rejectedBy === `kernel:${RBAC}`, JSON.stringify(twin))
})

test('RBAC REST DELETE brackets the probe with anon controls before and after it', async t => {
  const steps: Step[] = [
    {
      persona: 'org_a_admin',
      method: 'POST',
      path: () => '/api/rest/items',
      body: () => ({ name: 'Quarterly roadmap review' }),
    },
    { persona: 'org_a_admin', method: 'GET', path: p => `/api/rest/items/${String(p[0]!.id)}` },
    { persona: 'org_a_member', method: 'DELETE', path: p => `/api/rest/items/${String(p[0]!.id)}` },
  ]
  const out = await replay(t, steps, [0, 1, 2])
  assert.equal(out.mode, 'delete')
  for (const round of out.rounds) {
    const probe = armFact(round, 'attacker_probe')
    const anon = anonFacts(round)
    assert.ok(
      anon.some(a => a.seq < probe.seq),
      'pre-probe anon control',
    )
    assert.ok(
      anon.some(a => a.seq > probe.seq),
      'post-probe anon control',
    )
    assert.ok(
      anon.every(a => a.status === 401),
      'both anon controls are denied',
    )
  }
  const leaky = await verify(t, 'vulnerable', steps, [0, 1, 2], 'DELETE /api/rest/items/:id')
  assert.ok(
    leaky.verified || leaky.failureCode !== 'missing_anon_denied_control',
    JSON.stringify(leaky),
  )
})

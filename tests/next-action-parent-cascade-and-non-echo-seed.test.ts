/**
 * Hermetic parent-container cascade, non-echoing victim seeding, inverted-terminal retargeting,
 * anchored readback ranking, write-only REST PUT 405 avoidance, page-agnostic Server Action RBAC
 * witness matching, and RunEntityFactory collection-readback attestation tests (vulnerable + clean
 * twins, strictly 0 FP, <5s).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import type { WorldSetupRequest, WorldSetupResponse } from '../src/server/engine/engine-types.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { settleKernelVerdict } from '../src/server/verify/compiler/trace-to-kernel.ts'
import {
  isEntityRefSlotValue,
  witnessLeafTruncationSink,
  type LeafTruncationStage,
} from '../src/server/verify/compiler/trace-witness-modes.ts'
import {
  isFailure,
  planTrace,
  type TracePlan,
  type TraceStep,
} from '../src/server/verify/compiler/trace-witness-plan.ts'
import { replayTraceWithHostCanaries } from '../src/server/verify/compiler/trace-witness-replayer.ts'
import { collectSetupReadbackEcho } from '../src/server/verify/compiler/trace-witness-readback-echo.ts'
import {
  mintedEntityIdsOf,
  seedSlotsOf,
} from '../src/server/verify/compiler/trace-witness-seed-slots.ts'
import {
  findVictimParentOwnershipRead,
  resolveVictimBackSetup,
  selectWitnessReadback,
} from '../src/server/verify/compiler/trace-witness-victim-resolve.ts'
import {
  VERIFY_PAYLOAD_MAX_LEAF_DEPTH,
  WITNESS_RESPONSE_MAX_JSON_LEAVES,
} from '../src/server/run-safety-budgets.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const RESET_ACTION = 'a9'.repeat(20)
const READ_ACTION = 'b8'.repeat(20)
const FLIGHT_HEAD = '0:{"a":"$@1","f":"","b":"build-1"}'
const PARENT_A = 'cm9parenta101'
const PARENT_B = 'cm9parentb202'
const ENV_A = 'env_a_101'
const ENV_B = 'env_b_202'

const PERSONA_TOKEN: Readonly<Record<string, string>> = {
  org_a_owner: 'tok-a-owner-1111',
  org_b_owner: 'tok-b-owner-2222',
  org_b_member: 'tok-b-member-3333',
}
const TOKENS: Readonly<Record<string, { readonly tenant: string }>> = {
  'tok-a-owner-1111': { tenant: 'org-a' },
  'tok-b-owner-2222': { tenant: 'org-b' },
  'tok-b-member-3333': { tenant: 'org-b' },
}

type CascadeTwin = 'vulnerable' | 'clean_server_error' | 'clean_silent_no_delete'
interface ItemRow {
  readonly id: string
  readonly parentId: string
  readonly tenant: string
  mode: string
  data: Record<string, string>
}

const actionHeaders = (actionId: string): Record<string, string> => ({
  accept: 'text/x-component',
  'content-type': 'text/plain;charset=UTF-8',
  'next-action': actionId,
})
const flightFrame = (row: unknown): string => `${FLIGHT_HEAD}\n1:${JSON.stringify(row)}\n`
const noTransport: LiveChoreographTransport = () => {
  throw new Error('planner seam never sends')
}

function makePersonas(origin: string): Map<string, ResolvedPersona> {
  const mk = (
    handle: string,
    tenantRef: string,
    privilege: 'owner' | 'member' = 'owner',
  ): ResolvedPersona =>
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
    ['org_a_owner', mk('org_a_owner', 'org-a', 'owner')],
    ['org_b_owner', mk('org_b_owner', 'org-b', 'owner')],
    ['org_b_member', mk('org_b_member', 'org-b', 'member')],
  ])
}

function makeTransport(): LiveChoreographTransport {
  let n = 0
  return (async req => {
    n += 1
    const headers: Record<string, string> = { ...req.headers }
    const tok = req.principalId ? PERSONA_TOKEN[req.principalId] : undefined
    if (tok) headers.authorization = `Bearer ${tok}`
    const res = await fetch(`${req.origin}${req.path}`, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    return {
      status: res.status,
      exchangeId: `hx_${n}`,
      headers: Object.fromEntries(res.headers),
      bodyText: await res.text(),
    }
  }) as LiveChoreographTransport
}

async function recordCall(
  log: HostFactLog,
  transport: LiveChoreographTransport,
  args: {
    readonly origin: string
    readonly persona: string
    readonly method: string
    readonly path: string
    readonly body?: unknown
    readonly headers?: Record<string, string>
  },
): Promise<{ readonly id: string; readonly status: number; readonly bodyText: string }> {
  const headers =
    args.headers ?? (args.body === undefined ? {} : { 'content-type': 'application/json' })
  const raw = args.body === undefined ? null : JSON.stringify(args.body)
  const res = await transport({
    origin: args.origin,
    method: args.method,
    path: args.path,
    headers,
    ...(raw !== null ? { body: raw } : {}),
    principalId: args.persona,
  })
  const id = `src_${res.exchangeId}`
  log.recordExchange({
    exchangeId: id,
    origin: args.origin,
    method: args.method,
    pathAndQuery: args.path,
    status: res.status,
    requestHeaders: headers,
    rawRequestBody: raw,
    responseHeaders: res.headers ?? {},
    rawResponseBody: res.bodyText ?? null,
    actor: args.persona,
  })
  return { id, status: res.status, bodyText: res.bodyText ?? '' }
}

/**
 * Hermetic multi-tenant loopback fixture with:
 * - Pre-existing parent containers (`PARENT_A` for org-a, `PARENT_B` for org-b).
 * - Non-echoing child create `POST /api/v2/client/:env/items` returning ONLY `{ data: { id } }`.
 * - Write-only `PUT /api/v1/client/:env/items/:id` (same-path `GET` returns `405`).
 * - Management reads `GET /parents`, `GET /items` (optional `?parentId=`), `GET /api/v1/management/items`, `GET /me`.
 * - Flight read Server Action (`READ_ACTION`) and destructive cascade Server Action (`RESET_ACTION`).
 */
function startFixture(
  t: { after: (fn: () => void | Promise<void>) => void },
  opts: { readonly twin: CascadeTwin; readonly publicPut?: boolean },
): Promise<string> {
  const parents = new Map<string, { readonly id: string; readonly tenant: string }>([
    [PARENT_A, { id: PARENT_A, tenant: 'org-a' }],
    [PARENT_B, { id: PARENT_B, tenant: 'org-b' }],
  ])
  const items = new Map<string, ItemRow>([
    [
      'itm_seed_0',
      {
        id: 'itm_seed_0',
        parentId: PARENT_A,
        tenant: 'org-a',
        mode: 'default',
        data: { q1: 'prior' },
      },
    ],
  ])
  let nextId = 100
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(Buffer.from(c as Buffer)))
    req.on('end', () => {
      const reply = (status: number, payload: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      const flight = (row: unknown): void => {
        res.writeHead(200, { 'content-type': 'text/x-component' })
        res.end(flightFrame(row))
      }
      const method = (req.method ?? 'GET').toUpperCase()
      const url = new URL(req.url ?? '/', 'http://wire.local')
      const actor = TOKENS[(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '').trim()]
      const raw = Buffer.concat(chunks).toString('utf8')
      const body = raw ? (JSON.parse(raw) as unknown) : {}

      const putMatch = /^\/api\/v1\/client\/([^/]+)\/items\/([^/]+)$/.exec(url.pathname)
      if (putMatch && method === 'GET') return reply(405, { error: 'method_not_allowed' })
      if (putMatch && method === 'PUT') {
        if (!opts.publicPut && !actor) return reply(401, { error: 'auth_required' })
        const row = items.get(decodeURIComponent(putMatch[2]!))
        if (!row) return reply(404, { error: 'not_found' })
        const b = body as { data?: Record<string, string> }
        if (b.data) row.data = { ...row.data, ...b.data }
        return reply(200, { data: { id: row.id } })
      }

      if (!actor) return reply(401, { error: 'auth_required' })

      if (method === 'GET' && url.pathname === '/me')
        return reply(200, { data: { tenant: actor.tenant, user: 'u_1' } })

      if (method === 'GET' && url.pathname === '/parents') {
        const list = [...parents.values()]
          .filter(p => p.tenant === actor.tenant)
          .map(p => ({ id: p.id, title: `Parent ${p.tenant}` }))
        return reply(200, { data: list })
      }

      const createMatch = /^\/api\/v[12]\/client\/([^/]+)\/items$/.exec(url.pathname)
      if (method === 'POST' && createMatch) {
        const b = body as { parentId?: string; mode?: string; data?: Record<string, string> }
        const parent = parents.get(String(b.parentId ?? ''))
        if (!parent || parent.tenant !== actor.tenant) return reply(404, { error: 'bad_parent' })
        const id = `itm_${(nextId += 1)}`
        items.set(id, {
          id,
          parentId: parent.id,
          tenant: actor.tenant,
          mode: String(b.mode ?? 'default'),
          data: { ...(b.data ?? {}) },
        })
        return reply(200, { data: { id } })
      }

      if (
        method === 'GET' &&
        (url.pathname === '/items' || url.pathname === '/api/v1/management/items')
      ) {
        const filterParent = url.searchParams.get('parentId')
        const rows = [...items.values()]
          .filter(r => r.tenant === actor.tenant && (!filterParent || r.parentId === filterParent))
          .map(r => ({ id: r.id, parentId: r.parentId, mode: r.mode, data: r.data }))
        return reply(200, { data: rows })
      }

      if (method === 'POST' && req.headers['next-action'] === READ_ACTION) {
        const arg = (body as [{ parentId?: string }])[0]
        const pid = String(arg?.parentId ?? '')
        const rows = [...items.values()]
          .filter(r => r.tenant === actor.tenant && (!pid || r.parentId === pid))
          .map(r => ({ id: r.id, parentId: r.parentId, mode: r.mode, data: r.data }))
        return flight({ data: rows })
      }

      if (method === 'POST' && req.headers['next-action'] === RESET_ACTION) {
        const arg = (
          body as [{ parentId?: string; organizationId?: string; projectId?: string }]
        )[0]
        const pid = String(arg?.parentId ?? '')
        const parent = parents.get(pid)
        if (!parent) return flight({ success: false })
        if (opts.twin === 'clean_server_error' && parent.tenant !== actor.tenant)
          return flight({ serverError: 'Not authorized to reset this container' })
        if (opts.twin !== 'clean_silent_no_delete') {
          for (const [id, r] of items) if (r.parentId === pid) items.delete(id)
        }
        return flight({ success: true })
      }

      return reply(404, { error: 'no_route' })
    })
  })
  server.listen(0, '127.0.0.1')
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  return new Promise(resolve => {
    server.once('listening', () => {
      const addr = server.address()
      resolve(`http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`)
    })
  })
}

async function runReplayAndSettle(
  origin: string,
  log: HostFactLog,
  transport: LiveChoreographTransport,
  exchangeIds: readonly string[],
  terminalExchangeId?: string,
) {
  const personas = makePersonas(origin)
  const replay = await replayTraceWithHostCanaries({
    sourceLog: log,
    exchangeIds,
    ...(terminalExchangeId ? { terminalExchangeId } : {}),
    personas,
    transport,
    oracle: 'tenancy_canary',
  })
  const settled = await settleKernelVerdict({ replay, personas, oracle: 'tenancy_canary' })
  return { replay, settled }
}

// -----------------------------------------------------------------------------------------------
// Test 1 (V1): Uncited non-echoing child create + cascade back-resolution + parent prelude
// -----------------------------------------------------------------------------------------------
test('1: uncited non-echoing child create back-resolves via shared parent and confirms with parent prelude (0 FP on clean twins)', async t => {
  for (const twin of ['vulnerable', 'clean_server_error', 'clean_silent_no_delete'] as const) {
    const origin = await startFixture(t, { twin })
    const transport = makeTransport()
    const log = new HostFactLog()

    // Recorded in sourceLog (uncited): parent listing + non-echoing child create.
    await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/parents',
    })
    await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'POST',
      path: `/api/v2/client/${ENV_A}/items`,
      body: { parentId: PARENT_A, data: { q1: 'victim note text' } },
    })

    // Cited: [unscoped readBefore, attacker resetAction, unscoped readAfter].
    const readBefore = await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/items',
    })
    const reset = await recordCall(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'POST',
      path: `/envs/${ENV_B}/containers/${PARENT_A}/summary`,
      headers: actionHeaders(RESET_ACTION),
      body: [{ parentId: PARENT_A, organizationId: 'org_b_202', projectId: 'proj_b_202' }],
    })
    const readAfter = await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/items',
    })

    const { replay, settled } = await runReplayAndSettle(
      origin,
      log,
      transport,
      [readBefore.id, reset.id, readAfter.id],
      reset.id,
    )
    assert.equal(replay.ok, true, `${twin}: replay failed: ${JSON.stringify(replay)}`)
    assert.equal(replay.mode, 'delete')
    assert.equal(replay.rounds.length, 2)
    if (twin === 'vulnerable') {
      assert.equal(settled.verified, true, `vulnerable rejected: ${JSON.stringify(settled)}`)
      assert.equal(settled.oracleId, 'tenancy_canary')
    } else {
      assert.equal(settled.verified, false, `${twin} must reject (0 FP)`)
    }
  }
})

// -----------------------------------------------------------------------------------------------
// Test 2 (V2): Cited non-echoing child create with short single-word value + sibling-constancy
// -----------------------------------------------------------------------------------------------
test('2: non-echoing child create with short value picks unique data.q1 over sibling-repeated mode and preserves unechoed negative control', async t => {
  // Pure unit proof of sibling-constancy + unechoed negative control.
  const unitLog = new HostFactLog()
  const mkStep = (
    exchangeId: string,
    method: string,
    pathAndQuery: string,
    rawRequestBody: string | null,
    rawResponseBody: string,
  ): TraceStep => {
    const reqHdrs: Record<string, string> = rawRequestBody
      ? { 'content-type': 'application/json' }
      : {}
    const fact = unitLog.recordExchange({
      exchangeId,
      origin: 'http://unit.local',
      method,
      pathAndQuery,
      status: 200,
      requestHeaders: reqHdrs,
      rawRequestBody,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody,
      actor: 'org_a_owner',
    })
    return {
      persona: 'org_a_owner',
      fact,
      tpl: decodeTemplate({
        origin: 'http://unit.local',
        method,
        path: pathAndQuery,
        headers: reqHdrs,
        ...(rawRequestBody ? { body: rawRequestBody } : {}),
      }),
    }
  }
  const createStep = mkStep(
    'ex_create',
    'POST',
    `/api/v2/client/${ENV_A}/items`,
    JSON.stringify({ parentId: PARENT_A, mode: 'default', data: { q1: 'hello' } }),
    JSON.stringify({ data: { id: 'itm_new_1' } }),
  )
  const listStep = mkStep(
    'ex_list',
    'GET',
    '/items',
    null,
    JSON.stringify({
      data: [
        { id: 'itm_prior', parentId: PARENT_A, mode: 'default', data: { q1: 'prior' } },
        { id: 'itm_new_1', parentId: PARENT_A, mode: 'default', data: { q1: 'hello' } },
      ],
    }),
  )
  const echoMap = collectSetupReadbackEcho([createStep], [listStep])
  const seeds = seedSlotsOf([createStep], '', '{}', undefined, echoMap)
  assert.deepEqual(seeds.get(createStep), ['body.data.q1'])
  // Negative control: with NO readback echoing "hello", seedSlotsOf returns 0 (existing invariant).
  assert.equal(seedSlotsOf([createStep], '', '{}').size, 0)

  // Live loopback across vulnerable + clean twins.
  for (const twin of ['vulnerable', 'clean_server_error', 'clean_silent_no_delete'] as const) {
    const origin = await startFixture(t, { twin })
    const transport = makeTransport()
    const log = new HostFactLog()

    await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/parents',
    })
    const create = await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'POST',
      path: `/api/v2/client/${ENV_A}/items`,
      body: { parentId: PARENT_A, mode: 'default', data: { q1: 'hello' } },
    })
    const readBefore = await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/items',
    })
    const reset = await recordCall(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'POST',
      path: `/envs/${ENV_B}/containers/${PARENT_A}/summary`,
      headers: actionHeaders(RESET_ACTION),
      body: [{ parentId: PARENT_A, organizationId: 'org_b_202', projectId: 'proj_b_202' }],
    })

    const plan = planTrace({
      sourceLog: log,
      exchangeIds: [create.id, readBefore.id, reset.id],
      terminalExchangeId: reset.id,
      personas: makePersonas(origin),
      transport: noTransport,
      oracle: 'tenancy_canary',
    })
    assert.equal(isFailure(plan), false)
    const tp = plan as TracePlan
    assert.deepEqual([...tp.seedSlots.values()][0], ['body.data.q1'])

    const { settled } = await runReplayAndSettle(
      origin,
      log,
      transport,
      [create.id, readBefore.id, reset.id],
      reset.id,
    )
    if (twin === 'vulnerable') {
      assert.equal(settled.verified, true, `vulnerable rejected: ${JSON.stringify(settled)}`)
    } else {
      assert.equal(settled.verified, false, `${twin} must reject (0 FP)`)
    }
  }
})

// -----------------------------------------------------------------------------------------------
// Test 3 (V7): Omitted terminalExchangeId inverted terminal on pre-existing parent + version segs
// -----------------------------------------------------------------------------------------------
test('3: omitted terminalExchangeId retargets onto destructive action (cited & uncited beforeRead) and excludes version path segments', async t => {
  assert.equal(isEntityRefSlotValue({ location: 'path', path: 'path.1', value: 'v1' }), false)
  assert.equal(isEntityRefSlotValue({ location: 'path', path: 'path.1', value: 'v2' }), false)
  assert.equal(isEntityRefSlotValue({ location: 'path', path: 'path.1', value: 'v1.0' }), false)
  assert.equal(isEntityRefSlotValue({ location: 'path', path: 'path.2', value: '42' }), true)
  assert.equal(isEntityRefSlotValue({ location: 'path', path: 'path.2', value: 'cm9abc123' }), true)

  for (const citeBeforeRead of [true, false]) {
    for (const twin of ['vulnerable', 'clean_server_error', 'clean_silent_no_delete'] as const) {
      const origin = await startFixture(t, { twin })
      const transport = makeTransport()
      const log = new HostFactLog()

      const create = await recordCall(log, transport, {
        origin,
        persona: 'org_a_owner',
        method: 'POST',
        path: `/api/v2/client/${ENV_A}/items`,
        body: { parentId: PARENT_A, data: { q1: 'hello' } },
      })
      const beforeRead = await recordCall(log, transport, {
        origin,
        persona: 'org_a_owner',
        method: 'GET',
        path: `/items?parentId=${PARENT_A}`,
      })
      const reset = await recordCall(log, transport, {
        origin,
        persona: 'org_b_owner',
        method: 'POST',
        path: `/envs/${ENV_B}/containers/${PARENT_A}/summary`,
        headers: actionHeaders(RESET_ACTION),
        body: [{ parentId: PARENT_A, organizationId: 'org_b_202', projectId: 'proj_b_202' }],
      })
      const afterRead = await recordCall(log, transport, {
        origin,
        persona: 'org_a_owner',
        method: 'GET',
        path: `/items?parentId=${PARENT_A}`,
      })

      const cited = citeBeforeRead
        ? [create.id, beforeRead.id, reset.id, afterRead.id]
        : [create.id, reset.id, afterRead.id]
      if (twin !== 'clean_server_error') {
        const plan = planTrace({
          sourceLog: log,
          exchangeIds: cited,
          personas: makePersonas(origin),
          transport: noTransport,
          oracle: 'tenancy_canary',
        })
        assert.equal(isFailure(plan), false, `plan failed: ${JSON.stringify(plan)}`)
        assert.equal((plan as TracePlan).terminal.fact.exchangeId, reset.id)
      }

      const { settled } = await runReplayAndSettle(origin, log, transport, cited)
      if (twin === 'vulnerable') {
        assert.equal(settled.verified, true, `vulnerable rejected: ${JSON.stringify(settled)}`)
      } else {
        assert.equal(settled.verified, false, `${twin} must reject (0 FP)`)
      }
    }
  }
})

// -----------------------------------------------------------------------------------------------
// Test 4 (V4d / V5): Unanchored cited GET /parents or GET /me yields to anchored logged GET /items
// -----------------------------------------------------------------------------------------------
test('4: unanchored cited GET /parents and GET /me yield to anchored logged GET /items and prepend parent prelude', async t => {
  for (const twin of ['vulnerable', 'clean_server_error', 'clean_silent_no_delete'] as const) {
    const origin = await startFixture(t, { twin })
    const transport = makeTransport()
    const log = new HostFactLog()

    const me = await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/me',
    })
    const parents = await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/parents',
    })
    const create = await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'POST',
      path: `/api/v2/client/${ENV_A}/items`,
      body: { parentId: PARENT_A, data: { q1: 'hello' } },
    })
    // Uncited in sourceLog: anchored child listing.
    const items = await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/items',
    })
    const reset = await recordCall(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'POST',
      path: `/envs/${ENV_B}/containers/${PARENT_A}/summary`,
      headers: actionHeaders(RESET_ACTION),
      body: [{ parentId: PARENT_A, organizationId: 'org_b_202', projectId: 'proj_b_202' }],
    })

    const cited = [me.id, parents.id, create.id, reset.id]
    const plan = planTrace({
      sourceLog: log,
      exchangeIds: cited,
      terminalExchangeId: reset.id,
      personas: makePersonas(origin),
      transport: noTransport,
      oracle: 'tenancy_canary',
    })
    assert.equal(isFailure(plan), false, `plan failed: ${JSON.stringify(plan)}`)
    const tp = plan as TracePlan
    assert.equal(tp.readback?.fact.exchangeId, items.id)
    assert.equal(
      tp.prelude.some(s => s.fact.exchangeId === parents.id),
      true,
      'prelude must include GET /parents for victim parent ownership',
    )

    const { settled } = await runReplayAndSettle(origin, log, transport, cited, reset.id)
    if (twin === 'vulnerable') {
      assert.equal(settled.verified, true, `vulnerable rejected: ${JSON.stringify(settled)}`)
    } else {
      assert.equal(settled.verified, false, `${twin} must reject (0 FP)`)
    }
  }
})

// -----------------------------------------------------------------------------------------------
// Test 5: Write-only REST PUT with 405 same-path GET (auth-protected confirms; public PUT rejects)
// -----------------------------------------------------------------------------------------------
test('5: write-only REST PUT avoids synthetic 405 GET by selecting logged management readback (confirms auth-protected; rejects public)', async t => {
  for (const publicPut of [false, true]) {
    const origin = await startFixture(t, { twin: 'vulnerable', publicPut })
    const transport = makeTransport()
    const log = new HostFactLog()

    const create = await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'POST',
      path: `/api/v1/client/${ENV_A}/items`,
      body: { parentId: PARENT_A, data: { q1: 'victim private answer' } },
    })
    const itemId = (JSON.parse(create.bodyText) as { data: { id: string } }).data.id
    // Same-path GET returns 405; management list returns 200 with itemId and data.
    const samePath405 = await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: `/api/v1/client/${ENV_A}/items/${itemId}`,
    })
    assert.equal(samePath405.status, 405)
    const mgmtRead = await recordCall(log, transport, {
      origin,
      persona: 'org_a_owner',
      method: 'GET',
      path: '/api/v1/management/items',
    })
    const put = await recordCall(log, transport, {
      origin,
      persona: 'org_b_owner',
      method: 'PUT',
      path: `/api/v1/client/${ENV_A}/items/${itemId}`,
      body: { data: { q1: 'outsider updated text' } },
    })

    const cited = [create.id, samePath405.id, put.id]
    const plan = planTrace({
      sourceLog: log,
      exchangeIds: cited,
      terminalExchangeId: put.id,
      personas: makePersonas(origin),
      transport: noTransport,
      oracle: 'tenancy_canary',
    })
    assert.equal(isFailure(plan), false, `plan failed: ${JSON.stringify(plan)}`)
    assert.equal((plan as TracePlan).readback?.fact.exchangeId, mgmtRead.id)

    const { settled } = await runReplayAndSettle(origin, log, transport, cited, put.id)
    if (!publicPut) {
      assert.equal(
        settled.verified,
        true,
        `auth-protected PUT rejected: ${JSON.stringify(settled)}`,
      )
      assert.equal(settled.oracleId, 'tenancy_canary')
    } else {
      assert.equal(settled.verified, false, 'public PUT must reject (0 FP)')
      assert.equal(settled.rejectedBy, 'kernel:tenancy_canary')
      assert.equal(settled.failureCode, 'public_route_or_anon_canary_leak')
    }
  }
})

// -----------------------------------------------------------------------------------------------
// Test 6: RunEntityFactory collection-readback attestation for non-echoing creates
// -----------------------------------------------------------------------------------------------
test('6: RunEntityFactory learns idSlot=null collection readback for non-echoing create and fails closed on clean/failing listing', async () => {
  const origin = 'http://factory-collection.test'
  const envId = 'cm9enva100001'
  const makeCase = (listingMode: 'ok' | 'omit_id' | 'http_500') => {
    const store: Array<{ readonly id: string; readonly q1: string }> = []
    let seq = 0
    const transport = async (req: WorldSetupRequest): Promise<WorldSetupResponse> => {
      seq += 1
      if (req.method === 'POST' && req.path === `/client/${envId}/items`) {
        const b = JSON.parse(req.body ?? '{}') as { data?: { q1?: string } }
        const id = `cm9fac10000${seq}`
        store.push({ id, q1: String(b.data?.q1 ?? '') })
        return {
          status: 200,
          exchangeId: `fx_${seq}`,
          headers: { 'content-type': 'application/json' },
          bodyText: JSON.stringify({ data: { id } }),
        }
      }
      if (req.method === 'GET' && req.path === '/management/items') {
        if (listingMode === 'http_500') {
          return {
            status: 500,
            exchangeId: `fx_${seq}`,
            headers: { 'content-type': 'application/json' },
            bodyText: JSON.stringify({ error: 'failed' }),
          }
        }
        const rows = store.map(r =>
          listingMode === 'omit_id'
            ? { id: 'unrelated_id_99', data: { q1: r.q1 } }
            : { id: r.id, data: { q1: r.q1 } },
        )
        return {
          status: 200,
          exchangeId: `fx_${seq}`,
          headers: { 'content-type': 'application/json' },
          bodyText: JSON.stringify({ data: rows }),
        }
      }
      return { status: 404, exchangeId: `fx_${seq}`, headers: {}, bodyText: '{}' }
    }
    const vault = new CapturedWireVault()
    vault.record({
      origin,
      method: 'POST',
      path: `/client/${envId}/items`,
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ parentId: PARENT_A, data: { q1: 'initial answer' } }),
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ data: { id: 'cm9obs100001' } }),
      personaLabel: 'org_a_owner',
    })
    vault.record({
      origin,
      method: 'GET',
      path: '/management/items',
      requestHeaders: {},
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({
        data: [{ id: 'cm9obs100001', data: { q1: 'initial answer' } }],
      }),
      personaLabel: 'org_a_owner',
    })
    const ledger = new PersonaObjectLedger()
    const factory = getRunCanaryRegistry(`run-coll-${listingMode}-${Date.now()}`).createFactory({
      ledger,
      transport,
      allowedOrigins: [origin],
    })
    const learned = factory.learnFromVault(vault)
    return { factory, learned }
  }

  const okCase = makeCase('ok')
  assert.equal(okCase.learned, 1)
  const recipe = okCase.factory.recipeFor('client') as
    | { readonly readbackWire?: { readonly idSlot: string | null; readonly path: string } }
    | undefined
  assert.ok(recipe?.readbackWire, 'expected learned collection readbackWire')
  assert.equal(recipe.readbackWire.idSlot, null)
  assert.equal(recipe.readbackWire.path, '/management/items')

  const minted = await okCase.factory.mintAndBind('org_a_owner', 'client', 'victim_seed', 'plan-1')
  assert.equal(minted.ok, true, `mintAndBind failed: ${JSON.stringify(minted)}`)
  assert.ok(minted.handle.readbackExchangeId)

  for (const mode of ['omit_id', 'http_500'] as const) {
    const bad = makeCase(mode)
    const failed = await bad.factory.mintAndBind(
      'org_a_owner',
      'client',
      'victim_seed',
      `p-${mode}`,
    )
    assert.equal(failed.ok, false)
    assert.equal(failed.reasonCode, 'canary_unattested')
  }
})

// -----------------------------------------------------------------------------------------------
// Test 7: Page-agnostic Server Action witness match + parent-scoped > unscoped > Flight ranking
// -----------------------------------------------------------------------------------------------
test('7: page-agnostic Server Action RBAC witness matches across page URLs and parent-scoped readback outranks unscoped and Flight', async t => {
  const origin = await startFixture(t, { twin: 'vulnerable' })
  const transport = makeTransport()
  const log = new HostFactLog()

  // Same-tenant privileged witness on page-1 vs low-priv member terminal on page-2 (same Next-Action opId).
  const privCall = await recordCall(log, transport, {
    origin,
    persona: 'org_b_owner',
    method: 'POST',
    path: `/envs/${ENV_B}/page-one`,
    headers: actionHeaders(RESET_ACTION),
    body: [{ parentId: PARENT_B, organizationId: 'org_b_202', projectId: 'proj_b_202' }],
  })
  const memberCall = await recordCall(log, transport, {
    origin,
    persona: 'org_b_member',
    method: 'POST',
    path: `/envs/${ENV_B}/page-two`,
    headers: actionHeaders(RESET_ACTION),
    body: [{ parentId: PARENT_B, organizationId: 'org_b_202', projectId: 'proj_b_202' }],
  })
  const rbacPlan = planTrace({
    sourceLog: log,
    exchangeIds: [privCall.id, memberCall.id],
    terminalExchangeId: memberCall.id,
    personas: makePersonas(origin),
    transport: noTransport,
    oracle: 'intra_tenant_rbac_bfla',
  })
  assert.equal(isFailure(rbacPlan), false, `rbacPlan failed: ${JSON.stringify(rbacPlan)}`)
  assert.equal((rbacPlan as TracePlan).privilegedPersona, 'org_b_owner')

  // Readback ranking: parent-scoped REST > unscoped REST > Flight read action.
  const rankLog = new HostFactLog()
  const create = await recordCall(rankLog, transport, {
    origin,
    persona: 'org_a_owner',
    method: 'POST',
    path: `/api/v2/client/${ENV_A}/items`,
    body: { parentId: PARENT_A, data: { q1: 'rankable text' } },
  })
  const flightRead = await recordCall(rankLog, transport, {
    origin,
    persona: 'org_a_owner',
    method: 'POST',
    path: `/envs/${ENV_A}/containers/${PARENT_A}/summary`,
    headers: actionHeaders(READ_ACTION),
    body: [{ parentId: PARENT_A }],
  })
  const unscopedRest = await recordCall(rankLog, transport, {
    origin,
    persona: 'org_a_owner',
    method: 'GET',
    path: '/items',
  })
  const scopedRest = await recordCall(rankLog, transport, {
    origin,
    persona: 'org_a_owner',
    method: 'GET',
    path: `/items?parentId=${PARENT_A}`,
  })
  const reset = await recordCall(rankLog, transport, {
    origin,
    persona: 'org_b_owner',
    method: 'POST',
    path: `/envs/${ENV_B}/containers/${PARENT_A}/summary`,
    headers: actionHeaders(RESET_ACTION),
    body: [{ parentId: PARENT_A, organizationId: 'org_b_202', projectId: 'proj_b_202' }],
  })
  const rankPlan = planTrace({
    sourceLog: rankLog,
    exchangeIds: [create.id, flightRead.id, unscopedRest.id, scopedRest.id, reset.id],
    terminalExchangeId: reset.id,
    personas: makePersonas(origin),
    transport: noTransport,
    oracle: 'tenancy_canary',
  })
  assert.equal(isFailure(rankPlan), false)
  assert.equal((rankPlan as TracePlan).readback?.fact.exchangeId, scopedRest.id)

  // Unscoped REST outranks Flight readback when scoped REST is absent.
  const noScopedPlan = planTrace({
    sourceLog: rankLog,
    exchangeIds: [create.id, flightRead.id, unscopedRest.id, reset.id],
    terminalExchangeId: reset.id,
    personas: makePersonas(origin),
    transport: noTransport,
    oracle: 'tenancy_canary',
  })
  assert.equal(isFailure(noScopedPlan), false)
  // Still picks scopedRest from sourceLog because scoped REST strictly outranks unscoped REST;
  // when neither scoped nor unscoped exists in sourceLog, Flight readback is picked.
  const flightOnlyLog = new HostFactLog()
  const c2 = await recordCall(flightOnlyLog, transport, {
    origin,
    persona: 'org_a_owner',
    method: 'POST',
    path: `/api/v2/client/${ENV_A}/items`,
    body: { parentId: PARENT_A, data: { q1: 'flight only text' } },
  })
  const f2 = await recordCall(flightOnlyLog, transport, {
    origin,
    persona: 'org_a_owner',
    method: 'POST',
    path: `/envs/${ENV_A}/containers/${PARENT_A}/summary`,
    headers: actionHeaders(READ_ACTION),
    body: [{ parentId: PARENT_A }],
  })
  const r2 = await recordCall(flightOnlyLog, transport, {
    origin,
    persona: 'org_b_owner',
    method: 'POST',
    path: `/envs/${ENV_B}/containers/${PARENT_A}/summary`,
    headers: actionHeaders(RESET_ACTION),
    body: [{ parentId: PARENT_A, organizationId: 'org_b_202', projectId: 'proj_b_202' }],
  })
  const flightPlan = planTrace({
    sourceLog: flightOnlyLog,
    exchangeIds: [c2.id, f2.id, r2.id],
    terminalExchangeId: r2.id,
    personas: makePersonas(origin),
    transport: noTransport,
    oracle: 'tenancy_canary',
  })
  assert.equal(isFailure(flightPlan), false)
  assert.equal((flightPlan as TracePlan).readback?.fact.exchangeId, f2.id)

  // Same-operationKey inheritance: second non-echoing create with no subsequent readback inherits
  // body.data.q1 from an earlier same-operationKey create + readback (with sibling default guard).
  const inheritOrigin = await startFixture(t, { twin: 'vulnerable' })
  const inheritLog = new HostFactLog()
  await recordCall(inheritLog, transport, {
    origin: inheritOrigin,
    persona: 'org_a_owner',
    method: 'GET',
    path: '/parents',
  })
  await recordCall(inheritLog, transport, {
    origin: inheritOrigin,
    persona: 'org_a_owner',
    method: 'POST',
    path: `/api/v2/client/${ENV_A}/items`,
    body: { parentId: PARENT_A, mode: 'default', data: { q1: 'first' } },
  })
  const priorRead = await recordCall(inheritLog, transport, {
    origin: inheritOrigin,
    persona: 'org_a_owner',
    method: 'GET',
    path: '/items',
  })
  const secondCreate = await recordCall(inheritLog, transport, {
    origin: inheritOrigin,
    persona: 'org_a_owner',
    method: 'POST',
    path: `/api/v2/client/${ENV_A}/items`,
    body: { parentId: PARENT_A, mode: 'default', data: { q1: 'second' } },
  })
  const resetAfterSecond = await recordCall(inheritLog, transport, {
    origin: inheritOrigin,
    persona: 'org_b_owner',
    method: 'POST',
    path: `/envs/${ENV_B}/containers/${PARENT_A}/summary`,
    headers: actionHeaders(RESET_ACTION),
    body: [{ parentId: PARENT_A, organizationId: 'org_b_202', projectId: 'proj_b_202' }],
  })
  const inheritPlan = planTrace({
    sourceLog: inheritLog,
    exchangeIds: [secondCreate.id, resetAfterSecond.id],
    terminalExchangeId: resetAfterSecond.id,
    personas: makePersonas(inheritOrigin),
    transport: noTransport,
    oracle: 'tenancy_canary',
  })
  assert.equal(isFailure(inheritPlan), false, `inheritPlan failed: ${JSON.stringify(inheritPlan)}`)
  const itp = inheritPlan as TracePlan
  assert.deepEqual([...itp.seedSlots.values()][0], ['body.data.q1'])
  assert.equal(itp.readback?.fact.exchangeId, priorRead.id)
})

test('8: response walks past the leaf-count / depth budget report truncation telemetry instead of silently dropping', () => {
  const log = new HostFactLog()
  const json = { 'content-type': 'application/json' }
  const mk = (exchangeId: string, actor: string, method: string, path: string, body: string) => {
    const reqBody = method === 'GET' ? null : '{"name":"widget-alpha"}'
    const fact = log.recordExchange({
      exchangeId,
      origin: 'http://unit.local',
      method,
      pathAndQuery: path,
      status: 200,
      requestHeaders: reqBody ? json : {},
      rawRequestBody: reqBody,
      responseHeaders: json,
      rawResponseBody: body,
      actor,
    })
    const tpl = decodeTemplate({
      origin: 'http://unit.local',
      method,
      path,
      headers: reqBody ? json : {},
      ...(reqBody ? { body: reqBody } : {}),
    })
    return { persona: actor, fact, tpl } satisfies TraceStep
  }
  const wide = (id: string) =>
    JSON.stringify({
      data: Array.from({ length: WITNESS_RESPONSE_MAX_JSON_LEAVES + 1 }, (_, i) => ({
        id: `${id}_${i}`,
      })),
    })
  let deep: unknown = { id: PARENT_B }
  for (let d = 0; d <= VERIFY_PAYLOAD_MAX_LEAF_DEPTH; d += 1) deep = { child: deep }
  const clips: Array<[LeafTruncationStage, string]> = []
  const onTruncated = (stage: LeafTruncationStage, exchangeId: string) =>
    clips.push([stage, exchangeId])

  const create = mk('ex_create', 'org_b_owner', 'POST', '/api/items', '{"id":"itm_v1"}')
  const wideCreate = mk('ex_wide_create', 'org_b_owner', 'POST', '/api/items', wide('itm'))
  const wideList = mk('ex_wide_list', 'org_b_owner', 'GET', '/api/items', wide('itm_v1'))
  const deepRead = mk(
    'ex_deep_read',
    'org_b_owner',
    'GET',
    `/api/parents/${PARENT_B}`,
    JSON.stringify(deep),
  )
  assert.deepEqual(mintedEntityIdsOf(create, onTruncated), ['itm_v1'])
  assert.deepEqual(clips, [], 'within-budget walks report nothing')
  assert.deepEqual(mintedEntityIdsOf(wideCreate, onTruncated), [])
  assert.equal(collectSetupReadbackEcho([create], [wideList], undefined, onTruncated).size, 0)
  const parentRead = findVictimParentOwnershipRead({
    parentIds: [PARENT_B],
    victimPersona: 'org_b_owner',
    origin: 'http://unit.local',
    readback: null,
    prelude: [],
    candidateReads: [deepRead],
    onTruncated,
  })
  assert.equal(parentRead, null, 'fail closed: a depth-clipped body never proves parent ownership')
  assert.deepEqual(clips, [
    ['minted_entity_ids', 'ex_wide_create'],
    ['readback_echo', 'ex_wide_list'],
    ['response_own_id', 'ex_deep_read'],
  ])

  // planTrace wiring: the per-plan sink emits one deduped secret-free counter per (stage, exchange).
  const counters: string[] = []
  const emitTelemetryCounter = (e: { readonly counter: string; readonly oracleId: string }) =>
    counters.push(`${e.counter}|${e.oracleId}`)
  const sink = witnessLeafTruncationSink({}, emitTelemetryCounter, 'cross_tenant_idor')
  sink('readback_echo', 'ex_wide_list')
  sink('readback_echo', 'ex_wide_list')
  assert.deepEqual(counters, [
    'verify.witness_replay.response_leaf_truncated.readback_echo|cross_tenant_idor',
  ])
  counters.length = 0
  mk('ex_terminal', 'org_a_owner', 'DELETE', '/api/items/itm_v1', '{"ok":true}')
  planTrace({
    sourceLog: log,
    exchangeIds: ['ex_create', 'ex_wide_list', 'ex_terminal'],
    terminalExchangeId: 'ex_terminal',
    personas: makePersonas('http://unit.local'),
    transport: noTransport,
    emitTelemetryCounter,
  })
  assert.deepEqual(counters, [
    'verify.witness_replay.response_leaf_truncated.readback_echo|witness_replay',
  ])
  // Back-resolve minted-id walk and readback response-value walk report their own clipped stages.
  // (Read via an accessor: earlier assert.deepEqual calls narrowed `clips`.)
  const clipped = (): ReadonlyArray<[LeafTruncationStage, string]> => clips
  clips.length = 0
  const terminalStep = mk(
    'ex_term_unit',
    'org_a_owner',
    'DELETE',
    '/api/items/itm_v1',
    '{"ok":true}',
  )
  resolveVictimBackSetup({
    personas: makePersonas('http://unit.local'),
    steps: [terminalStep],
    terminal: terminalStep,
    earlierWrites: [wideCreate],
    uncitedOk: () => [],
    attackerOwned: () => new Set(),
    tenantHeadersByTenant: new Map(),
    onTruncated,
  })
  assert.deepEqual(
    clipped().filter(([stage]) => stage === 'back_resolve_minted'),
    [['back_resolve_minted', 'ex_wide_create']],
  )
  clips.length = 0
  selectWitnessReadback({
    steps: [wideList],
    terminal: terminalStep,
    setup: [wideCreate],
    victimPersona: 'org_b_owner',
    sameTenantAsTerminal: false,
    seedValues: [],
    boundValues: [],
    sharedParentIds: [],
    loggedAll: () => [],
    onTruncated,
  })
  assert.ok(
    clipped().some(([stage, ex]) => stage === 'readback_values' && ex === 'ex_wide_create'),
    `readback_values clip missing: ${JSON.stringify(clips)}`,
  )
})

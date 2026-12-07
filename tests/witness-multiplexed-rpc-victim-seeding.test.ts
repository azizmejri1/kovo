/**
 * Multiplexed-RPC victim seeding (defensive control-vs-variant setup): the run `RunEntityFactory` learns benign canary
 * create recipes from a bidirectional, Phase-0-pinned Plane-1 vault holding BOTH reads and writes, and mints fresh victim
 * entities over Next.js Server Actions (Flight), tRPC `?batch=1` and GraphQL. Hermetic in-memory loopback apps.
 *
 *   - Next-Action: replays `Accept: text/x-component` (a JSON `Accept` gets a non-Flight page), decodes `T<hexlen>,` text
 *     rows, and a read-only lookup action never poisons the kind's create slot.
 *   - tRPC `?batch=1`: an integer PK `1` is minted (never "carried" by `batch=1`), the self `id` outranks a `version`
 *     counter, and a by-id `?input=` readback learned from a READ frame attests a non-echoing create.
 *   - GraphQL: a create mutation + query readback learned from the full vault.
 *   - Vault: Phase-0 frames survive probe churn (`vault.phase0_evictions` = 0); `getById` resolves host exchange ids.
 *   - Witness seeding: intra-tenant / anon terminals resolve a highest-privilege same-tenant victim; tRPC GET `?input=`
 *     targets the query slot; junk kind hints are dropped.
 *   - Clean twins (0 FP): a readback that never echoes the canary, and a vault with only read actions, never attest.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import type { WorldSetupRequest, WorldSetupResponse } from '../src/server/engine/engine-types.ts'
import {
  ENTITY_FACTORY_MAX_LEAF_WALK_DEPTH,
  ENTITY_FACTORY_PARSE_BUDGETS,
} from '../src/server/core/budgets/run-safety-budgets-entity-factory.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { jsonLeaves } from '../src/server/engine/entity-factory-recipes.ts'
import {
  parseBodyTruncationCount,
  parseJsonOrFlightBody,
} from '../src/server/engine/entity-factory-polyglot.ts'
import {
  entityKindFromActionExport,
  entityKindsFromOpId,
  inferEntityKindFromPath,
  PersonaObjectLedger,
} from '../src/server/engine/persona-object-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeTemplate } from '../src/server/protocol/request-compiler.ts'
import { resolveFactorySeed } from '../src/server/verify/compiler/trace-witness-factory-seed.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { staticCreateRecipesFromSurface } from '../src/server/orchestration/run-session-static-recipes.ts'

const ORIGIN = 'http://multiplexed.test'
const OWNER_A = 'org_a_owner'
const ACTION_CREATE = 'c'.repeat(40)
const ACTION_LOOKUP = 'd'.repeat(40)
const FLIGHT_HEAD = '0:{"a":"$@1","f":"","b":"dev"}'
const JSON_CT = Object.freeze({ 'content-type': 'application/json' })
const FLIGHT_CT = Object.freeze({ 'content-type': 'text/x-component' })

let runSeq = 0
const runId = (): string => `run-multiplexed-${(runSeq += 1)}`

/** Flight body whose row 1 references a length-prefixed `T` text row (multi-line, so a per-line row check fails). */
function flightWithText(row: Record<string, unknown>, text: string): string {
  const len = Buffer.byteLength(text).toString(16)
  return `${FLIGHT_HEAD}\n2:T${len},${text}1:${JSON.stringify({ ...row, body: '$2' })}\n`
}

interface App {
  readonly sent: WorldSetupRequest[]
  readonly transport: (req: WorldSetupRequest) => Promise<WorldSetupResponse>
}

/** In-memory multiplexed app: Next-Action notes, tRPC posts (integer PK) and GraphQL widgets. */
function makeApp(opts: { readonly readbackStripsText?: boolean } = {}): App {
  const rows = new Map<string, { text: string; owner: string }>()
  const sent: WorldSetupRequest[] = []
  let seq = 0
  let nextPk = 41
  const reply = (status: number, headers: Record<string, string>, bodyText: string) => ({
    status,
    exchangeId: `ex_app_${(seq += 1)}`,
    headers,
    bodyText,
  })
  const transport = async (req: WorldSetupRequest): Promise<WorldSetupResponse> => {
    sent.push(req)
    const accept = req.headers?.accept ?? ''
    const action = req.headers?.['next-action']
    if (action === ACTION_CREATE) {
      if (!accept.includes('text/x-component'))
        return reply(200, { 'content-type': 'text/html' }, '<html></html>')
      const [arg] = JSON.parse(req.body ?? '[]') as [{ title: string }]
      const id = `6f1c2a9e-0d4b-4c1e-9a77-${String((seq += 1)).padStart(12, '0')}`
      rows.set(id, { text: arg.title, owner: req.principalId })
      return reply(
        200,
        { ...FLIGHT_CT },
        flightWithText({ id, title: arg.title }, 'line one\nline two'),
      )
    }
    const url = new URL(req.path, ORIGIN)
    if (url.pathname === '/api/trpc/post.create' && req.method === 'POST') {
      const input = JSON.parse(req.body ?? '{}') as { '0': { json: { title: string } } }
      const id = (nextPk += 1)
      rows.set(String(id), { text: input['0'].json.title, owner: req.principalId })
      return reply(
        200,
        { ...JSON_CT },
        JSON.stringify([{ result: { data: { json: { version: 1, id } } } }]),
      )
    }
    if (url.pathname === '/api/trpc/post.byId' && req.method === 'GET') {
      const input = JSON.parse(url.searchParams.get('input') ?? '{}') as {
        '0': { json: { id: number } }
      }
      const row = rows.get(String(input['0'].json.id))
      const title = row ? (opts.readbackStripsText ? 'redacted-view' : row.text) : null
      const data = row ? { id: input['0'].json.id, title } : null
      return reply(200, { ...JSON_CT }, JSON.stringify([{ result: { data: { json: data } } }]))
    }
    if (url.pathname === '/graphql') {
      const env = JSON.parse(req.body ?? '{}') as {
        query: string
        variables?: Record<string, unknown>
      }
      if (env.query.includes('createWidget(')) {
        const id = `wdg_${String((seq += 1)).padStart(8, '0')}`
        rows.set(id, {
          text: String((env.variables?.data as { label: string }).label),
          owner: req.principalId,
        })
        return reply(200, { ...JSON_CT }, JSON.stringify({ data: { createWidget: { id } } }))
      }
      if (env.query.includes('widget(')) {
        const row = rows.get(String(env.variables?.id))
        return reply(
          200,
          { ...JSON_CT },
          JSON.stringify({
            data: { widget: row ? { id: env.variables?.id, label: row.text } : null },
          }),
        )
      }
    }
    return reply(404, { ...JSON_CT }, '{}')
  }
  return { sent, transport }
}

function factoryFor(app: App, vault: CapturedWireVault, actionExports?: Map<string, string>) {
  const ledger = new PersonaObjectLedger({
    principals: [{ id: OWNER_A, tenantId: 'org-a', role: 'owner' }],
  })
  const factory = getRunCanaryRegistry(runId()).createFactory({
    ledger,
    transport: app.transport,
    allowedOrigins: [ORIGIN],
    ...(actionExports ? { actionExports } : {}),
  })
  factory.learnFromVault(vault)
  return factory
}

function recordNextActionFrames(vault: CapturedWireVault): void {
  // Read-only lookup action first: an id arg only, a Flight LIST result (must never become the note create recipe).
  vault.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/notes',
    requestHeaders: {
      'content-type': 'text/plain;charset=UTF-8',
      'next-action': ACTION_LOOKUP,
      accept: 'text/x-component',
    },
    requestBody: JSON.stringify(['6f1c2a9e-0d4b-4c1e-9a77-aaaaaaaaaaaa']),
    responseStatus: 200,
    responseHeaders: { ...FLIGHT_CT },
    responseBody: `${FLIGHT_HEAD}\n1:${JSON.stringify([{ id: '6f1c2a9e-0d4b-4c1e-9a77-bbbbbbbbbbbb', title: 'Quarterly plan' }])}\n`,
    personaLabel: OWNER_A,
  })
  vault.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/notes',
    requestHeaders: {
      'content-type': 'text/plain;charset=UTF-8',
      'next-action': ACTION_CREATE,
      accept: 'text/x-component',
    },
    requestBody: JSON.stringify([{ title: 'Team offsite agenda' }]),
    responseStatus: 200,
    responseHeaders: { ...FLIGHT_CT },
    responseBody: flightWithText(
      { id: '6f1c2a9e-0d4b-4c1e-9a77-cccccccccccc', title: 'Team offsite agenda' },
      'line one\nline two',
    ),
    personaLabel: OWNER_A,
  })
}

test('Next-Action Flight create replays Accept: text/x-component, decodes T-chunk rows, read action never poisons', async () => {
  const vault = new CapturedWireVault()
  recordNextActionFrames(vault)
  const exports = new Map([
    [ACTION_CREATE, 'createNoteAction'],
    [ACTION_LOOKUP, 'findNotesAction'],
  ])
  const app = makeApp()
  const factory = factoryFor(app, vault, exports)
  const recipes = factory.recipesFor('note')
  assert.equal(recipes.length, 1, 'only the create action is a note recipe')
  assert.equal(recipes[0]!.path, '/notes')
  const out = await factory.mintAndBind(OWNER_A, 'note', 'victim_seed', 'plan-flight')
  assert.equal(out.ok, true, JSON.stringify(out))
  const createSend = app.sent.find(r => r.headers?.['next-action'] === ACTION_CREATE)!
  assert.equal(createSend.headers?.accept, 'text/x-component')
  assert.ok(
    !app.sent.some(r => r.headers?.['next-action'] === ACTION_LOOKUP),
    'lookup action never sent as a create',
  )
})

test('tRPC ?batch=1 integer PK: minted id outranks version, by-id readback learned from the read frame', async () => {
  const vault = new CapturedWireVault()
  vault.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/api/trpc/post.create?batch=1',
    requestHeaders: { ...JSON_CT },
    requestBody: JSON.stringify({ '0': { json: { title: 'Release checklist' } } }),
    responseStatus: 200,
    responseHeaders: { ...JSON_CT },
    responseBody: JSON.stringify([{ result: { data: { json: { version: 1, id: 1 } } } }]),
    personaLabel: OWNER_A,
  })
  vault.record({
    origin: ORIGIN,
    method: 'GET',
    path: `/api/trpc/post.byId?batch=1&input=${encodeURIComponent(JSON.stringify({ '0': { json: { id: 7 } } }))}`,
    responseStatus: 200,
    responseHeaders: { ...JSON_CT },
    responseBody: JSON.stringify([{ result: { data: { json: { id: 7, title: 'Older post' } } } }]),
    personaLabel: OWNER_A,
  })
  assert.deepEqual(entityKindsFromOpId('trpc:batch:post.create'), ['post'])
  assert.equal(inferEntityKindFromPath('/api/trpc/post.create', 'trpc:batch:post.create'), 'post')
  const app = makeApp()
  const factory = factoryFor(app, vault)
  const out = await factory.mintAndBind(OWNER_A, 'post', 'victim_seed', 'plan-trpc')
  assert.equal(out.ok, true, JSON.stringify(out))
  if (out.ok) {
    assert.equal(out.handle.entityId, '42', 'self id, never the version counter')
    assert.ok(out.handle.readbackExchangeId, 'attested through the learned by-id readback')
  }
  // Clean twin (0 FP): the readback never echoes the canary -> the create is never attested.
  const twin = makeApp({ readbackStripsText: true })
  const twinOut = await factoryFor(twin, vault).mintAndBind(
    OWNER_A,
    'post',
    'victim_seed',
    'plan-trpc-twin',
  )
  assert.equal(twinOut.ok, false)
})

test('GraphQL create + query readback learned from a full read+write vault', async () => {
  const vault = new CapturedWireVault()
  vault.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    requestHeaders: { ...JSON_CT },
    requestBody: JSON.stringify({
      query: 'mutation CreateWidget($data: WidgetInput!) { createWidget(data: $data) { id } }',
      variables: { data: { label: 'Lobby display' } },
    }),
    responseStatus: 200,
    responseHeaders: { ...JSON_CT },
    responseBody: JSON.stringify({ data: { createWidget: { id: 'wdg_00000001' } } }),
    personaLabel: OWNER_A,
  })
  vault.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    requestHeaders: { ...JSON_CT },
    requestBody: JSON.stringify({
      query: 'query W($id: ID!) { widget(id: $id) { id label } }',
      variables: { id: 'wdg_00000001' },
    }),
    responseStatus: 200,
    responseHeaders: { ...JSON_CT },
    responseBody: JSON.stringify({
      data: { widget: { id: 'wdg_00000001', label: 'Lobby display' } },
    }),
    personaLabel: OWNER_A,
  })
  const app = makeApp()
  const out = await factoryFor(app, vault).mintAndBind(OWNER_A, 'widget', 'victim_seed', 'plan-gql')
  assert.equal(out.ok, true, JSON.stringify(out))
  assert.ok(
    app.sent.some(r => (r.body ?? '').includes('widget(')),
    'readback query replayed',
  )
})

test('clean twin: a vault holding only read actions yields no recipe (0 FP, zero setup sends)', async () => {
  const vault = new CapturedWireVault()
  vault.record({
    origin: ORIGIN,
    method: 'POST',
    path: '/notes',
    requestHeaders: { 'content-type': 'text/plain;charset=UTF-8', 'next-action': ACTION_LOOKUP },
    requestBody: JSON.stringify(['6f1c2a9e-0d4b-4c1e-9a77-aaaaaaaaaaaa']),
    responseStatus: 200,
    responseHeaders: { ...FLIGHT_CT },
    responseBody: `${FLIGHT_HEAD}\n1:${JSON.stringify([{ id: '6f1c2a9e-0d4b-4c1e-9a77-dddddddddddd' }])}\n`,
    personaLabel: OWNER_A,
  })
  const app = makeApp()
  const out = await factoryFor(app, vault).mintAndBind(OWNER_A, 'note', 'victim_seed', 'plan-none')
  assert.equal(out.ok, false)
  assert.equal(app.sent.length, 0)
  assert.equal(entityKindFromActionExport('createNoteAction'), 'note')
})

test('Phase-0 frames stay pinned under probe churn; getById resolves host exchange ids', () => {
  const vault = new CapturedWireVault()
  const phase0 = vault.record({
    origin: ORIGIN,
    method: 'GET',
    path: '/api/items?page=0',
    responseStatus: 200,
    responseHeaders: { ...JSON_CT },
    responseBody: JSON.stringify({ items: [{ id: 'itm_0001' }] }),
    personaLabel: OWNER_A,
    hostExchangeId: 'ex_phase0_1',
  })!
  vault.sealPhase0()
  const big = 'x'.repeat(60 * 1024)
  for (let i = 0; i < 400; i += 1)
    vault.record({
      origin: ORIGIN,
      method: 'GET',
      path: `/api/probe?page=${i}`,
      responseStatus: 200,
      responseHeaders: { 'content-type': 'text/plain' },
      responseBody: big,
      personaLabel: OWNER_A,
      hostExchangeId: `ex_live_${i}`,
    })
  const c = vault.snapshotCounters()
  assert.ok(c['autorize.vault.frames_evicted'] > 0, 'Tier-1 churn evicted')
  assert.equal(c['vault.phase0_evictions'], 0)
  assert.equal(vault.getById('ex_phase0_1')?.captureId, phase0.captureId)
  assert.equal(vault.getById(phase0.captureId)?.captureId, phase0.captureId)
  assert.equal(vault.getById('ex_live_399')?.hostExchangeId, 'ex_live_399')
})

// ---- witness seeding plan (pure) --------------------------------------------------------------------------------------

const persona = (handle: string, tenantRef: string | null, privilege: string): ResolvedPersona =>
  ({
    id: `p_${handle}`,
    handle,
    roleLabel: `${handle} (${privilege})`,
    tenantRef,
    privilege,
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: `tok-${handle}-0000`,
    canaryMarkers: [],
  }) as ResolvedPersona

function terminalStep(
  personaHandle: string,
  method: string,
  path: string,
  body?: string,
): TraceStep {
  const log = new HostFactLog()
  const headers: Record<string, string> = body ? { ...JSON_CT } : {}
  const fact = log.recordExchange({
    exchangeId: 'ex_terminal',
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    status: 200,
    requestHeaders: headers,
    rawRequestBody: body ?? null,
    responseHeaders: { ...JSON_CT },
    rawResponseBody: '{}',
    actor: personaHandle,
  })
  return {
    fact,
    persona: personaHandle,
    tpl: decodeTemplate({ origin: ORIGIN, method, path, headers, ...(body ? { body } : {}) }),
  }
}

test('intra-tenant / anon terminals factory-seed a highest-privilege same-tenant victim on the tRPC query slot', () => {
  const personas = new Map([
    ['org_a_member', persona('org_a_member', 'org-a', 'member')],
    ['org_a_viewer', persona('org_a_viewer', 'org-a', 'viewer')],
    ['org_a_admin', persona('org_a_admin', 'org-a', 'admin')],
  ])
  const input = encodeURIComponent(JSON.stringify({ '0': { json: { id: 5001 } } }))
  const terminal = terminalStep('org_a_member', 'GET', `/api/trpc/post.byId?batch=1&input=${input}`)
  const seed = resolveFactorySeed(personas, terminal, [])
  assert.ok(seed, 'intra-tenant peer BOLA seeds a victim')
  assert.equal(seed.victimPersona, 'org_a_admin')
  assert.equal(seed.intraTenant, true)
  assert.equal(seed.targetValue, '5001')
  assert.ok(seed.kindHints.includes('post'))
  for (const junk of ['trpc', 'api', '0'])
    assert.ok(!seed.kindHints.includes(junk), `junk hint ${junk}`)
  // Anon terminal (no tenant): any tenant-scoped persona may be the victim, highest privilege first.
  const anon = new Map([...personas, ['anon', persona('anon', null, 'anon')]])
  const anonSeed = resolveFactorySeed(
    anon,
    terminalStep('anon', 'GET', `/api/trpc/post.byId?batch=1&input=${input}`),
    [],
  )
  assert.equal(anonSeed?.victimPersona, 'org_a_admin')
  // Cross-tenant victims still win when present.
  const cross = new Map([...personas, ['org_b_member', persona('org_b_member', 'org-b', 'member')]])
  assert.equal(resolveFactorySeed(cross, terminal, [])?.victimPersona, 'org_b_member')
})

test('static recipes cover observed tRPC + GraphQL mounts and parameterized REST POSTs', () => {
  const surface = {
    routeIr: [
      {
        protocol: 'http',
        method: 'POST',
        pathTemplate: '/api/projects/:projectId/tasks',
        paramSlots: [{ name: 'title', location: 'body' }],
      },
      {
        protocol: 'trpc',
        method: 'MUTATION',
        pathTemplate: '#trpc:post.create',
        paramSlots: [{ name: 'title', location: 'input' }],
      },
      {
        protocol: 'graphql',
        method: 'MUTATION',
        pathTemplate: '#gql:createWidget',
        paramSlots: [{ name: 'label', location: 'input' }],
      },
    ],
    serverActions: { live: [], sourceOnly: [] },
  } as unknown as Parameters<typeof staticCreateRecipesFromSurface>[0]
  const frames = [
    {
      transport: 'trpc',
      pathTemplate: '/api/trpc/post.list',
      pathAndQuery: '/api/trpc/post.list',
      rawRequestBody: '{"json":{}}',
    },
    {
      transport: 'graphql',
      pathTemplate: '/graphql',
      pathAndQuery: '/graphql',
      rawRequestBody: '{}',
    },
  ] as const
  const recipes = staticCreateRecipesFromSurface(surface, ORIGIN, frames)
  assert.deepEqual(
    recipes.map(r => r.path),
    ['/api/projects/:projectId/tasks', '/api/trpc/post.create', '/graphql'],
  )
  assert.equal(recipes[1]!.body, JSON.stringify({ json: { title: 'kovo' } }))
  assert.equal(
    staticCreateRecipesFromSurface(surface, ORIGIN, []).length,
    1,
    'no guessed multiplexed mounts',
  )
})

test('oversized factory body decode is counted in fixture.parse_body_truncated, never silent', () => {
  const max = ENTITY_FACTORY_PARSE_BUDGETS.maxParseBodyBytes
  const before = parseBodyTruncationCount()
  assert.equal(parseJsonOrFlightBody(`{"a":"${'x'.repeat(max)}"}`), undefined)
  assert.deepEqual(parseJsonOrFlightBody('{"a":1}'), { a: 1 })
  assert.equal(parseBodyTruncationCount() - before, 1)
})

test('factory leaf walk clipped at the depth ceiling is counted in fixture.parse_body_truncated, never silent', () => {
  const nest = (depth: number): unknown => {
    let node: unknown = { leaf: 'deep' }
    for (let i = 0; i < depth; i += 1) node = { n: node }
    return { top: 'shallow', n: node }
  }
  const before = parseBodyTruncationCount()
  const shallow = jsonLeaves(nest(ENTITY_FACTORY_MAX_LEAF_WALK_DEPTH - 2))
  assert.deepEqual(shallow.map(l => l.value).sort(), ['deep', 'shallow'])
  assert.equal(parseBodyTruncationCount() - before, 0)
  const deep = jsonLeaves(nest(ENTITY_FACTORY_MAX_LEAF_WALK_DEPTH + 4))
  assert.deepEqual(
    deep.map(l => l.value),
    ['shallow'],
  )
  assert.equal(parseBodyTruncationCount() - before, 1, 'one clipped walk counts once')
})

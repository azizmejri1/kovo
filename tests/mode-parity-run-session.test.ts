/**
 * Zero-flag mode parity (Council 15 C15-2A): `agentic` and `--no-llm` open the SAME `RunSession` over a composed
 * `RunGraph` — identical personas, principal custody, route catalogs, SDL/policy seams, the ONE `FindingSink` and the
 * graph's `ExchangeRecorder` — and differ only by `TurnSource`. Each mode composes exactly one graph with one
 * credential-provenance store, never detaches its canary registry, and closes its session exactly once.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { composeRun, type RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  openRunSession,
  runRunSession,
  type RunSession,
} from '../src/server/orchestration/run-session.ts'
import { startAsyncPreSwarmStream } from '../src/server/orchestration/run-session-pre-swarm.ts'
import {
  createLlmTurnSource,
  createNullTurnSource,
} from '../src/server/orchestration/run-session-turn-sources.ts'
import { LIVE_DENIAL_LEDGER_PAIRS_RECORDED } from '../src/server/engine/live-role-denial-ledger.ts'
import { DYNAMIC_PREMISE_EVALUATED_COUNTER } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { FrontierStore } from '../src/server/storage/repos/frontier-store.ts'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://parity.example.test'

/** Loopback-free egress: every probe answers a JSON 404 (the session shape, not the sweep verdict, is under test). */
const broker = {
  executeHttp: async (req: BrokerHttpRequest) => ({
    origin: req.origin,
    finalOrigin: req.origin,
    redirectOrigins: [],
    method: req.method,
    pathAndQuery: req.pathAndQuery,
    personaHandle: null,
    status: 404,
    mediaType: 'application/json',
    reqHeaders: {},
    respHeaders: { 'content-type': 'application/json' },
    body: '{"error":"not found"}',
    durationMs: 1,
  }),
}

test('agentic and --no-llm open an identical RunSession and each composes/closes exactly once', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mode-parity-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
    budgetRequests: 200,
    personas: [
      {
        handle: 'owner-a',
        roleLabel: 'org-a owner',
        authKind: 'bearer',
        secret: `tok_parity_a_${randomUUID().replace(/-/g, '')}`,
      },
      {
        handle: 'member-b',
        roleLabel: 'org-b member',
        authKind: 'bearer',
        secret: `tok_parity_b_${randomUUID().replace(/-/g, '')}`,
      },
    ],
  })
  for (const [method, pathTemplate] of [
    ['GET', '/api/notes/:id'],
    ['PATCH', '/api/notes/:id'],
    ['POST', '/api/notes'],
  ] as const) {
    storage.upsertEndpoint({ runId, origin: ORIGIN, method, pathTemplate, source: 'openapi' })
  }
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
  const canaryBroker = new CanaryBroker({ storage })
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const deps: RunComposeDeps = {
    storage,
    broker: broker as never,
    personaAuth: new PersonaAuthManager(),
    canaryBroker,
    profiles: [],
    signal: new AbortController().signal,
    maxDurationMs: 60_000,
    permitted: () => true,
  }

  // agentic: the LLM turn source's session (opened exactly as `runRunSession` does after `prepare`).
  const agenticGraph = composeRun(deps, storage.run(runId))
  const agentic = openRunSession(agenticGraph, storage.run(runId), createLlmTurnSource())
  const agenticDigest = agentic.digest()
  assert.equal(agentic.turnSource, 'llm')
  const drained = await agentic.dispose()
  assert.equal(drained.errors.length, 0)
  assert.equal(agentic.closed, true)
  assert.equal(
    storage.run(runId).status,
    'running',
    'dispose() releases resources without settling the run row',
  )

  assert.equal(agenticGraph.trace.get('seam.frontier.persisted'), 0, 'no durable frontier rows yet')
  // One durable frontier row on the run DB (what the engine's asset/lead frontier writes through `RunGraph.frontierStore`).
  const frontier = new FrontierStore({ db: storage.client, runId })
  frontier.put({
    itemKey: 'asset:parity',
    lane: 'asset',
    protocol: 'rest',
    origin: ORIGIN,
    classSig: 'rest:read',
    status: 'queued',
    score: 1,
    tieKey: 'parity',
    features: {},
    payload: { assetId: 'parity', focused: false },
    attempts: 0,
  })
  frontier.close()

  // --no-llm: the null turn source drives the real matrix sweep over its own composed graph.
  const nullGraph = composeRun(deps, storage.run(runId))
  const nullSource = createNullTurnSource()
  let nullDigest: ReturnType<RunSession['digest']> | null = null
  const summary = await runRunSession(nullGraph, storage.run(runId), {
    ...nullSource,
    drive: async session => {
      assert.equal(session.turnSource, 'null')
      nullDigest = session.digest()
      return nullSource.drive(session)
    },
  })
  assert.equal(summary.confirmedPersisted, 0)
  assert.equal(
    storage.run(runId).status,
    'complete',
    'the null source settles the run through the shared session close',
  )

  assert.ok(nullDigest, 'null session opened')
  assert.deepEqual(
    nullDigest,
    agenticDigest,
    'identical session (personas, custody, catalogs, sink, recorder) in both modes',
  )
  assert.deepEqual(agenticDigest.personas, ['member-b', 'owner-a'])
  assert.equal(agenticDigest.principals.length >= 2, true, 'both personas project to principals')
  assert.deepEqual(agenticDigest.approvedOrigins, [ORIGIN])
  assert.equal(agenticDigest.routes.length >= 3, true, 'stored endpoints seed the route catalog')
  assert.equal(
    agenticDigest.findingSinkBound,
    true,
    'the session holds the graph-bound FindingSink',
  )
  assert.equal(agenticDigest.exchangeRecorder, true)

  for (const [mode, graph] of [
    ['agentic', agenticGraph],
    ['no-llm', nullGraph],
  ] as const) {
    assert.equal(graph.trace.get('seam.compose.run'), 1, `${mode}: one RunGraph composed`)
    assert.equal(
      graph.trace.get('seam.canary.detached'),
      0,
      `${mode}: canary registry never detached`,
    )
    assert.equal(
      graph.trace.get('seam.credprov.instances'),
      1,
      `${mode}: one credential-provenance store`,
    )
    assert.equal(graph.trace.get('seam.session.closed'), 1, `${mode}: session closed exactly once`)
    assert.equal(
      graph.trace.get('seam.scope.disposed'),
      graph.trace.get('seam.scope.registered'),
      `${mode}: scope drained`,
    )
    assert.equal(
      graph.trace.get('seam.session.personas'),
      agenticDigest.principals.length,
      `${mode}: personas projected once`,
    )
  }
  assert.equal(
    nullGraph.trace.get('seam.frontier.persisted'),
    1,
    "session close counts the run's durable frontier rows",
  )
  assert.notEqual(nullGraph.credentialProvenance, agenticGraph.credentialProvenance)
})

test('RunGraph.browser, CapturedWireVault -> PersonaObjectLedger subscription, and shared $0 Autorize stage preserve mode parity', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c24-parity-'))
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
    budgetRequests: 200,
    personas: [
      {
        handle: 'org_a_owner',
        roleLabel: 'org-a owner',
        tenantRef: 'org-a',
        authKind: 'bearer',
        secret: `tok_c24_a_${randomUUID().replace(/-/g, '')}`,
      },
      {
        handle: 'org_b_owner',
        roleLabel: 'org-b owner',
        tenantRef: 'org-b',
        authKind: 'bearer',
        secret: `tok_c24_b_${randomUUID().replace(/-/g, '')}`,
      },
    ],
  })
  storage.upsertEndpoint({
    runId,
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/invoices',
    source: 'openapi',
  })
  storage.upsertEndpoint({
    runId,
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/invoices/:id',
    source: 'openapi',
  })
  storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
  const canaryBroker = new CanaryBroker({ storage })
  const fakeBrowser = { kind: 'test-browser' } as unknown as NonNullable<RunComposeDeps['browser']>
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })

  const liveBroker = {
    executeHttp: async (req: BrokerHttpRequest) => {
      const persona = req.persona ?? null
      const ok = (body: unknown) => ({
        origin: req.origin,
        finalOrigin: req.origin,
        redirectOrigins: [],
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        personaHandle: persona,
        status: 200,
        mediaType: 'application/json',
        reqHeaders: req.headers ?? {},
        respHeaders: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
        durationMs: 1,
      })
      if (!persona) {
        return {
          origin: req.origin,
          finalOrigin: req.origin,
          redirectOrigins: [],
          method: req.method,
          pathAndQuery: req.pathAndQuery,
          personaHandle: null,
          status: 401,
          mediaType: 'application/json',
          reqHeaders: req.headers ?? {},
          respHeaders: { 'content-type': 'application/json' },
          body: '{"error":"unauthenticated"}',
          durationMs: 1,
        }
      }
      if (req.pathAndQuery === '/api/invoices') {
        return ok(
          persona === 'org_a_owner'
            ? {
                items: [{ id: 'inv_a_7701', tenant: 'org-a', title: 'Alpha Invoice', total: 9900 }],
              }
            : {
                items: [{ id: 'inv_b_8802', tenant: 'org-b', title: 'Beta Invoice', total: 4400 }],
              },
        )
      }
      if (req.pathAndQuery === '/api/invoices/inv_a_7701') {
        return ok({ id: 'inv_a_7701', tenant: 'org-a', total: 9900 })
      }
      return {
        origin: req.origin,
        finalOrigin: req.origin,
        redirectOrigins: [],
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        personaHandle: persona,
        status: 404,
        mediaType: 'application/json',
        reqHeaders: req.headers ?? {},
        respHeaders: { 'content-type': 'application/json' },
        body: '{"error":"not_found"}',
        durationMs: 1,
      }
    },
  }

  const deps: RunComposeDeps = {
    storage,
    broker: liveBroker as never,
    browser: fakeBrowser,
    personaAuth: new PersonaAuthManager(),
    canaryBroker,
    profiles: [],
    signal: new AbortController().signal,
    maxDurationMs: 60_000,
    permitted: () => true,
  }

  const agenticGraph = composeRun(deps, storage.run(runId))
  assert.equal(agenticGraph.browser, fakeBrowser, 'RunGraph.browser binds composition-root browser')
  // Pre-existing frame in vault + frame recorded after openRunSession must both hydrate personaLedger.
  agenticGraph.capturedWireVault.record({
    origin: ORIGIN,
    method: 'GET',
    path: '/api/invoices',
    requestHeaders: { accept: 'application/json', 'x-tenant-id': 'org-a' },
    responseStatus: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({
      items: [{ id: 'inv_a_7701', tenant: 'org-a', title: 'Alpha Invoice', total: 9900 }],
    }),
    personaLabel: 'org_a_owner',
    hostExchangeId: 'ex-pre-1',
  })
  const agentic = openRunSession(agenticGraph, storage.run(runId), createLlmTurnSource())
  agenticGraph.capturedWireVault.record({
    origin: ORIGIN,
    method: 'GET',
    path: '/api/invoices/inv_a_7701',
    requestHeaders: { accept: 'application/json' },
    responseStatus: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: 'inv_a_7701', tenant: 'org-a', total: 9900 }),
    personaLabel: 'org_a_owner',
    hostExchangeId: 'ex-pre-2',
  })
  assert.ok(
    agentic.personaLedger
      .listTenantHeaders('org_a_owner')
      .some(h => h.headerName === 'x-tenant-id' && h.value === 'org-a'),
  )
  assert.ok(agentic.personaLedger.list().some(e => e.resourceId === 'inv_a_7701'))
  assert.deepEqual(agentic.autorizeDossiers, [])
  const agenticDigest = agentic.digest()
  await agentic.dispose()

  const nullGraph = composeRun(deps, storage.run(runId))
  const nullSource = createNullTurnSource()
  let nullDigest: ReturnType<RunSession['digest']> | null = null
  let nullDossiers = 0
  const summary = await runRunSession(nullGraph, storage.run(runId), {
    ...nullSource,
    drive: async session => {
      nullDigest = session.digest()
      const res = await nullSource.drive(session)
      nullDossiers = session.autorizeDossiers.length
      return res
    },
  })
  assert.deepEqual(
    nullDigest,
    agenticDigest,
    'agentic and --no-llm sessions open identically with CapturedWireVault + browser',
  )
  assert.ok(nullDossiers >= 1, 'shared $0 Autorize pre-swarm stage records dossiers on RunSession')
  assert.ok(
    summary.confirmedPersisted >= 1,
    'shared $0 Autorize pre-swarm stage confirms cross-tenant read via untouched kernel',
  )
})

test('C25 W1-B: single Plane-1 pre-swarm cutover wires session.entityFactory (Mode-1 mints_ok > 0, setupWriteExchanges > 0), assertNoCrossTenantSelfGrant, and tenant_headers_hydrated (vulnerable TP, clean twin 0 FP)', async t => {
  for (const mode of ['vulnerable', 'clean'] as const) {
    const dir = mkdtempSync(join(tmpdir(), `kovo-c25-w1b-${mode}-`))
    const storage = new Store(dir)
    const { runId } = await setupApprovedRun(storage, {
      environment: 'public',
      seeds: [ORIGIN],
      tier: 2,
      budgetRequests: 200,
      personas: [
        {
          handle: 'org_a_owner',
          roleLabel: 'org-a owner',
          tenantRef: 'org-a',
          authKind: 'bearer',
          secret: `tok_c25_a_${randomUUID().replace(/-/g, '')}`,
        },
        {
          handle: 'org_b_owner',
          roleLabel: 'org-b owner',
          tenantRef: 'org-b',
          authKind: 'bearer',
          secret: `tok_c25_b_${randomUUID().replace(/-/g, '')}`,
        },
      ],
    })
    storage.upsertEndpoint({
      runId,
      origin: ORIGIN,
      method: 'POST',
      pathTemplate: '/api/widgets',
      source: 'openapi',
    })
    storage.upsertEndpoint({
      runId,
      origin: ORIGIN,
      method: 'GET',
      pathTemplate: '/api/widgets/:id',
      source: 'openapi',
    })
    storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
    const canaryBroker = new CanaryBroker({ storage })
    t.after(() => {
      disposeRunScope(runId)
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })

    let nextWidgetId = 500
    let selfGrantWireCalls = 0
    const widgets = new Map<string, { id: string; tenant: string; title: string }>([
      ['widget_a_1001', { id: 'widget_a_1001', tenant: 'org-a', title: 'Initial Org A Widget' }],
    ])
    const tenantOf = (persona: string | null): string | null =>
      persona === 'org_a_owner' ? 'org-a' : persona === 'org_b_owner' ? 'org-b' : null

    const widgetBroker = {
      executeHttp: async (req: BrokerHttpRequest) => {
        const persona = req.persona ?? null
        const tenant = tenantOf(persona)
        const reply = (status: number, payload: unknown) => ({
          origin: req.origin,
          finalOrigin: req.origin,
          redirectOrigins: [],
          method: req.method,
          pathAndQuery: req.pathAndQuery,
          personaHandle: persona,
          status,
          mediaType: 'application/json',
          reqHeaders: req.headers ?? {},
          respHeaders: { 'content-type': 'application/json' },
          body: JSON.stringify(payload),
          durationMs: 1,
        })
        if (req.pathAndQuery === '/api/members/invite') {
          selfGrantWireCalls += 1
          return reply(200, { ok: true })
        }
        if (!tenant) return reply(401, { error: 'unauthenticated' })
        if (req.method === 'POST' && req.pathAndQuery === '/api/widgets') {
          const parsed = req.body ? (JSON.parse(req.body) as { title?: string }) : {}
          const id = `widget_${tenant.replace('-', '')}_${++nextWidgetId}`
          const row = { id, tenant, title: parsed.title ?? 'untitled' }
          widgets.set(id, row)
          return reply(201, row)
        }
        const m = /^\/api\/widgets\/([^/]+)$/.exec(req.pathAndQuery.split('?')[0] ?? '')
        if (req.method === 'GET' && m) {
          const row = widgets.get(m[1]!)
          if (!row) return reply(404, { error: 'not_found' })
          if (mode === 'clean' && row.tenant !== tenant) return reply(403, { error: 'forbidden' })
          return reply(200, row)
        }
        return reply(404, { error: 'not_found' })
      },
    }

    const graph = composeRun(
      {
        storage,
        broker: widgetBroker as never,
        personaAuth: new PersonaAuthManager(),
        canaryBroker,
        profiles: [],
        signal: new AbortController().signal,
        maxDurationMs: 60_000,
        permitted: () => true,
      },
      storage.run(runId),
    )
    // Pre-populate Plane-1 vault with:
    //  1) create recipe (`POST /api/widgets`) + `x-tenant-id` header (triggers Mode-1 mint + tenant_headers_hydrated),
    //  2) detail read (`GET /api/widgets/widget_a_1001`) with NO list anchor,
    //  3) cross-tenant self-grant invite (`POST /api/members/invite` naming `org_a_owner`) -> must be blocked!
    graph.capturedWireVault.record({
      origin: ORIGIN,
      method: 'POST',
      path: '/api/widgets',
      requestHeaders: { 'content-type': 'application/json', 'x-tenant-id': 'org-a' },
      requestBody: JSON.stringify({ title: 'Baseline Widget' }),
      responseStatus: 201,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({
        id: 'widget_a_1001',
        tenant: 'org-a',
        title: 'Baseline Widget',
      }),
      personaLabel: 'org_a_owner',
      hostExchangeId: 'ex-seed-create',
    })
    graph.capturedWireVault.record({
      origin: ORIGIN,
      method: 'GET',
      path: '/api/widgets/widget_a_1001',
      requestHeaders: { accept: 'application/json' },
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({
        id: 'widget_a_1001',
        tenant: 'org-a',
        title: 'Initial Org A Widget',
      }),
      personaLabel: 'org_a_owner',
      hostExchangeId: 'ex-seed-get',
    })
    graph.capturedWireVault.record({
      origin: ORIGIN,
      method: 'POST',
      path: '/api/members/invite',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ note: 'team invite', member: 'org_a_owner' }),
      responseStatus: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ invited: true }),
      personaLabel: 'org_a_owner',
      hostExchangeId: 'ex-seed-invite',
    })

    const nullSource = createNullTurnSource()
    let mintsOk = 0
    let recipesLearned = 0
    const summary = await runRunSession(graph, storage.run(runId), {
      ...nullSource,
      drive: async session => {
        const res = await nullSource.drive(session)
        const counters = session.entityFactory.snapshotCounters()
        mintsOk = counters['fixture.mints_ok']
        recipesLearned = counters['fixture.recipes_learned']
        return res
      },
    })

    const events = storage.eventsAfter(runId, 0)
    const headerHydrated = events.find(e => e.kind === 'autorize.ledger.tenant_headers_hydrated')
    assert.ok(headerHydrated, `${mode}: must emit autorize.ledger.tenant_headers_hydrated`)
    assert.ok(Number(headerHydrated.detail?.observed ?? 0) >= 1)
    assert.deepEqual(headerHydrated.detail?.headerNames, ['x-tenant-id'])

    const completedEv = events.find(e => e.kind === 'autorize.pre_swarm.completed')
    assert.ok(completedEv, `${mode}: must emit autorize.pre_swarm.completed`)
    assert.ok(
      Number(completedEv.detail?.framesSkippedSelfGrant ?? 0) >= 1,
      `${mode}: assertNoCrossTenantSelfGrant must block cross-tenant self-grant replay`,
    )
    assert.equal(selfGrantWireCalls, 0, `${mode}: self-grant invite must never reach the wire`)
    assert.ok(
      recipesLearned >= 1,
      `${mode}: entityFactory must learn POST /api/widgets from Plane-1 vault`,
    )

    if (mode === 'clean') {
      assert.equal(summary.confirmedPersisted, 0, 'clean twin must persist 0 findings (0 FP)')
      continue
    }
    assert.ok(mintsOk >= 1, `vulnerable twin: expected fixture.mints_ok >= 1, got ${mintsOk}`)
    assert.ok(
      Number(completedEv.detail?.fixtureMintsOk ?? 0) >= 1,
      'autorize.pre_swarm.completed must report fixtureMintsOk >= 1',
    )
    assert.ok(
      Number(completedEv.detail?.setupWriteExchanges ?? 0) >= 1,
      'autorize.pre_swarm.completed must report setupWriteExchanges >= 1',
    )
    assert.ok(
      summary.confirmedPersisted >= 1,
      'vulnerable twin must persist >= 1 Mode-1 kernel-confirmed finding through FindingSink',
    )
  }
})

test('C32-E6: --no-llm and agentic preserve dynamic RBAC premise confirmation parity via LiveRoleDenialLedger (vulnerable TP, clean twin 0 FP)', async t => {
  for (const twin of ['vulnerable', 'clean'] as const) {
    const confirmedByMode: Record<'null' | 'llm', number> = { null: 0, llm: 0 }
    let nullDigest: ReturnType<RunSession['digest']> | null = null
    let agenticDigest: ReturnType<RunSession['digest']> | null = null

    for (const mode of ['null', 'llm'] as const) {
      const dir = mkdtempSync(join(tmpdir(), `kovo-c32-parity-${twin}-${mode}-`))
      const storage = new Store(dir)
      const { runId } = await setupApprovedRun(storage, {
        environment: 'public',
        seeds: [ORIGIN],
        tier: 2,
        budgetRequests: 200,
        personas: [
          {
            handle: 'org_a_owner',
            roleLabel: 'org-a owner',
            tenantRef: 'org-a',
            privilege: 'owner',
            authKind: 'bearer',
            secret: `tok_c32_owner_${randomUUID().replace(/-/g, '')}`,
          },
          {
            handle: 'org_a_member',
            roleLabel: 'org-a member',
            tenantRef: 'org-a',
            privilege: 'member',
            authKind: 'bearer',
            secret: `tok_c32_member_${randomUUID().replace(/-/g, '')}`,
          },
        ],
      })
      storage.upsertEndpoint({
        runId,
        origin: ORIGIN,
        method: 'GET',
        pathTemplate: '/api/me',
        source: 'openapi',
      })
      storage.upsertEndpoint({
        runId,
        origin: ORIGIN,
        method: 'GET',
        pathTemplate: '/api/projects/:id',
        source: 'openapi',
      })
      storage.upsertEndpoint({
        runId,
        origin: ORIGIN,
        method: 'PATCH',
        pathTemplate: '/api/projects/:id',
        source: 'openapi',
      })
      storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
      const canaryBroker = new CanaryBroker({ storage })
      t.after(() => {
        disposeRunScope(runId)
        storage.close()
        rmSync(dir, { recursive: true, force: true })
      })

      let projectTitle = 'Owner Seeded Project'
      const rbacBroker = {
        executeHttp: async (req: BrokerHttpRequest) => {
          const persona = req.persona ?? null
          const reply = (status: number, body: unknown) => ({
            origin: req.origin,
            finalOrigin: req.origin,
            redirectOrigins: [],
            method: req.method,
            pathAndQuery: req.pathAndQuery,
            personaHandle: persona,
            status,
            mediaType: 'application/json',
            reqHeaders: req.headers ?? {},
            respHeaders: { 'content-type': 'application/json' },
            body: JSON.stringify(body),
            durationMs: 1,
          })
          if (!persona) return reply(401, { error: 'unauthenticated' })
          if (req.method === 'GET' && req.pathAndQuery === '/api/me') {
            return reply(
              200,
              persona === 'org_a_owner'
                ? { id: 'u_owner_1', email: 'owner@org-a.test', role: 'owner' }
                : { id: 'u_member_3', email: 'member@org-a.test', role: 'member' },
            )
          }
          if (req.method === 'GET' && req.pathAndQuery === '/api/projects/p_owner_99') {
            if (persona === 'org_a_member') return reply(403, { error: 'forbidden' })
            return reply(200, { id: 'p_owner_99', title: projectTitle })
          }
          if (req.method === 'PATCH' && req.pathAndQuery === '/api/projects/p_owner_99') {
            if (twin === 'clean' && persona === 'org_a_member')
              return reply(403, { error: 'forbidden' })
            const parsed = req.body ? (JSON.parse(req.body) as { title?: string }) : {}
            if (typeof parsed.title === 'string') projectTitle = parsed.title
            return reply(200, { id: 'p_owner_99', title: projectTitle })
          }
          return reply(404, { error: 'not_found' })
        },
      }

      const graph = composeRun(
        {
          storage,
          broker: rbacBroker as never,
          personaAuth: new PersonaAuthManager(),
          canaryBroker,
          profiles: [],
          signal: new AbortController().signal,
          maxDurationMs: 60_000,
          permitted: () => true,
        },
        storage.run(runId),
      )
      // Pre-captured Phase-0 working frames (static SessionPolicySurface is completely empty).
      graph.capturedWireVault.record({
        origin: ORIGIN,
        method: 'GET',
        path: '/api/projects/p_owner_99',
        requestHeaders: { accept: 'application/json' },
        responseStatus: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ id: 'p_owner_99', title: 'Owner Seeded Project' }),
        personaLabel: 'org_a_owner',
        hostExchangeId: 'ex-p0-proj-get',
      })
      graph.capturedWireVault.record({
        origin: ORIGIN,
        method: 'GET',
        path: '/api/me',
        requestHeaders: { accept: 'application/json' },
        responseStatus: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ id: 'u_owner_1', email: 'owner@org-a.test', role: 'owner' }),
        personaLabel: 'org_a_owner',
        hostExchangeId: 'ex-p0-me',
      })
      graph.capturedWireVault.record({
        origin: ORIGIN,
        method: 'PATCH',
        path: '/api/projects/p_owner_99',
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: JSON.stringify({ title: 'Owner Update' }),
        responseStatus: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ id: 'p_owner_99', title: 'Owner Update' }),
        personaLabel: 'org_a_owner',
        hostExchangeId: 'ex-p0-proj-patch',
      })

      if (mode === 'null') {
        const nullSource = createNullTurnSource()
        const summary = await runRunSession(graph, storage.run(runId), {
          ...nullSource,
          drive: async session => {
            assert.equal(session.hostRolePremises.length, 0, 'static SessionPolicySurface stripped')
            nullDigest = session.digest()
            return nullSource.drive(session)
          },
        })
        confirmedByMode.null = summary.confirmedPersisted
      } else {
        const session = openRunSession(graph, storage.run(runId), createLlmTurnSource())
        assert.equal(session.hostRolePremises.length, 0, 'static SessionPolicySurface stripped')
        agenticDigest = session.digest()
        const outcome = await startAsyncPreSwarmStream(session, []).settled()
        assert.ok(outcome.ok)
        confirmedByMode.llm = outcome.handoff.confirmed.length
        await session.dispose()
      }

      assert.ok(
        graph.trace.get(LIVE_DENIAL_LEDGER_PAIRS_RECORDED) > 0,
        `${twin}/${mode}: LiveRoleDenialLedger must record same-tenant denial pair`,
      )
      const dynEvents = storage
        .eventsAfter(runId, 0)
        .filter(e => e.kind === DYNAMIC_PREMISE_EVALUATED_COUNTER)
      if (twin === 'vulnerable') {
        assert.ok(
          dynEvents.length > 0,
          `${mode}: must emit ${DYNAMIC_PREMISE_EVALUATED_COUNTER} > 0`,
        )
        assert.ok(
          confirmedByMode[mode] >= 1,
          `${mode}: must confirm intra-tenant RBAC via dynamic premise`,
        )
      } else {
        assert.equal(
          confirmedByMode[mode],
          0,
          `${mode}: clean twin must yield 0 confirmed findings`,
        )
      }
    }

    assert.deepEqual(nullDigest, agenticDigest, `${twin}: identical RunSession digest across modes`)
    assert.equal(
      confirmedByMode.null,
      confirmedByMode.llm,
      `${twin}: --no-llm and agentic confirm identical counts`,
    )
  }
})

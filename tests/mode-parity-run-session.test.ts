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
import {
  createLlmTurnSource,
  createNullTurnSource,
} from '../src/server/orchestration/run-session-turn-sources.ts'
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
        authKind: 'bearer',
        secret: `tok_c24_a_${randomUUID().replace(/-/g, '')}`,
      },
      {
        handle: 'org_b_owner',
        roleLabel: 'org-b owner',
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

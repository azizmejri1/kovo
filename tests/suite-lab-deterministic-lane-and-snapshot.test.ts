/**
 * Local-lab deterministic lane, recon cache, run snapshot/resume, and credential-scope suite.
 *
 * Consolidates former per-ticket v5 files that share the module-scope `KOVO_ALLOW_LOCAL_LAB=1` env
 * profile (integrate-port slice 2 `--no-llm` invariants, surface-filter write-route retention,
 * recon-cache reuse/invalidation, snapshot/resume checkpoints, PSL-scoped credential and form-login
 * guards). Each former file lives in its own `describe` block with its original cases and assertions
 * unchanged.
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import {
  applyReconSnapshot,
  captureReconSnapshot,
  emptyReconCacheMeta,
  parseRealisticArgs,
  readReconCache,
  RECON_CACHE_FORMAT,
  reconCacheKey,
  reconCachePath,
  reconVariantHash,
  replayReconSurface,
  surfaceReplayPath,
  validateReconCacheFile,
  writeReconCache,
} from '../scripts/benchmark-realistic.ts'
import type { CachedPersonaSessionHandle, ReconCacheFile, ReconCacheKeyInputs } from '../scripts/benchmark-realistic.ts'
import type { Candidate } from '../src/domain.ts'
import { declarativeReplaySpecSchema } from '../src/replay-spec.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import {
  buildFormChromiumLaunchOptions,
  classifyAddress,
  createPinnedLookup,
  formChromiumLaunchArgs,
  isClerkCredentialHost,
  isHostInScope,
  launchDefaultChromium,
  PersonaAuthError,
  PersonaAuthManager,
  registrableDomain,
} from '../src/server/boundary/auth/persona-auth.ts'
import type {
  PlaywrightChromiumLaunchOptions,
  PlaywrightFormBrowserLike,
} from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import type { EngineLead } from '../src/server/discovery/detectors/deterministic-engine.ts'
import {
  computeDynamicStepBudget,
  countConsecutiveDrySteps,
  diminishingReturnsDryThreshold,
  Execution,
} from '../src/server/execution.ts'
import { isCredentialScopeHost, isPublicSuffixHost } from '../src/server/public-suffix.ts'
import {
  applyRunSnapshot,
  assertSnapshotUsable,
  captureRunSnapshot,
  copySnapshotDatabase,
  currentDbMigrationVersion,
  DEFAULT_SNAPSHOT_MAX_AGE_MS,
  readRunSnapshot,
  SNAPSHOT_SCHEMA_VERSION,
  SnapshotError,
  snapshotFileModes,
} from '../src/server/run-snapshot.ts'
import { Store } from '../src/server/store.ts'
import type { Run } from '../src/server/store.ts'
import { makeStore, setupApprovedRun, withEnv } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/v5-integrate-port-slice2.test.ts.
describe('deterministic --no-llm lane invariants', () => {
  /**
   * v5 integrate-port Slice 2 invariants for the explicit --no-llm deterministic path.
   *
   * The deterministic engine runs when Execution is constructed with `deterministicOnly: true`.
   * The dynamic step budget must remain intact and the retired K=6 diminishing-returns stop is
   * telemetry only. Runtime findings are verified-only; unproven signals persist as det_lead facts.
   */

  // scopedAssetOrigin accepts loopback origins only when local-lab mode is enabled.

  type EngineInternals = {
    driveNoLlmInvestigation: (run: Run) => void
    driveEngineInvestigation: (run: Run) => void
    noteDryStreak: (run: Run) => void
  }

  type FloorLaneInternals = {
    persistDeterministicConfirmed: (input: unknown) => string | null
    persistDeterministicLead: (input: unknown) => void
  }

  function internals(execution: Execution): EngineInternals {
    return execution as unknown as EngineInternals
  }

  function floorLane(execution: Execution): FloorLaneInternals {
    return (execution as unknown as { floorLane: FloorLaneInternals }).floorLane
  }

  function defensiveSpec(origin: string): DeclarativeReplaySpec {
    const parsed = declarativeReplaySpecSchema.parse({
      version: 1,
      origin,
      title: 'Cross-tenant object read',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'The probe read an object owned by another persona.',
      impact: 'A tenant can read another tenant object by id.',
      remediation: 'Enforce an ownership predicate on the object lookup.',
      recheckInstructions: 'Replay owner control and cross-persona probe after the fix.',
      kind: 'http_chain',
      assertionsJq: '{ controlPassed: (.steps.c1.status == 200), confirmed: (.steps.p1.status == 200), observed: "probe 200", expected: "probe denied" }',
      steps: [
        { id: 'c1', role: 'control', description: 'Owner reads own object', request: { origin, method: 'GET', pathAndQuery: '/api/invoices/1', persona: 'owner' } },
        { id: 'p1', role: 'probe', description: 'Other persona reads the object', request: { origin, method: 'GET', pathAndQuery: '/api/invoices/1', persona: 'other' } },
      ],
    })
    return parsed
  }

  test('deterministicOnly --no-llm investigation drives the engine path', async (t) => {
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { budgetRequests: 100 })
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    const run = storage.run(runId)

    const explicit = new Execution(storage, { deterministicOnly: true })
    let engine = 0
    internals(explicit).driveEngineInvestigation = () => { engine += 1 }
    internals(explicit).driveNoLlmInvestigation(run)
    assert.equal(engine, 1, 'deterministicOnly must use the engine path')
  })

  test('dynamicStepBudget stays correct and is never cleared by the engine path', async (t) => {
    const { storage } = makeStore(t)
    const { runId, run } = await setupApprovedRun(storage, { budgetRequests: 100 })
    const origin = 'http://127.0.0.1:9'
    for (let i = 0; i < 25; i += 1) {
      storage.upsertEndpoint({
        runId, origin, method: 'GET', pathTemplate: `/api/resource-${i}`, source: 'openapi', riskScore: 90,
      })
    }
    assert.equal(computeDynamicStepBudget(storage, runId), 50, 'budget = clamp(24, crownJewels*2 + suspects, 200)')
    storage.updateRunDynamicStepBudget(runId, 77)
    const execution = new Execution(storage, { deterministicOnly: true })
    let engineStarted = 0
    internals(execution).driveEngineInvestigation = () => { engineStarted += 1 }
    internals(execution).driveNoLlmInvestigation(storage.run(runId))
    assert.equal(engineStarted, 1)
    assert.equal(storage.run(runId).dynamicStepBudget, 77, 'engine path must not reset dynamicStepBudget')
    assert.equal(computeDynamicStepBudget(storage, runId), 50)
    assert.equal(run.dynamicStepBudget, null, 'the seeded run started with no budget')
  })

  test('v6: K=6 consecutive dry steps no longer halt while budget and work remain', async (t) => {
    const { storage } = makeStore(t)
    const { runId, run, assetIds } = await setupApprovedRun(storage, { budgetRequests: 2000 })
    for (let i = 0; i < diminishingReturnsDryThreshold; i += 1) {
      const step = storage.addChainStep(run, {
        title: `Dry step ${i}`, hypothesis: 'dry', category: 'misconfig-exposure', priority: 50, targetAssetIds: assetIds,
      })
      storage.updateChainStep(step.id, { status: 'complete' })
    }
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    const current = storage.run(runId)
    assert.equal(countConsecutiveDrySteps(storage, current), diminishingReturnsDryThreshold)

    const execution = new Execution(storage)
    // A dry streak is telemetry, never a kill.
    internals(execution).noteDryStreak(current)
    assert.equal(
      storage.run(runId).phase,
      'investigation',
      `expected K=${diminishingReturnsDryThreshold} dry steps to keep the sweep alive`,
    )
    const kinds = storage.eventsAfter(runId, 0).map(e => e.kind)
    assert.ok(kinds.includes('planner.dry_streak'), 'the dry streak is observed as telemetry')
    assert.ok(!kinds.includes('planner.diminishing_returns'), 'the retired K=6 kill must not fire')
  })

  test('runtime findings persist only when replay-confirmed', async (t) => {
    const { storage } = makeStore(t)
    const { runId, run } = await setupApprovedRun(storage, { budgetRequests: 100 })
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    const latest = storage.run(runId)
    const execution = new Execution(storage, { deterministicOnly: true })
    const asset = latest.candidates[0]
    const assignment = storage.makeWorker(latest, 'investigation', asset, 'engine', 'engine')
    const origin = asset.origin
    const spec = defensiveSpec(origin)

    const dismissed = floorLane(execution).persistDeterministicConfirmed({
      run: latest,
      assignment,
      asset,
      secrets: [],
      confirmed: {
        hypothesis: { probeClass: 'authz_matrix', intent: 'authz', method: 'GET', endpoint: { pathTemplate: '/api/invoices/:id', origin } },
        spec,
        specRecord: {},
        vulnClass: 'bola',
        endpoint: '/api/invoices/:id',
        result: { verdict: 'dismissed', verificationTier: 'runtime_confirmed', outcome: { controlPassed: true, observed: 'denied', reason: 'denied' }, exchangeIds: [] },
        exchangeIds: [],
      },
    })
    assert.equal(dismissed, null, 'a non-confirmed replay must never persist a finding')
    assert.equal(storage.runDetail(runId).findings.length, 0)

    const confirmed = floorLane(execution).persistDeterministicConfirmed({
      run: storage.run(runId),
      assignment,
      asset,
      secrets: [],
      confirmed: {
        hypothesis: { probeClass: 'authz_matrix', intent: 'authz', method: 'GET', endpoint: { pathTemplate: '/api/invoices/:id', origin } },
        spec,
        specRecord: {},
        vulnClass: 'bola',
        endpoint: '/api/invoices/:id',
        result: {
          verdict: 'confirmed',
          verificationTier: 'runtime_confirmed',
          outcome: { controlPassed: true, observed: 'probe 200', reason: 'cross-persona read', expected: 'probe denied' },
          exchangeIds: ['ex-confirmed'],
        },
        exchangeIds: ['ex-confirmed'],
      },
    })
    assert.ok(confirmed)
    const finding = storage.runDetail(runId).findings.find(f => f.id === confirmed)
    assert.ok(finding)
    assert.equal(finding!.status, 'confirmed')
    assert.equal(finding!.verificationTier, 'runtime_confirmed')
    assert.equal(finding!.cwe, 'CWE-639')
    assert.ok(finding!.fingerprintHash)
  })

  test('high-signal unconfirmed observations persist as det_lead facts only', async (t) => {
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { budgetRequests: 100 })
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    const latest = storage.run(runId)
    const execution = new Execution(storage, { deterministicOnly: true })
    const asset = latest.candidates[0]
    const assignment = storage.makeWorker(latest, 'investigation', asset, 'engine', 'engine')
    const lead: EngineLead = {
      hypothesis: {
        key: 'x', endpoint: { id: 'e', origin: asset.origin, method: 'GET', pathTemplate: '/api/invoices/:id', params: [] },
        probeClass: 'authz_matrix', intent: 'authz', method: 'GET', pathAndQuery: '/api/invoices/{{id}}',
        param: { name: 'id', location: 'path' },
      } as unknown as EngineLead['hypothesis'],
      probe: {
        probeClass: 'authz_matrix', origin: asset.origin, pathAndQuery: '/api/invoices/{{id}}', verdict: 'inconclusive',
        summary: 'similar responses, no replayable proof', anomalies: [{ type: 'unauthorized_access', canaryId: 'canary-1' }],
        details: {}, requestsSent: 4, exchangeIds: ['ex-lead-1'], stoppedReason: null, notes: [], durationMs: 10,
      },
      summary: 'similar responses, no replayable proof',
    }
    floorLane(execution).persistDeterministicLead({ run: latest, assignment, lead, secrets: [] })
    const fact = storage.listFacts(runId, { includeTainted: false, limit: 20 }).find(f => f.data?.kind === 'det_lead')
    assert.ok(fact, 'unconfirmed signal must persist as a det_lead fact')
    assert.equal(fact!.data?.subkind, 'deterministic_engine_lead')
    assert.equal(fact!.data?.endpoint, '/api/invoices/:id')
    assert.equal(fact!.data?.method, 'GET')
    assert.equal(fact!.data?.param, 'id')
    assert.equal(fact!.data?.exchangeId, 'ex-lead-1')
    assert.equal(fact!.data?.canaryId, 'canary-1')
    assert.equal(fact!.data?.reason, 'similar responses, no replayable proof')
    assert.equal(storage.runDetail(runId).findings.length, 0, 'a lead must never create a finding')
  })
})

// Consolidated from tests/v5-surface-filter.test.ts.
describe('deterministic surface-filter write-route retention', () => {
  /**
   * v5 surface-filter invariants (parity fix #1, execution.ts half).
   *
   * The deterministic `--no-llm` lane must not discard real write endpoints that the
   * briefing/OpenAPI reference declares without a path parameter:
   *   - body-only write routes (`POST /api/refunds/lines`) keep their declared method;
   *   - DELETE/PUT/PATCH routes are derived when the reference declares them;
   *   - paramless GET routes still need an injectable/id to be worth a probe;
   *   - routes that already exist in the stored surface are not duplicated.
   *
   * Nothing here is app-specific: the fixtures are generic route shapes.
   */

  const origin = 'http://127.0.0.1:9'

  interface DerivedTarget {
    origin: string
    method: string
    pathTemplate: string
    riskScore: number
    params: Array<{ name: string; location: string }>
  }

  type SurfaceInternals = {
    runEngineInvestigation: (run: Run) => Promise<void>
  }

  type FloorLaneInternals = {
    deriveDeterministicRouteTargets: (
      run: Run,
      approvedOrigins: ReadonlySet<string>,
      existing: ReadonlyArray<{ origin: string; method: string; pathTemplate: string }>,
    ) => DerivedTarget[]
  }

  function internals(execution: Execution): SurfaceInternals {
    return execution as unknown as SurfaceInternals
  }

  function floorLane(execution: Execution): FloorLaneInternals {
    return (execution as unknown as { floorLane: FloorLaneInternals }).floorLane
  }

  function importSpec(storage: Store, projectId: string, content: string) {
    storage.importProjectSpec({
      requestId: randomUUID(),
      projectId,
      name: 'surface-filter-api.json',
      kind: 'openapi',
      origin,
      content,
    })
  }

  function derive(
    execution: Execution,
    run: Run,
    existing: Array<{ origin: string; method: string; pathTemplate: string }> = [],
  ): DerivedTarget[] {
    return floorLane(execution).deriveDeterministicRouteTargets(run, new Set([origin]), existing)
  }

  const methodPath = (target: DerivedTarget) => `${target.method} ${target.pathTemplate}`

  test('derives body-only write routes with their declared method instead of dropping them', async (t) => {
    const { storage } = makeStore(t)
    const { runId, projectId } = await setupApprovedRun(storage, { budgetRequests: 100 })
    importSpec(storage, projectId, JSON.stringify({
      openapi: '3.1.0',
      paths: {
        '/api/admin/impersonate': { post: { parameters: [] } },
        '/api/refunds/lines': { post: { parameters: [] } },
        '/api/reports/export': { put: { parameters: [] }, patch: { parameters: [] } },
        '/api/admin/people/{personId}': { delete: { parameters: [] } },
        '/api/health': { get: { parameters: [] } },
      },
    }))

    const execution = new Execution(storage, { deterministicOnly: true })
    const targets = derive(execution, storage.run(runId))
    const keys = new Set(targets.map(methodPath))

    assert.ok(keys.has('POST /api/admin/impersonate'), 'body-only privileged write must reach the engine')
    assert.ok(keys.has('POST /api/refunds/lines'), 'body-only collection write must reach the engine')
    assert.ok(keys.has('PUT /api/reports/export'), 'declared PUT without params must be derived')
    assert.ok(keys.has('PATCH /api/reports/export'), 'declared PATCH without params must be derived')
    assert.ok(keys.has('DELETE /api/admin/people/{personId}'), 'declared DELETE must be derived')
    assert.equal(keys.has('GET /api/health'), false, 'a paramless GET is still not worth a probe')

    const post = targets.find(target => methodPath(target) === 'POST /api/refunds/lines')
    assert.equal(post?.method, 'POST', 'the declared method is preserved (never coerced to GET)')
  })

  test('keeps write routes without a trailing id but drops paramless reads', async (t) => {
    const { storage } = makeStore(t)
    const { runId, projectId } = await setupApprovedRun(storage, { budgetRequests: 100 })
    importSpec(storage, projectId, JSON.stringify({
      openapi: '3.1.0',
      paths: {
        '/api/jobs/run': { post: { parameters: [] } },
        '/api/status': { get: { parameters: [] } },
        '/api/search': { get: { parameters: [{ name: 'q', in: 'query' }] } },
      },
    }))

    const execution = new Execution(storage, { deterministicOnly: true })
    const targets = derive(execution, storage.run(runId))
    const keys = new Set(targets.map(methodPath))

    assert.ok(keys.has('POST /api/jobs/run'))
    assert.ok(keys.has('GET /api/search'), 'an injectable GET keeps working')
    assert.equal(keys.has('GET /api/status'), false)
  })

  test('does not duplicate endpoints that already exist in the stored surface', async (t) => {
    const { storage } = makeStore(t)
    const { runId, projectId } = await setupApprovedRun(storage, { budgetRequests: 100 })
    importSpec(storage, projectId, JSON.stringify({
      openapi: '3.1.0',
      paths: {
        '/api/admin/impersonate': { post: { parameters: [] } },
        '/api/admin/people/{personId}': { delete: { parameters: [] } },
      },
    }))

    const execution = new Execution(storage, { deterministicOnly: true })
    const targets = derive(execution, storage.run(runId), [
      { origin, method: 'POST', pathTemplate: '/api/admin/impersonate' },
      { origin, method: 'DELETE', pathTemplate: '/api/admin/people/{personId}' },
    ])

    assert.equal(targets.filter(target => methodPath(target) === 'POST /api/admin/impersonate').length, 0)
    assert.equal(targets.filter(target => methodPath(target) === 'DELETE /api/admin/people/{personId}').length, 0)
  })

  test('tolerant parser accepts method + path without params or a trailing id', async (t) => {
    const { storage } = makeStore(t)
    const { runId, projectId } = await setupApprovedRun(storage, { budgetRequests: 100 })
    // Truncated/redacted reference: JSON.parse fails, so the textual fallback handles it.
    importSpec(storage, projectId, [
      '{"openapi":"3.1.0","paths":{',
      '"/api/admin/impersonate":{"post":{"parameters":[]}},',
      '"/api/refunds/lines":{"post":{"parameters":[]}},',
      '"/api/admin/people/{personId}":{"delete":{"parameters":[]}},',
      '"/api/health":{"get":{"parameters":[]}}',
      '}}<truncated',
    ].join(''))

    const execution = new Execution(storage, { deterministicOnly: true })
    const targets = derive(execution, storage.run(runId))
    const keys = new Set(targets.map(methodPath))

    assert.ok(keys.has('POST /api/admin/impersonate'))
    assert.ok(keys.has('POST /api/refunds/lines'))
    assert.ok(keys.has('DELETE /api/admin/people/{personId}'))
    assert.equal(keys.has('GET /api/health'), false)
  })

  test('stored DELETE routes reach the engine surface instead of being filtered out', async (t) => {
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { budgetRequests: 100 })
    storage.updateRun(runId, { phase: 'investigation', status: 'running' })
    storage.upsertEndpoint({
      runId, origin, method: 'DELETE', pathTemplate: '/api/admin/people/:personId', source: 'surface_probe', riskScore: 90,
    })
    storage.upsertEndpoint({
      runId, origin, method: 'GET', pathTemplate: '/api/invoices', source: 'surface_probe', riskScore: 70,
    })

    const execution = new Execution(storage, { deterministicOnly: true })
    await withEnv({ KOVO_DETERMINISTIC_ENGINE: '0' }, () =>
      internals(execution).runEngineInvestigation(storage.run(runId)),
    )

    const started = storage.eventsAfter(runId, 0).find(event => event.kind === 'deterministic_engine.started')
    assert.ok(started, 'the engine surface must be assembled before the disabled engine returns')
    assert.equal(started!.detail?.stored, 2, 'the DELETE route is part of the stored write surface')
  })
})

// Consolidated from tests/v5-recon-cache.test.ts.
describe('recon cache reuse and invalidation', () => {
  // v5.1 recon-cache acceptance: hill-climb iterations may reuse Phase-0 discovery, but never
  // probe/verification results. Covers key invalidation, the hit path (discovery skipped only),
  // cache-file secret hygiene, and clean miss fallback.

  // The fixture Store creates a loopback-seeded project, which requires local-lab consent.

  interface Fixture {
    directory: string
    store: Store
    run: Run
  }

  function makeFixture(): Fixture {
    const directory = mkdtempSync(join(tmpdir(), 'kovo-recon-cache-'))
    const store = new Store(directory)
    const project = store.createProject({
      requestId: randomUUID(),
      name: 'recon-cache test',
      seeds: ['http://127.0.0.1:4100'],
      environment: 'local-lab',
    })
    const created = store.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'recon cache test',
      sourceMode: 'public',
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
      approvedPersonaIds: [],
      budgetUsd: 5,
      budgetRequests: 100,
      maxRpsPerOrigin: 10,
      workerConcurrency: 1,
      workerMaxTurns: 5,
      multiTrialEnabled: false,
    })
    return { directory, store, run: store.run(created.id) }
  }

  function seedSurface(store: Store, run: Run, origin = 'http://127.0.0.1:4100'): void {
    const orders = store.upsertEndpoint({
      runId: run.id,
      origin,
      method: 'GET',
      pathTemplate: '/api/orders',
      source: 'openapi',
      framework: 'express',
      sinkKinds: ['sql'],
      riskScore: 70,
    })
    const order = store.upsertEndpoint({
      runId: run.id,
      origin,
      method: 'GET',
      pathTemplate: '/api/orders/:id',
      source: 'spa_crawl',
      ownershipGuard: 'ownerCheck',
      riskScore: 82,
    })
    store.upsertEndpointParam({
      runId: run.id,
      endpointId: orders.id,
      name: 'q',
      location: 'query',
      source: 'spa_crawl',
    })
    store.upsertEndpointParam({
      runId: run.id,
      endpointId: order.id,
      name: 'id',
      location: 'path',
      isObjectId: true,
      source: 'spa_crawl',
    })
    store.recordResourceSample({
      runId: run.id,
      ownerPersona: 'persona-a',
      resourceKey: 'orderId',
      resourceId: 'ord_abc123',
      origin,
      endpoint: '/api/orders',
      method: 'GET',
      authenticated: true,
    })
    store.recordApiDependency({
      runId: run.id,
      producerEndpointId: orders.id,
      consumerEndpointId: order.id,
      resourceKey: 'orderId',
      personaHandle: 'persona-a',
      observedTransitions: ['list->detail'],
    })
  }

  function keyInputs(overrides: Partial<ReconCacheKeyInputs> = {}): ReconCacheKeyInputs {
    return {
      app: 'acme-saas',
      seed: 42,
      split: 'dev',
      mode: 'grey-box',
      variantHash: 'a1b2c3d4e5f60718',
      ...overrides,
    }
  }

  const personaSessions: CachedPersonaSessionHandle[] = [{
    handle: 'persona-a',
    roleLabel: 'customer (tenant-a)',
    authKind: 'login',
    headerType: 'cookie',
    headerName: null,
    adapter: 'json',
    loginPath: '/login',
    expiresAt: null,
    sessionHandle: 'f'.repeat(24),
  }]

  function capture(fixture: Fixture, options: {
    keyInputs?: ReconCacheKeyInputs
    boundary?: number
    secrets?: Array<{ value: string; placeholder: string }>
    sessions?: CachedPersonaSessionHandle[]
    sourceOrigin?: string
  } = {}) {
    return captureReconSnapshot({
      storage: fixture.store,
      runId: fixture.run.id,
      keyInputs: options.keyInputs ?? keyInputs(),
      sourceOrigin: options.sourceOrigin ?? 'http://127.0.0.1:4100',
      phase0CompletedAt: options.boundary ?? Date.now(),
      observedDurationMs: 1234,
      personaSessions: options.sessions ?? personaSessions,
      secrets: options.secrets ?? [],
      gitSha: 'deadbeefcafe',
    })
  }

  // ---------------------------------------------------------------------------------------------
  // CLI surface
  // ---------------------------------------------------------------------------------------------

  test('CLI: --reuse-recon parses to an absolute directory; --refresh-recon requires it', () => {
    const args = parseRealisticArgs(['--reuse-recon', 'recon-cache', '--refresh-recon'], {})
    assert.equal(args.reuseReconDir, resolve('recon-cache'))
    assert.equal(args.refreshRecon, true)

    const absolute = parseRealisticArgs(['--reuse-recon', '/tmp/recon-cache'], {})
    assert.equal(absolute.reuseReconDir, '/tmp/recon-cache')
    assert.equal(absolute.refreshRecon, false)

    assert.throws(() => parseRealisticArgs(['--refresh-recon'], {}), /--refresh-recon requires --reuse-recon/)
    assert.throws(() => parseRealisticArgs(['--reuse-recon'], {}), /--reuse-recon requires a directory/)
    assert.throws(() => parseRealisticArgs(['--reuse-recon', 'x', '--app', 'nope'], {}), /--app/)
  })

  test('CLI: default meta is inert and opted out', () => {
    const meta = emptyReconCacheMeta()
    assert.equal(meta.requested, false)
    assert.equal(meta.hit, false)
    assert.equal(meta.phase0Skipped, false)
    assert.equal(meta.reconTimeSavedMs, 0)
  })

  // ---------------------------------------------------------------------------------------------
  // Key invalidation
  // ---------------------------------------------------------------------------------------------

  test('key: (app, seed, split, mode, variantHash) all invalidate the cache key', () => {
    const base = reconCacheKey(keyInputs())
    assert.equal(reconCacheKey(keyInputs()), base)
    for (const overrides of [
      { app: 'shopflow' as const },
      { seed: 43 },
      { split: 'held-out' as const },
      { mode: 'white-box' as const },
      { variantHash: 'ffffffffffffffff' },
    ]) {
      assert.notEqual(reconCacheKey(keyInputs(overrides)), base, JSON.stringify(overrides))
    }
    assert.match(reconCachePath('/tmp/cache', keyInputs()), /acme-saas-seed42-dev-grey-box-a1b2c3d4e5f60718\.json$/)
  })

  test('key: variant hash covers briefing surface, login route and persona handles only', () => {
    const base = {
      app: 'acme-saas' as const,
      mode: 'grey-box' as const,
      loginPath: '/login',
      apiReference: [
        { routeKey: 'orders', method: 'GET', path: '/api/orders', params: ['q'] },
        { routeKey: 'order', method: 'GET', path: '/api/orders/:id', params: ['id'] },
      ],
      personaHandles: ['persona-a', 'persona-b'],
    }
    const hash = reconVariantHash(base)
    assert.equal(hash, reconVariantHash({
      ...base,
      // Reordering the reference and handles must not invalidate the cache.
      apiReference: [...base.apiReference].reverse(),
      personaHandles: ['persona-b', 'persona-a'],
    }))
    assert.notEqual(hash, reconVariantHash({ ...base, loginPath: '/auth/login' }))
    assert.notEqual(hash, reconVariantHash({ ...base, personaHandles: ['persona-a'] }))
    assert.notEqual(hash, reconVariantHash({
      ...base,
      apiReference: [...base.apiReference, { routeKey: 'admin', method: 'GET', path: '/api/admin', params: [] }],
    }))
  })

  // ---------------------------------------------------------------------------------------------
  // Hit path: surface seeded, discovery skipped, probing/verification untouched
  // ---------------------------------------------------------------------------------------------

  test('hit: snapshot carries discovery rows and no probe/verification state', () => {
    const fixture = makeFixture()
    try {
      seedSurface(fixture.store, fixture.run)
      const { snapshot, counts } = capture(fixture)
      assert.equal(counts.endpoints, 2)
      assert.equal(counts.endpointParams, 2)
      assert.equal(counts.apiDependencies, 1)
      assert.equal(counts.resourceSamples, 1)
      assert.deepEqual(Object.keys(snapshot.surface).sort(), [
        'apiDependencies', 'endpointParams', 'endpoints', 'resourceSamples', 'surfacePaths',
      ])
      // The snapshot is discovery-only: no findings/facts/specs/exchanges are represented.
      const serialized = JSON.stringify(snapshot)
      for (const forbidden of ['"findings"', '"facts"', '"replaySpecs"', '"replay_specs"', '"brokerExchanges"', '"oracleEvents"']) {
        assert.equal(serialized.includes(forbidden), false, forbidden)
      }
      assert.equal(snapshot.security.secretsIncluded, false)
      assert.equal(snapshot.security.sessionValuesIncluded, false)
    } finally {
      fixture.store.close()
    }
  })

  test('hit: apply seeds a fresh run and closes the Phase-0 gate without findings', () => {
    const source = makeFixture()
    const target = makeFixture()
    try {
      seedSurface(source.store, source.run)
      const { snapshot } = capture(source)
      const applied = applyReconSnapshot({
        storage: target.store,
        runId: target.run.id,
        origin: 'http://127.0.0.1:5099',
        snapshot,
      })
      assert.deepEqual(
        { endpoints: applied.endpoints, params: applied.endpointParams, deps: applied.apiDependencies, samples: applied.resourceSamples },
        { endpoints: 2, params: 2, deps: 1, samples: 1 },
      )

      const run = target.store.run(target.run.id)
      assert.ok(run.phase0CompletedAt, 'phase0CompletedAt gate must be set so the engine skips discovery')

      const detail = target.store.runDetail(target.run.id)
      assert.equal(detail.endpoints.length, 2)
      assert.equal(detail.endpointParams.length, 2)
      assert.equal(detail.findings.length, 0, 'probing/verification are never cached')
      assert.equal(detail.facts.length, 0)
      assert.equal(detail.replaySpecs.length, 0)
      assert.equal(detail.exchangesSummary.length, 0)

      // Origins are rebound to the warm run's ephemeral lab port.
      assert.ok(detail.endpoints.every(ep => ep.origin === 'http://127.0.0.1:5099'))
      assert.ok(target.store.listResourceSamples(target.run.id)
        .every(sample => sample.origin === 'http://127.0.0.1:5099'))
      // Auth/session state is metadata only, so the warm run still has to authenticate for real.
      assert.equal(detail.personas?.length ?? 0, 0)
    } finally {
      source.store.close()
      target.store.close()
    }
  })

  test('capture: rows created after Phase-0 completion are excluded', () => {
    const fixture = makeFixture()
    try {
      seedSurface(fixture.store, fixture.run)
      const boundary = Date.now()
      const later = fixture.store.upsertEndpoint({
        runId: fixture.run.id,
        origin: 'http://127.0.0.1:4100',
        method: 'POST',
        pathTemplate: '/api/investigation-only',
        source: 'surface_probe',
      })
      fixture.store.client.prepare('update endpoints set created_at = ? where id = ?').run(boundary + 10_000, later.id)
      const { snapshot, counts } = capture(fixture, { boundary })
      assert.equal(counts.endpoints, 2)
      assert.equal(snapshot.surface.endpoints.some(ep => ep.pathTemplate === '/api/investigation-only'), false)
    } finally {
      fixture.store.close()
    }
  })

  // ---------------------------------------------------------------------------------------------
  // Security: no secrets in plaintext
  // ---------------------------------------------------------------------------------------------

  test('security: cache files contain no persona password or session value', () => {
    const fixture = makeFixture()
    const cacheDir = mkdtempSync(join(tmpdir(), 'kovo-recon-cache-dir-'))
    try {
      seedSurface(fixture.store, fixture.run)
      const password = 'C4nary-Passw0rd-9f2'
      const cookieValue = 'session=abcd1234efgh5678'
      const { snapshot } = capture(fixture, {
        secrets: [{ value: password, placeholder: '[[persona-password]]' }],
      })
      const path = writeReconCache(cacheDir, keyInputs(), snapshot)
      const text = readFileSync(path, 'utf8')
      assert.equal(text.includes(password), false)
      assert.equal(text.includes(cookieValue), false)
      assert.equal(/"value"\s*:/i.test(JSON.stringify(snapshot.auth)), false)
      assert.equal(/"cookie"\s*:/i.test(JSON.stringify(snapshot.auth)), false)
      assert.equal(/"token"\s*:/i.test(JSON.stringify(snapshot.auth)), false)
      assert.equal(statSync(path).mode & 0o077, 0)
      assert.equal(statSync(cacheDir).mode & 0o077, 0)

      // A digest identifying the session surface is fine and is not the credential itself.
      assert.equal(snapshot.auth.length, 1)
      assert.equal(snapshot.auth[0]!.sessionHandle, 'f'.repeat(24))
    } finally {
      fixture.store.close()
    }
  })

  test('security: registered secrets are redacted out of cached rows before write', () => {
    const fixture = makeFixture()
    const cacheDir = mkdtempSync(join(tmpdir(), 'kovo-recon-cache-redact-'))
    try {
      const password = 'Leak-Me-Passw0rd-42'
      fixture.store.upsertEndpoint({
        runId: fixture.run.id,
        origin: 'http://127.0.0.1:4100',
        method: 'GET',
        pathTemplate: `/api/leak/${password}`,
        source: 'surface_probe',
      })
      const { snapshot } = capture(fixture, {
        secrets: [{ value: password, placeholder: '[[persona-password]]' }],
      })
      const serialized = JSON.stringify(snapshot)
      assert.equal(serialized.includes(password), false)
      assert.ok(serialized.includes('[[persona-password]]'))
      const path = writeReconCache(cacheDir, keyInputs(), snapshot)
      assert.equal(readFileSync(path, 'utf8').includes(password), false)
    } finally {
      fixture.store.close()
    }
  })

  test('security: validation rejects hand-written auth secret material', () => {
    const fixture = makeFixture()
    try {
      seedSurface(fixture.store, fixture.run)
      const { snapshot } = capture(fixture)
      const tampered = {
        ...snapshot,
        auth: [{ ...snapshot.auth[0]!, value: 'leaked-cookie-value' }],
      }
      assert.match(validateReconCacheFile(tampered, keyInputs()) ?? '', /secret material/)
    } finally {
      fixture.store.close()
    }
  })

  // ---------------------------------------------------------------------------------------------
  // Miss fallback
  // ---------------------------------------------------------------------------------------------

  test('miss: absent, corrupt, mismatched and tampered snapshots fall back cleanly', () => {
    const fixture = makeFixture()
    const cacheDir = mkdtempSync(join(tmpdir(), 'kovo-recon-cache-miss-'))
    try {
      seedSurface(fixture.store, fixture.run)
      const { snapshot } = capture(fixture)

      const absent = readReconCache(cacheDir, keyInputs())
      assert.equal(absent.hit, false)
      assert.match(absent.reason, /no snapshot/)

      const path = writeReconCache(cacheDir, keyInputs(), snapshot)
      assert.equal(readReconCache(cacheDir, keyInputs()).hit, true)

      // Same file, different seed => miss (never reuse another cell's surface).
      const otherSeed = readReconCache(cacheDir, keyInputs({ seed: 43 }))
      assert.equal(otherSeed.hit, false)

      writeFileSync(path, '{not json')
      const corrupt = readReconCache(cacheDir, keyInputs())
      assert.equal(corrupt.hit, false)
      assert.match(corrupt.reason, /not valid JSON/)

      writeReconCache(cacheDir, keyInputs(), snapshot)
      const tampered: ReconCacheFile = {
        ...snapshot,
        surface: {
          ...snapshot.surface,
          endpoints: snapshot.surface.endpoints.map(ep => ({ ...ep, pathTemplate: '/api/evil' })),
        },
      }
      writeFileSync(path, `${JSON.stringify(tampered, null, 2)}\n`)
      const checksum = readReconCache(cacheDir, keyInputs())
      assert.equal(checksum.hit, false)
      assert.match(checksum.reason, /checksum mismatch/)

      // Format drift also misses instead of crashing.
      const stale = { ...snapshot, format: RECON_CACHE_FORMAT + 1 }
      writeFileSync(path, `${JSON.stringify(stale, null, 2)}\n`)
      const format = readReconCache(cacheDir, keyInputs())
      assert.equal(format.hit, false)
      assert.match(format.reason, /format/)
    } finally {
      fixture.store.close()
    }
  })

  test('miss: refresh path ignores a valid snapshot without throwing', () => {
    const fixture = makeFixture()
    const cacheDir = mkdtempSync(join(tmpdir(), 'kovo-recon-cache-refresh-'))
    try {
      seedSurface(fixture.store, fixture.run)
      const { snapshot } = capture(fixture)
      writeReconCache(cacheDir, keyInputs(), snapshot)
      // The harness only reads the cache when refresh is off; the read itself stays valid.
      assert.equal(readReconCache(cacheDir, keyInputs()).hit, true)
    } finally {
      fixture.store.close()
    }
  })

  // ---------------------------------------------------------------------------------------------
  // Surface affirmation (real GET replay, no probe payloads)
  // ---------------------------------------------------------------------------------------------

  test('surface paths: only query-free, payload-free app paths are replayable', () => {
    assert.equal(surfaceReplayPath('/api/orders?q=1'), '/api/orders')
    assert.equal(surfaceReplayPath('/api/orders/ord_123'), '/api/orders/ord_123')
    assert.equal(surfaceReplayPath('/.kovo-cal-abc123'), null)
    assert.equal(surfaceReplayPath('/rest/.kovo-cal-abc123'), null)
    assert.equal(surfaceReplayPath('/api/leak/[[persona-password]]'), null)
    assert.equal(surfaceReplayPath('/api/<script>alert(1)</script>'), null)
    assert.equal(surfaceReplayPath('https://elsewhere.example/steal'), null)
    assert.equal(surfaceReplayPath('//evil.example/path'), null)
  })

  test('surface affirmation: replays cached GET paths and reports counts', async () => {
    const hits: string[] = []
    const server = createServer((req, res) => {
      hits.push(`${req.method} ${req.url}`)
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end('ok')
    })
    await new Promise<void>(resolveListen => server.listen(0, '127.0.0.1', resolveListen))
    try {
      const address = server.address()
      assert.ok(address && typeof address === 'object')
      const origin = `http://127.0.0.1:${address.port}`
      const result = await replayReconSurface({
        origin,
        paths: ['/api/orders?q=1', '/api/users', '/api/users', '/.kovo-cal-x', '/api/%3Cscript%3E'],
      })
      assert.deepEqual(result, { attempted: 3, completed: 3, failed: 0 })
      assert.deepEqual(hits.sort(), ['GET /api/%3Cscript%3E', 'GET /api/orders', 'GET /api/users'])
    } finally {
      await new Promise<void>(resolveClose => server.close(() => resolveClose()))
    }
  })
})

// Consolidated from tests/v5-run-snapshot.test.ts.
describe('run snapshot and resume', () => {
  // v5.1 snapshot/resume acceptance tests.
  //
  // Covers the checkpoint contract without booting a lab app: capture -> resume round-trip keeps
  // findings/facts/specs/counters, origins/ports are rebound, persona credentials are re-created
  // for fresh sessions, version/age/held-out guards fail fast, snapshot files are owner-only and
  // contain no secrets, and resume re-opens the run at investigation (Phase-0 never re-runs).

  const OLD_ORIGIN = 'http://127.0.0.1:4100'
  const NEW_ORIGIN = 'http://127.0.0.1:5200'
  const OLD_CANARY = 'http://127.0.0.1:4300'
  const NEW_CANARY = 'http://127.0.0.1:5400'
  const PASSWORD = 'persona-super-secret-42'

  interface Fixture {
    root: string
    dataDir: string
    snapshotDir: string
    storage: Store
    runId: string
    projectId: string
    personaHandle: string
    personaId: string
    candidate: Candidate
    counts: {
      endpoints: number
      facts: number
      findings: number
      replaySpecs: number
      chainSteps: number
      coverageEntries: number
      brokerExchanges: number
      boardMessages: number
      secondOrderCanaries: number
    }
  }

  function temporaryRoot(): string {
    return mkdtempSync(join(tmpdir(), 'kovo-snapshot-'))
  }

  function seedFixture(): Fixture {
    const root = temporaryRoot()
    const dataDir = join(root, 'cold-data')
    const snapshotDir = join(root, 'snapshot')
    const storage = new Store(dataDir)
    const project = storage.createProject({
      requestId: randomUUID(),
      name: 'snapshot fixture',
      seeds: [OLD_ORIGIN],
      environment: 'local-lab',
    })
    const persona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId: project.id,
      handle: 'persona_a',
      roleLabel: 'owner',
      originAllowlist: [OLD_ORIGIN],
      authKind: 'login',
      loginConfig: {
        adapter: 'json',
        email: 'persona-a@example.test',
        loginUrl: `${OLD_ORIGIN}/api/login`,
      },
      secret: PASSWORD,
      canaryMarkers: ['canary-a'],
    })
    const candidate: Candidate = {
      id: 'asset-1',
      origin: OLD_ORIGIN,
      source: 'fixture',
      thirdParty: false,
    }
    const runId = randomUUID()
    const createdAt = Date.now() - 240_000
    storage.client.prepare(
      'insert into runs (id, project_id, workspace_id, original_goal, goal, goal_revision, scope_revision, '
      + 'coordinator_id, phase, status, source_mode, capability_tier, approval_policy, approved_endpoint_patterns, '
      + 'approved_persona_ids, round_no, budget_usd, budget_requests, spent_usd, spent_tokens, spent_requests, '
      + 'turns_used, max_rps_per_origin, worker_concurrency, worker_max_turns, dynamic_step_budget, '
      + 'multi_trial_enabled, phase0_completed_at, review_plan, candidates, approved, created_at) '
      + 'values (?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?, 2, ?, ?, ?, 2, 5, 2000, 0.42, 100, 7, 3, 10, 4, 30, 48, 1, ?, null, ?, ?, ?)',
    ).run(
      runId,
      project.id,
      storage.workspace.id,
      'snapshot fixture goal',
      'snapshot fixture goal',
      'coordinator',
      'investigation',
      'running',
      'public',
      'auto_review',
      '[]',
      JSON.stringify([persona.id]),
      Date.now() - 60_000,
      JSON.stringify([candidate]),
      JSON.stringify([candidate.id]),
      createdAt,
    )
    const run = storage.run(runId)
    const worker = storage.makeWorker(run, 'investigation', candidate, 'fixture assignment', 'fixture objective')

    storage.upsertEndpoint({
      runId,
      origin: OLD_ORIGIN,
      method: 'GET',
      pathTemplate: '/api/orders/:id',
      source: 'surface_probe',
      riskScore: 72,
    })
    storage.upsertEndpoint({
      runId,
      origin: OLD_ORIGIN,
      method: 'POST',
      pathTemplate: '/api/orders',
      source: 'surface_probe',
      riskScore: 60,
    })

    const factId = randomUUID()
    storage.client.prepare(
      'insert into facts (id, run_id, assignment_id, scope_revision, goal_revision, kind, origin, summary, data, '
      + 'source_origins, evidence_ids, exchange_ids, tainted, cold_since_round, digest_id, created_at) '
      + 'values (?, ?, ?, 0, 0, ?, ?, ?, ?, ?, ?, ?, 0, null, null, ?)',
    ).run(
      factId, runId, worker.id, 'det_lead', OLD_ORIGIN,
      `Differential signal at ${OLD_ORIGIN}/api/orders/7`,
      JSON.stringify({ url: `${OLD_ORIGIN}/api/orders/7`, note: 'lead only' }),
      JSON.stringify([OLD_ORIGIN]), '[]', '[]', Date.now(),
    )

    const findingId = randomUUID()
    storage.client.prepare(
      'insert into findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, replay_spec_id, '
      + 'source_origins, verification_tier, fingerprint_hash, superseded_by_finding_id, counterevidence, '
      + 'confidence_rationale, severity_change_conditions, code_locations, finding) '
      + 'values (?, ?, ?, 0, ?, ?, ?, null, ?, ?, null, null, null, null, null, null, ?)',
    ).run(
      findingId, runId, candidate.id, 'bola', 'case-1', 'multi_step_chain',
      JSON.stringify([OLD_ORIGIN]), 'runtime_confirmed',
      JSON.stringify({ id: 'finding-1', title: 'Cross-tenant order read', endpoint: `${OLD_ORIGIN}/api/orders/7` }),
    )
    storage.client.prepare(
      'insert into findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, replay_spec_id, '
      + 'source_origins, verification_tier, fingerprint_hash, superseded_by_finding_id, counterevidence, '
      + 'confidence_rationale, severity_change_conditions, code_locations, finding) '
      + 'values (?, ?, ?, 0, ?, ?, ?, null, ?, ?, null, null, null, null, null, null, ?)',
    ).run(
      randomUUID(), runId, candidate.id, 'hsts', 'case-2', 'baseline_check',
      JSON.stringify([OLD_ORIGIN]), 'static_verified',
      JSON.stringify({ id: 'finding-2', title: 'Static header proof', endpoint: `${OLD_ORIGIN}/` }),
    )

    const stepId = randomUUID()
    storage.client.prepare(
      'insert into chain_steps (id, run_id, goal_revision, scope_revision, seq, title, hypothesis, category, priority, '
      + 'target_asset_ids, skills, depends_on_fact_ids, depends_on_step_ids, status, assigned_worker_id, '
      + 'specialist_profile, trial_group_id, trial_index, source_origins, created_at, updated_at) '
      + 'values (?, ?, 0, 0, 1, ?, ?, ?, 80, ?, ?, ?, ?, ?, null, null, null, 0, ?, ?, ?)',
    ).run(
      stepId, runId, 'Verify BOLA on orders', `Replay the cross-tenant order read at ${OLD_ORIGIN}`,
      'broken-access-control', JSON.stringify([candidate.id]), '[]', JSON.stringify([factId]), '[]',
      'ready', JSON.stringify([OLD_ORIGIN]), Date.now(), Date.now(),
    )

    const specId = randomUUID()
    storage.client.prepare(
      'insert into replay_specs (id, run_id, finding_id, assignment_id, scope_revision, goal_revision, spec, '
      + 'spec_sha256, source_origins, attempt_count, verified_inline, last_verification_diff, created_at) '
      + 'values (?, ?, ?, ?, 0, 0, ?, ?, ?, 1, 0, null, ?)',
    ).run(
      specId, runId, findingId, worker.id,
      JSON.stringify({
        kind: 'single_request',
        title: 'Cross-tenant order read',
        origin: OLD_ORIGIN,
        targetOrigin: OLD_ORIGIN,
        request: { method: 'GET', pathAndQuery: '/api/orders/7', origin: OLD_ORIGIN },
      }),
      'spec-sha',
      JSON.stringify([OLD_ORIGIN]),
      Date.now(),
    )

    storage.client.prepare(
      'insert into coverage_entries (id, run_id, scope_revision, goal_revision, origin, category, status, summary, '
      + 'enforcing_control, proof_gap_reason, linked_finding_id, assignment_id, updated_at) '
      + 'values (?, ?, 0, 0, ?, ?, ?, ?, null, null, null, ?, ?)',
    ).run(randomUUID(), runId, OLD_ORIGIN, 'broken-access-control', 'reported', 'checked', worker.id, Date.now())

    storage.client.prepare(
      'insert into second_order_canaries (id, run_id, assignment_id, marker, injected_origin, injected_endpoint, '
      + 'injected_param, injected_persona, surfaced_origin, surfaced_endpoint, surfaced_persona, surfaced_exchange_id, '
      + 'status, created_at, surfaced_at) '
      + 'values (?, ?, ?, ?, ?, ?, ?, ?, null, null, null, null, ?, ?, null)',
    ).run(
      randomUUID(), runId, worker.id, 'kovo-canary-2nd-fixture', OLD_ORIGIN, '/api/orders',
      'note', 'persona_a', 'planted', Date.now(),
    )

    storage.client.prepare(
      'insert into broker_exchanges (id, run_id, assignment_id, scope_revision, origin, final_origin, redirect_origins, '
      + 'method, path_and_query, persona_handle, status, media_type, req_headers, resp_headers, body_preview, '
      + 'body_artifact_id, body_sha256, secret_matches, duration_ms, created_at) '
      + 'values (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, null, ?, ?, 12, ?)',
    ).run(
      randomUUID(), runId, worker.id, OLD_ORIGIN, OLD_ORIGIN, JSON.stringify([OLD_ORIGIN]),
      'POST', '/api/orders', 'persona_a', 201, 'application/json',
      JSON.stringify({ host: '127.0.0.1:4100', authorization: '[redacted]' }),
      JSON.stringify({ location: `${OLD_ORIGIN}/api/orders/7` }),
      '{"id":7}', 'body-sha', '[]', Date.now(),
    )

    storage.client.prepare(
      'insert into board_members (id, run_id, handle, role, specialist_profile, session_id, active_assignment_id, '
      + 'state, role_affinity, last_read_seq, turns_used, posts_count, peer_hops_used, scope_revision, goal_revision, '
      + 'source_origins, created_at, updated_at) '
      + 'values (?, ?, ?, ?, null, ?, ?, ?, null, 0, 1, 1, 0, 0, 0, ?, ?, ?)',
    ).run(
      randomUUID(), runId, 'bola', 'specialist', randomUUID(), worker.id, 'working',
      JSON.stringify([OLD_ORIGIN]), Date.now(), Date.now(),
    )

    const counts = {
      endpoints: 2,
      facts: 1,
      findings: 2,
      replaySpecs: 1,
      chainSteps: 1,
      coverageEntries: 1,
      brokerExchanges: 1,
      boardMessages: 0,
      secondOrderCanaries: 1,
    }
    return {
      root,
      dataDir,
      snapshotDir,
      storage,
      runId,
      projectId: project.id,
      personaHandle: persona.handle,
      personaId: persona.id,
      candidate,
      counts,
    }
  }

  function countRows(storage: Store, table: string, runId: string): number {
    const row = storage.client.prepare(`select count(*) as c from ${table} where run_id = ?`).get(runId) as { c?: number }
    return Number(row?.c ?? 0)
  }

  function capture(fixture: Fixture) {
    return captureRunSnapshot({
      storage: fixture.storage,
      snapshotDir: fixture.snapshotDir,
      checkpoint: 'post-floor',
      target: {
        app: 'acme-saas',
        seed: 1,
        seedSet: 'dev',
        mode: 'grey-box',
        origin: OLD_ORIGIN,
        loginPath: '/api/login',
        canaryBaseUrls: [OLD_CANARY],
        projectId: fixture.projectId,
        runId: fixture.runId,
      },
      gitSha: 'deadbeefcafe',
      secrets: [{ value: PASSWORD, placeholder: '[[persona-password]]' }],
    })
  }

  function resumeStore(fixture: Fixture): Store {
    const target = join(fixture.root, 'resume-data')
    copySnapshotDatabase({ snapshotDir: fixture.snapshotDir, targetDir: target })
    return new Store(target)
  }

  // ---------------------------------------------------------------------------------------------
  // CLI flags
  // ---------------------------------------------------------------------------------------------

  test('CLI: snapshot flags parse and are mutually exclusive with conflicting modes', () => {
    const args = parseRealisticArgs([
      '--app', 'acme-saas', '--seed', '1',
      '--snapshot-after-floor', '/tmp/snap',
    ], {})
    assert.equal(args.snapshotAfterFloorDir, '/tmp/snap')
    assert.equal(args.resumeSnapshotDir, undefined)
    assert.equal(args.snapshotMaxAgeMs, DEFAULT_SNAPSHOT_MAX_AGE_MS)
    assert.equal(args.snapshotRefresh, false)
    assert.equal(args.allowHeldoutSnapshot, false)

    const resume = parseRealisticArgs([
      '--app', 'acme-saas', '--seed', '1', '--resume-snapshot', '/tmp/snap',
      '--snapshot-max-age-ms', '60000', '--allow-heldout-snapshot',
    ], {})
    assert.equal(resume.resumeSnapshotDir, '/tmp/snap')
    assert.equal(resume.snapshotMaxAgeMs, 60_000)
    assert.equal(resume.allowHeldoutSnapshot, true)

    assert.throws(() => parseRealisticArgs(['--resume-snapshot', '/tmp/snap', '--no-llm'], {}), /live agentic model/)
    assert.throws(() => parseRealisticArgs(['--snapshot-after-floor', '/tmp/a', '--resume-snapshot', '/tmp/b'], {}), /not both/)
    assert.throws(() => parseRealisticArgs(['--snapshot-refresh'], {}), /requires --snapshot-after-floor/)
    assert.throws(() => parseRealisticArgs(['--resume-snapshot', '/tmp/a', '--reuse-recon', '/tmp/b'], {}), /drop --reuse-recon/)
  })

  // ---------------------------------------------------------------------------------------------
  // Round-trip
  // ---------------------------------------------------------------------------------------------

  test('capture -> resume preserves findings/facts/specs/counters and rebinds origins', () => {
    const fixture = seedFixture()
    const source = fixture.storage
    try {
      const result = capture(fixture)
      assert.equal(result.counts.endpoints, fixture.counts.endpoints)
      assert.equal(result.counts.facts, fixture.counts.facts)
      assert.equal(result.counts.detLeads, 1)
      assert.equal(result.counts.findings, fixture.counts.findings)
      assert.equal(result.counts.runtimeConfirmed, 1)
      assert.equal(result.counts.staticVerified, 1)
      assert.equal(result.counts.replaySpecs, fixture.counts.replaySpecs)
      assert.equal(result.counts.chainSteps, fixture.counts.chainSteps)
      assert.equal(result.counts.coverageEntries, fixture.counts.coverageEntries)
      assert.equal(result.counts.brokerExchanges, fixture.counts.brokerExchanges)
      assert.equal(result.counts.secondOrderCanaries, fixture.counts.secondOrderCanaries)
      assert.equal(result.snapshot.coordinator.plannerRoundIdx, 2)
      assert.equal(result.snapshot.coordinator.scopeRevision, 0)
      assert.ok(result.snapshot.coordinator.virtualElapsedMs >= 200_000)
      assert.equal(result.snapshot.versions.dbMigrationVersion, currentDbMigrationVersion())
      assert.equal(result.snapshot.versions.snapshotSchemaVersion, SNAPSHOT_SCHEMA_VERSION)

      const loaded = readRunSnapshot(fixture.snapshotDir)
      const target = loaded.target
      target.canaryBaseUrls = [OLD_CANARY]
      const resumed = resumeStore(fixture)
      try {
        const applied = applyRunSnapshot({
          storage: resumed,
          snapshot: loaded.snapshot,
          target,
          newOrigin: NEW_ORIGIN,
          newCanaryBaseUrls: [NEW_CANARY],
          personaCredentials: [{
            handle: fixture.personaHandle,
            email: 'persona-a@example.test',
            password: PASSWORD,
          }],
        })
        assert.equal(applied.phase0Skipped, true)
        assert.ok(applied.skippedMs >= 200_000)
        assert.ok(applied.origins.rowsUpdated > 0)
        assert.equal(applied.personaSessionsRebound, 1)

        assert.equal(countRows(resumed, 'endpoints', fixture.runId), fixture.counts.endpoints)
        assert.equal(countRows(resumed, 'facts', fixture.runId), fixture.counts.facts)
        assert.equal(countRows(resumed, 'findings', fixture.runId), fixture.counts.findings)
        assert.equal(countRows(resumed, 'replay_specs', fixture.runId), fixture.counts.replaySpecs)
        assert.equal(countRows(resumed, 'chain_steps', fixture.runId), fixture.counts.chainSteps)
        assert.equal(countRows(resumed, 'coverage_entries', fixture.runId), fixture.counts.coverageEntries)
        assert.equal(countRows(resumed, 'broker_exchanges', fixture.runId), fixture.counts.brokerExchanges)
        assert.equal(countRows(resumed, 'second_order_canaries', fixture.runId), fixture.counts.secondOrderCanaries)

        const run = resumed.run(fixture.runId)
        assert.equal(run.phase, 'investigation')
        assert.equal(run.status, 'running')
        assert.ok(run.phase0CompletedAt)
        assert.equal(run.spentUsd, 0.42)
        assert.equal(run.roundNo, 2)

        const endpointOrigins = resumed.client.prepare('select origin from endpoints where run_id = ?').all(fixture.runId) as Array<{ origin: string }>
        assert.deepEqual(endpointOrigins.map(row => row.origin), [NEW_ORIGIN, NEW_ORIGIN])
        const fact = resumed.client.prepare('select origin, source_origins, summary, data from facts where run_id = ?').get(fixture.runId) as {
          origin: string; source_origins: string; summary: string; data: string
        }
        assert.equal(fact.origin, NEW_ORIGIN)
        assert.ok(!fact.source_origins.includes(OLD_ORIGIN))
        assert.ok(!fact.summary.includes(OLD_ORIGIN))
        assert.ok(!fact.data.includes(OLD_ORIGIN))
        const spec = resumed.client.prepare('select spec, source_origins from replay_specs where run_id = ?').get(fixture.runId) as {
          spec: string; source_origins: string
        }
        assert.ok(!spec.spec.includes(OLD_ORIGIN))
        assert.ok(spec.spec.includes(NEW_ORIGIN))
        assert.ok(!spec.source_origins.includes(OLD_ORIGIN))

        const exchange = resumed.client.prepare('select origin, final_origin, redirect_origins, req_headers, resp_headers from broker_exchanges where run_id = ?').get(fixture.runId) as Record<string, string>
        assert.equal(exchange.origin, NEW_ORIGIN)
        assert.equal(exchange.final_origin, NEW_ORIGIN)
        assert.ok(!exchange.redirect_origins.includes(OLD_ORIGIN))
        assert.ok(!exchange.req_headers.includes('127.0.0.1:4100'))
        assert.ok(!exchange.resp_headers.includes(OLD_ORIGIN))

        const canary = resumed.client.prepare('select injected_origin from second_order_canaries where run_id = ?').get(fixture.runId) as { injected_origin: string }
        assert.equal(canary.injected_origin, NEW_ORIGIN)

        const board = resumed.client.prepare('select state, active_assignment_id, source_origins from board_members where run_id = ?').get(fixture.runId) as {
          state: string; active_assignment_id: string | null; source_origins: string
        }
        assert.equal(board.state, 'waiting')
        assert.equal(board.active_assignment_id, null)
        assert.ok(!board.source_origins.includes(OLD_ORIGIN))

        const resumedEvent = resumed.eventsAfter(fixture.runId, 0, 500).find(event => event.kind === 'snapshot.resumed')
        assert.ok(resumedEvent)
        assert.ok(String(resumedEvent.detail.skippedMs).length > 0)
      } finally {
        resumed.close()
      }
    } finally {
      source.close()
      rmSync(fixture.root, { recursive: true, force: true })
    }
  })

  test('resume re-creates persona credentials for fresh login sessions (mock)', () => {
    const fixture = seedFixture()
    try {
      capture(fixture)
      const resumed = resumeStore(fixture)
      try {
        const loaded = readRunSnapshot(fixture.snapshotDir)
        const target = { ...loaded.target, canaryBaseUrls: [OLD_CANARY] }
        applyRunSnapshot({
          storage: resumed,
          snapshot: loaded.snapshot,
          target,
          newOrigin: NEW_ORIGIN,
          newCanaryBaseUrls: [NEW_CANARY],
          personaCredentials: [{
            handle: fixture.personaHandle,
            email: 'persona-a@example.test',
            password: PASSWORD,
          }],
        })
        const credentialDir = join(resumed.directory, 'credentials')
        const files = readdirSync(credentialDir)
        const secretFile = files.find(name => name.startsWith('persona-') && !name.endsWith('.session'))
        assert.ok(secretFile, `expected a persona credential file, got ${files.join(', ')}`)
        assert.ok(!files.some(name => name.endsWith('.session')), 'resume must not trust a stale session file')
        const secretPath = join(credentialDir, secretFile!)
        assert.equal(statSync(secretPath).mode & 0o777, 0o600)
        const body = JSON.parse(readFileSync(secretPath, 'utf8')) as { email: string; password: string }
        assert.equal(body.password, PASSWORD)
        const resolved = resolveRunPersonas(resumed, fixture.projectId, [fixture.personaId])
        assert.equal(resolved.get(fixture.personaHandle)?.secret, PASSWORD)
        assert.equal(resolved.get(fixture.personaHandle)?.session, null)
      } finally {
        resumed.close()
      }
    } finally {
      fixture.storage.close()
      rmSync(fixture.root, { recursive: true, force: true })
    }
  })

  // ---------------------------------------------------------------------------------------------
  // Fail-fast guards
  // ---------------------------------------------------------------------------------------------

  test('schema/tool-contract mismatch fails fast with SNAPSHOT_INCOMPATIBLE', () => {
    const fixture = seedFixture()
    try {
      capture(fixture)
      const loaded = readRunSnapshot(fixture.snapshotDir)
      loaded.snapshot.versions.snapshotSchemaVersion = SNAPSHOT_SCHEMA_VERSION + 1
      assert.throws(
        () => assertSnapshotUsable(loaded, { heldOut: false, allowHeldOut: false }),
        (error: unknown) => error instanceof SnapshotError && error.code === 'SNAPSHOT_INCOMPATIBLE',
      )
      const tool = readRunSnapshot(fixture.snapshotDir)
      tool.snapshot.versions.toolContractVersion = 'v0'
      assert.throws(
        () => assertSnapshotUsable(tool, { heldOut: false, allowHeldOut: false }),
        (error: unknown) => error instanceof SnapshotError && error.code === 'SNAPSHOT_INCOMPATIBLE',
      )
    } finally {
      fixture.storage.close()
      rmSync(fixture.root, { recursive: true, force: true })
    }
  })

  test('corrupt checksum fails fast with SNAPSHOT_CORRUPT', () => {
    const fixture = seedFixture()
    try {
      capture(fixture)
      const path = join(fixture.snapshotDir, 'snapshot.json')
      const body = JSON.parse(readFileSync(path, 'utf8')) as { counts: { facts: number } }
      body.counts.facts = 999
      writeFileSync(path, JSON.stringify(body))
      assert.throws(
        () => readRunSnapshot(fixture.snapshotDir),
        (error: unknown) => error instanceof SnapshotError && error.code === 'SNAPSHOT_CORRUPT',
      )
    } finally {
      fixture.storage.close()
      rmSync(fixture.root, { recursive: true, force: true })
    }
  })

  test('salted held-out checkpoints are refused unless the operator opts in', () => {
    const fixture = seedFixture()
    try {
      capture(fixture)
      const loaded = readRunSnapshot(fixture.snapshotDir)
      loaded.target.seedSet = 'held-out'
      assert.throws(
        () => assertSnapshotUsable(loaded, { heldOut: true, allowHeldOut: false }),
        (error: unknown) => error instanceof SnapshotError && error.code === 'SNAPSHOT_HELDOUT_REFUSED',
      )
      const usable = assertSnapshotUsable(loaded, { heldOut: true, allowHeldOut: true })
      assert.ok(usable.ageMs >= 0)
    } finally {
      fixture.storage.close()
      rmSync(fixture.root, { recursive: true, force: true })
    }
  })

  test('seed-set mismatch fails fast', () => {
    const fixture = seedFixture()
    try {
      capture(fixture)
      const loaded = readRunSnapshot(fixture.snapshotDir)
      loaded.target.seedSet = 'held-out'
      assert.throws(
        () => assertSnapshotUsable(loaded, { heldOut: false, allowHeldOut: true }),
        (error: unknown) => error instanceof SnapshotError && error.code === 'SNAPSHOT_INCOMPATIBLE',
      )
    } finally {
      fixture.storage.close()
      rmSync(fixture.root, { recursive: true, force: true })
    }
  })

  test('snapshot age expiry fails fast with SNAPSHOT_EXPIRED', () => {
    const fixture = seedFixture()
    try {
      capture(fixture)
      const loaded = readRunSnapshot(fixture.snapshotDir)
      loaded.target.capturedAt = Date.now() - DEFAULT_SNAPSHOT_MAX_AGE_MS - 1_000
      assert.throws(
        () => assertSnapshotUsable(loaded, { heldOut: false, allowHeldOut: false }),
        (error: unknown) => error instanceof SnapshotError && error.code === 'SNAPSHOT_EXPIRED',
      )
      const fresh = assertSnapshotUsable(loaded, {
        heldOut: false, allowHeldOut: false, maxAgeMs: DEFAULT_SNAPSHOT_MAX_AGE_MS * 10,
      })
      assert.ok(fresh.ageMs > DEFAULT_SNAPSHOT_MAX_AGE_MS)
    } finally {
      fixture.storage.close()
      rmSync(fixture.root, { recursive: true, force: true })
    }
  })

  // ---------------------------------------------------------------------------------------------
  // Security
  // ---------------------------------------------------------------------------------------------

  test('snapshot files are owner-only and contain no cookies, session values or secrets', () => {
    const fixture = seedFixture()
    try {
      capture(fixture)
      const modes = snapshotFileModes(fixture.snapshotDir)
      assert.equal(modes['.'], 0o700)
      assert.equal(modes['kovo.sqlite'], 0o600)
      assert.equal(modes['snapshot.json'], 0o600)
      assert.equal(modes['target.json'], 0o600)

      const snapshotBody = readFileSync(join(fixture.snapshotDir, 'snapshot.json'), 'utf8')
      const targetBody = readFileSync(join(fixture.snapshotDir, 'target.json'), 'utf8')
      for (const body of [snapshotBody, targetBody]) {
        assert.ok(!body.includes(PASSWORD))
        assert.ok(!/"(?:cookie|set-cookie|authorization|password|token|bearer)"\s*:/i.test(body))
        assert.ok(!body.includes('kovo-canary-'))
      }
      // The DB copy only holds rows the engine already redacted; the persona password never
      // reaches the run database at all.
      const dbBytes = readFileSync(join(fixture.snapshotDir, 'kovo.sqlite'))
      assert.equal(dbBytes.includes(Buffer.from(PASSWORD)), false)
      assert.ok(existsSync(join(fixture.snapshotDir, 'target.json')))
    } finally {
      fixture.storage.close()
      rmSync(fixture.root, { recursive: true, force: true })
    }
  })

  test('capture redacts a registered secret that leaks into the rehydration spec', () => {
    const fixture = seedFixture()
    try {
      const secret = 'leaky-secret-value-77'
      const unsafeDir = join(fixture.root, 'unsafe-snapshot')
      const result = captureRunSnapshot({
        storage: fixture.storage,
        snapshotDir: unsafeDir,
        checkpoint: 'post-floor',
        target: {
          app: secret,
          seed: 1,
          seedSet: 'dev',
          mode: 'grey-box',
          origin: OLD_ORIGIN,
          loginPath: '/api/login',
          canaryBaseUrls: [OLD_CANARY],
          projectId: fixture.projectId,
          runId: fixture.runId,
        },
        gitSha: 'deadbeefcafe',
        secrets: [{ value: secret, placeholder: '[[secret]]' }],
      })
      assert.equal(result.target.app, '[[secret]]')
      const body = readFileSync(join(unsafeDir, 'target.json'), 'utf8')
      assert.ok(!body.includes(secret))
      assert.ok(body.includes('[[secret]]'))
    } finally {
      fixture.storage.close()
      rmSync(fixture.root, { recursive: true, force: true })
    }
  })

  test('resume does not re-run Phase-0: phase gate is preserved and no discovery is recorded', () => {
    const fixture = seedFixture()
    try {
      const captured = capture(fixture)
      const loaded = readRunSnapshot(fixture.snapshotDir)
      const resumed = resumeStore(fixture)
      try {
        const applied = applyRunSnapshot({
          storage: resumed,
          snapshot: loaded.snapshot,
          target: { ...loaded.target, canaryBaseUrls: [OLD_CANARY] },
          newOrigin: NEW_ORIGIN,
          newCanaryBaseUrls: [NEW_CANARY],
          personaCredentials: [{
            handle: fixture.personaHandle,
            email: 'persona-a@example.test',
            password: PASSWORD,
          }],
        })
        assert.equal(applied.phase0Skipped, true)
        assert.equal(applied.skippedMs, captured.snapshot.coordinator.virtualElapsedMs)
        const run = resumed.run(fixture.runId)
        assert.equal(run.phase0CompletedAt, captured.snapshot.coordinator.phase0CompletedAt)
        assert.equal(run.phase, 'investigation')
        assert.equal(run.status, 'running')
        const events = resumed.eventsAfter(fixture.runId, 0, 500)
        assert.equal(events.some(event => event.kind.startsWith('phase0.')), false)
        assert.equal(events.some(event => event.kind === 'discovery.started'), false)
      } finally {
        resumed.close()
      }
    } finally {
      fixture.storage.close()
      rmSync(fixture.root, { recursive: true, force: true })
    }
  })
})

// Consolidated from tests/v5-security-auth2.test.ts.
describe('credential scope and form-login guards', () => {
  // Loopback credential targets are a local-lab feature; the store validates seeds against it.

  const targetOrigin = 'https://app.example.com'

  function makeStorage(t: { after(fn: () => void): void }): Store {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-sec2-auth-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = new Store(dir)
    t.after(() => storage.close())
    return storage
  }

  function createPersona(
    storage: Store,
    overrides: {
      handle: string
      originAllowlist: string[]
      adapter: 'json' | 'form' | 'clerk'
      loginUrl?: string
      email?: string
      environment?: 'public' | 'local-lab'
    },
  ) {
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: `sec2 ${overrides.handle}`,
      seeds: [overrides.originAllowlist[0]],
      environment: overrides.environment ?? 'public',
    })
    const persona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: overrides.handle,
      roleLabel: overrides.handle,
      originAllowlist: overrides.originAllowlist,
      authKind: 'login',
      loginConfig: {
        adapter: overrides.adapter,
        email: overrides.email ?? `${overrides.handle}@example.com`,
        ...(overrides.loginUrl ? { loginUrl: overrides.loginUrl } : {}),
      },
      secret: 'Sec2AuthPassword!7',
      canaryMarkers: [],
    })
    return { projectId, persona }
  }

  async function startJsonServer(): Promise<{
    origin: string
    requests: Array<{ url?: string; host?: string; body: string }>
    close: () => Promise<void>
  }> {
    const requests: Array<{ url?: string; host?: string; body: string }> = []
    const server = createServer((req, res) => {
      let body = ''
      req.on('data', chunk => { body += String(chunk) })
      req.on('end', () => {
        requests.push({ url: req.url, host: req.headers.host, body })
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ access_token: 'opaque-session-token-value', expires_in: 3600 }))
      })
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('No port.')
    return {
      origin: `http://127.0.0.1:${address.port}`,
      requests,
      close: async () => { await new Promise<void>(resolve => server.close(() => resolve())) },
    }
  }

  function makeFormBrowser(options: {
    requestUrl?: string
    resourceType?: string
    cookies?: Array<{ name: string; value: string; domain: string }>
    withRouteWebSocket?: boolean
    withInitScript?: boolean
    onContext?: (options: Record<string, unknown>) => void
  } = {}): {
    browser: PlaywrightFormBrowserLike
    routeDecisions: Array<'aborted' | 'continued'>
    wsDecisions: Array<'closed' | 'connected'>
    initScripts: string[]
    pinnedHostsSeen: Array<ReadonlyMap<string, readonly string[]> | undefined>
  } {
    const routeDecisions: Array<'aborted' | 'continued'> = []
    const wsDecisions: Array<'closed' | 'connected'> = []
    const initScripts: string[] = []
    const pinnedHostsSeen: Array<ReadonlyMap<string, readonly string[]> | undefined> = []
    let router: ((route: unknown) => Promise<void> | void) | undefined
    let wsHandler: ((ws: {
      url(): string
      close(options?: { code?: number; reason?: string }): Promise<void> | void
      connectToServer?(): Promise<void> | void
    }) => Promise<void> | void) | undefined

    const page = {
      goto: async () => {
        if (!router) return
        await router({
          request: () => ({
            url: () => options.requestUrl ?? `${targetOrigin}/login`,
            method: () => 'GET',
            resourceType: () => options.resourceType ?? 'document',
            headers: () => ({}),
          }),
          abort: async () => { routeDecisions.push('aborted') },
          continue: async () => { routeDecisions.push('continued') },
        })
      },
      waitForTimeout: async () => undefined,
      waitForLoadState: async () => undefined,
      url: () => `${targetOrigin}/login`,
      frames: () => [{ url: () => `${targetOrigin}/login` }],
      evaluate: async () => ({ captcha: false, mfa: false }),
      locator: () => ({
        count: async () => 1,
        first() { return this },
        fill: async () => undefined,
        click: async () => undefined,
      }),
      close: async () => undefined,
    }

    const context = {
      route: async (_pattern: string, handler: (route: unknown) => Promise<void> | void) => { router = handler },
      ...(options.withRouteWebSocket === false ? {} : {
        routeWebSocket: async (_pattern: string, handler: typeof wsHandler) => { wsHandler = handler },
      }),
      ...(options.withInitScript === false ? {} : {
        addInitScript: async (script: string) => { initScripts.push(script) },
      }),
      newPage: async () => page,
      cookies: async () => options.cookies ?? [{ name: 'sid', value: 'sec2_form_session_cookie_1234567890', domain: 'app.example.com' }],
      close: async () => undefined,
    }

    const browser: PlaywrightFormBrowserLike = {
      newContext: async (contextOptions?: Record<string, unknown>) => {
        options.onContext?.(contextOptions ?? {})
        return context as never
      },
      close: async () => undefined,
    }

    return {
      browser,
      routeDecisions,
      wsDecisions,
      initScripts,
      pinnedHostsSeen,
    }
  }

  test('PSL scoping: shared tenant suffixes never widen credential scope', () => {
    // github.io is a PRIVATE-section suffix: each tenant is its own principal.
    assert.equal(registrableDomain('app.example.github.io'), 'example.github.io')
    assert.equal(isHostInScope('app.example.github.io', ['https://app.example.github.io']), true)
    assert.equal(isHostInScope('evil.github.io', ['https://app.example.github.io']), false)
    // Subdomains of the tenant itself remain in scope; only sibling tenants are excluded.
    assert.equal(isHostInScope('other.example.github.io', ['https://app.example.github.io']), true)

    // Vercel / S3 / ccTLD second levels are suffixes themselves and cannot anchor scope.
    assert.equal(isPublicSuffixHost('vercel.app'), true)
    assert.equal(isPublicSuffixHost('s3.amazonaws.com'), true)
    assert.equal(isPublicSuffixHost('com.co'), true)
    assert.equal(isCredentialScopeHost('vercel.app'), false)
    assert.equal(isCredentialScopeHost('s3.amazonaws.com'), false)
    assert.equal(isCredentialScopeHost('com.co'), false)
    assert.equal(registrableDomain('a.b.example.com.co'), 'example.com.co')
    assert.equal(isHostInScope('attacker.com.co', ['https://a.b.example.com.co']), false)

    // Ordinary registrable domains still work.
    assert.equal(registrableDomain('app.example.com'), 'example.com')
    assert.equal(isHostInScope('static.example.com', ['https://app.example.com']), true)
    assert.equal(isHostInScope('example.com', ['https://app.example.com']), true)
    assert.equal(isHostInScope('attacker.example.net', ['https://app.example.com']), false)

    // Wildcard and exception rules from the PSL are honoured.
    assert.equal(isPublicSuffixHost('foo.ck'), true, '*.ck makes X.ck a suffix')
    assert.equal(registrableDomain('a.b.ck'), 'a.b.ck')
    assert.equal(registrableDomain('www.ck'), 'www.ck', '!www.ck is an exception rule')
    assert.equal(registrableDomain('city.kawasaki.jp'), 'city.kawasaki.jp', '!city.kawasaki.jp is an exception rule')

    // Clerk/IdP credential hosts must be named exactly (or be the derived clerk.<apex>).
    assert.equal(isClerkCredentialHost('https://clerk.example.com', ['https://app.example.com']), true)
    assert.equal(isClerkCredentialHost('https://login.example.com', ['https://app.example.com']), false)
    assert.equal(isClerkCredentialHost('https://auth.example.com', ['https://app.example.com']), false)
    // An operator-named URL authorizes exactly that host, not an arbitrary sibling.
    assert.equal(isClerkCredentialHost('https://auth.other.example', ['https://app.example.com'], 'https://login.example.com'), false)
    assert.equal(isClerkCredentialHost('https://login.example.com', ['https://app.example.com'], 'https://login.example.com'), true)
  })

  test('credential targets on shared suffixes are refused before any request', async t => {
    const storage = makeStorage(t)
    for (const [host, label] of [
      ['https://vercel.app', 'vercel'],
      ['https://s3.amazonaws.com', 's3'],
      ['https://com.co', 'comco'],
      ['https://github.io', 'githubio'],
    ] as const) {
      const { projectId, persona } = createPersona(storage, {
        handle: `${label}_user`,
        originAllowlist: [host],
        adapter: 'json',
        loginUrl: `${host}/api/login`,
      })
      let calls = 0
      const manager = new PersonaAuthManager({
        fetchImpl: async () => { calls += 1; return new Response('{}', { status: 200 }) },
        resolveHost: async () => ['93.184.216.34'],
      })
      await assert.rejects(
        manager.authenticatePersona(storage, projectId, persona.id),
        (err: unknown) => err instanceof PersonaAuthError && /shared public\/private suffix|opaque single-label/i.test(err.message),
        `${host} must not anchor a credential scope`,
      )
      assert.equal(calls, 0, `${host} must be refused before credentials are sent`)
    }
  })

  test('a normal registrable-domain credential target still authenticates', async t => {
    const storage = makeStorage(t)
    const { projectId, persona } = createPersona(storage, {
      handle: 'normal_user',
      originAllowlist: [targetOrigin],
      adapter: 'json',
      loginUrl: `${targetOrigin}/api/login`,
    })
    const manager = new PersonaAuthManager({
      fetchImpl: async () => new Response(JSON.stringify({ access_token: 'opaque-normal-token' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
      resolveHost: async () => ['93.184.216.34'],
    })
    const result = await manager.authenticatePersona(storage, projectId, persona.id)
    assert.equal(result.adapterUsed, 'json')
    assert.equal(result.headerType, 'bearer')
  })

  test('form loginUrl outside the allowlist or on plain HTTP is refused before launch', async t => {
    const storage = makeStorage(t)
    let launches = 0
    const manager = new PersonaAuthManager({
      launchBrowser: async () => { launches += 1; return makeFormBrowser().browser },
      resolveHost: async () => ['93.184.216.34'],
    })

    const outOfScope = createPersona(storage, {
      handle: 'form_out_of_scope',
      originAllowlist: [targetOrigin],
      adapter: 'form',
      loginUrl: 'https://login.attacker.example/login',
    })
    await assert.rejects(
      manager.authenticatePersona(storage, outOfScope.projectId, outOfScope.persona.id),
      (err: unknown) => err instanceof PersonaAuthError && /outside the persona origin allowlist/i.test(err.message),
    )

    const plaintext = createPersona(storage, {
      handle: 'form_plaintext',
      originAllowlist: [targetOrigin],
      adapter: 'form',
      loginUrl: `http://${new URL(targetOrigin).hostname}/login`,
    })
    await assert.rejects(
      manager.authenticatePersona(storage, plaintext.projectId, plaintext.persona.id),
      (err: unknown) => err instanceof PersonaAuthError && /must use HTTPS/i.test(err.message),
    )

    assert.equal(launches, 0, 'No browser may start for a refused login URL')
  })

  test('form login on an explicitly allowlisted loopback origin still works', async t => {
    const storage = makeStorage(t)
    const loopbackOrigin = 'http://127.0.0.1:43871'
    const fake = makeFormBrowser({ requestUrl: `${loopbackOrigin}/login` })
    const manager = new PersonaAuthManager({ launchBrowser: async () => fake.browser })
    const { projectId, persona } = createPersona(storage, {
      handle: 'form_loopback',
      originAllowlist: [loopbackOrigin],
      adapter: 'form',
      loginUrl: `${loopbackOrigin}/login`,
      environment: 'local-lab',
    })
    const result = await manager.authenticatePersona(storage, projectId, persona.id)
    assert.equal(result.adapterUsed, 'form')
    assert.equal(result.headerType, 'cookie')
    assert.deepEqual(fake.routeDecisions, ['continued'])
    assert.equal(classifyAddress('localhost'), 'loopback')
  })

  test('empty DNS resolution is refused for credential targets', async t => {
    const storage = makeStorage(t)
    const { projectId, persona } = createPersona(storage, {
      handle: 'empty_resolution',
      originAllowlist: [targetOrigin],
      adapter: 'json',
      loginUrl: `${targetOrigin}/api/login`,
    })
    let calls = 0
    const manager = new PersonaAuthManager({
      fetchImpl: async () => { calls += 1; return new Response('{}', { status: 200 }) },
      resolveHost: async () => [],
    })
    await assert.rejects(
      manager.authenticatePersona(storage, projectId, persona.id),
      (err: unknown) => err instanceof PersonaAuthError && /did not resolve/i.test(err.message),
    )
    assert.equal(calls, 0, 'NXDOMAIN at check time must not be re-resolved at connect time')
  })

  test('pinned lookup refuses other hosts and never re-consults the resolver', async () => {
    const lookup = createPinnedLookup('api.example.com', ['93.184.216.34'])
    const pinned = await new Promise<{ address?: string; error?: Error }>(resolve => {
      lookup('api.example.com', {}, (error: unknown, address: unknown) => {
        resolve({ error: error instanceof Error ? error : undefined, address: typeof address === 'string' ? address : undefined })
      })
    })
    assert.equal(pinned.error, undefined)
    assert.equal(pinned.address, '93.184.216.34')

    const other = await new Promise<Error | undefined>(resolve => {
      lookup('attacker.example.com', {}, (error: unknown) => resolve(error instanceof Error ? error : undefined))
    })
    assert.ok(other, 'The pinned resolver must refuse a host it was not validated for')
  })

  test('validated address is pinned for the connection; a later answer cannot redirect it', async t => {
    const server = await startJsonServer()
    t.after(() => server.close())
    const storage = makeStorage(t)
    let resolutions = 0
    const { projectId, persona } = createPersona(storage, {
      handle: 'pinned_json',
      originAllowlist: [server.origin],
      adapter: 'json',
      loginUrl: `${server.origin}/api/login`,
      environment: 'local-lab',
    })
    const manager = new PersonaAuthManager({
      // First (validated) answer is loopback for the explicitly allowlisted origin; any later
      // answer would be a rebinding attempt and must never be used.
      resolveHost: async () => {
        resolutions += 1
        return resolutions === 1 ? ['127.0.0.1'] : ['10.0.0.5']
      },
    })
    const result = await manager.authenticatePersona(storage, projectId, persona.id)
    assert.equal(result.adapterUsed, 'json')
    assert.equal(resolutions, 1, 'The connect path must not resolve the host a second time')
    assert.equal(server.requests.length, 1, 'The request must reach the validated address exactly once')
  })

  test('allowlisted localhost login works and resolves to a loopback literal', async t => {
    const server = await startJsonServer()
    t.after(() => server.close())
    const port = new URL(server.origin).port
    const storage = makeStorage(t)
    const { projectId, persona } = createPersona(storage, {
      handle: 'localhost_json',
      originAllowlist: [`http://localhost:${port}`],
      adapter: 'json',
      loginUrl: `http://localhost:${port}/api/login`,
      environment: 'local-lab',
    })
    const manager = new PersonaAuthManager()
    const result = await manager.authenticatePersona(storage, projectId, persona.id)
    assert.equal(result.adapterUsed, 'json')
    assert.equal(server.requests.length, 1)
    assert.equal(classifyAddress('localhost'), 'loopback')
  })

  test('form browser is sandboxed, blocks service workers, and pins resolved hosts', async t => {
    const storage = makeStorage(t)
    let contextOptions: Record<string, unknown> = {}
    let launchOptions: PlaywrightChromiumLaunchOptions | undefined
    let pinned: ReadonlyMap<string, readonly string[]> | undefined
    const fake = makeFormBrowser({
      onContext: options => { contextOptions = options },
    })
    const manager = new PersonaAuthManager({
      launchBrowser: async pinnedHosts => {
        pinned = pinnedHosts
        return await launchDefaultChromium(pinnedHosts, {
          env: {},
          launch: async opts => {
            launchOptions = opts
            return fake.browser
          },
        })
      },
      resolveHost: async hostname => hostname === 'app.example.com' ? ['93.184.216.34'] : ['93.184.216.35'],
    })
    const { projectId, persona } = createPersona(storage, {
      handle: 'form_pinned',
      originAllowlist: [targetOrigin],
      adapter: 'form',
      loginUrl: `${targetOrigin}/login`,
    })
    await manager.authenticatePersona(storage, projectId, persona.id)

    assert.equal(contextOptions.serviceWorkers, 'block')
    assert.equal(contextOptions.ignoreHTTPSErrors, false)
    assert.equal(pinned?.get('app.example.com')?.[0], '93.184.216.34')
    assert.ok(launchOptions, 'Expected launchDefaultChromium to pass options to Playwright')
    assert.equal(launchOptions.headless, true)
    assert.equal(launchOptions.chromiumSandbox, true, 'Playwright chromiumSandbox must be explicitly true by default')
    assert.deepEqual(launchOptions, buildFormChromiumLaunchOptions({ pinnedHosts: pinned, env: {} }))
    assert.deepEqual(launchOptions.args, formChromiumLaunchArgs({ pinnedHosts: pinned }))
    assert.ok(launchOptions.args.some(arg => arg.includes('MAP app.example.com 93.184.216.34')))
    assert.ok(launchOptions.args.some(arg => arg.includes('MAP * ~NOTFOUND')))
    assert.equal(launchOptions.args.includes('--no-sandbox'), false, 'Sandbox must stay enabled by default')
  })

  test('form browser blocks service workers, unknown DNS, rebound pins, and non-http schemes', async t => {
    const storage = makeStorage(t)
    const runRoute = async (
      requestUrl: string,
      resolveHost: (hostname: string) => Promise<string[]>,
      resourceType = 'stylesheet',
    ) => {
      const fake = makeFormBrowser({ requestUrl, resourceType })
      const manager = new PersonaAuthManager({ launchBrowser: async () => fake.browser, resolveHost })
      const { projectId, persona } = createPersona(storage, {
        handle: `form_route_${randomUUID().slice(0, 8)}`,
        originAllowlist: [targetOrigin],
        adapter: 'form',
        loginUrl: `${targetOrigin}/login`,
      })
      await manager.authenticatePersona(storage, projectId, persona.id)
      return fake.routeDecisions
    }

    assert.deepEqual(
      await runRoute('https://cdn.attacker.example/theme.css', async () => ['93.184.216.34']),
      ['aborted'],
      'Off-scope subresources must be blocked',
    )
    assert.deepEqual(
      await runRoute('https://static.example.com/theme.css', async () => []),
      ['aborted'],
      'An unknown/empty resolution must never be treated as safe',
    )
    assert.deepEqual(
      await runRoute('file:///etc/hosts', async () => ['93.184.216.34']),
      ['aborted'],
      'file: URLs are not a credential channel',
    )
    assert.deepEqual(
      await runRoute('https://static.example.com/theme.css', async () => ['93.184.216.34']),
      ['continued'],
      'In-scope static assets on a validated public host may load',
    )

    // Rebind after launch: the host was pinned to 93.184.216.34, then resolves to loopback.
    let calls = 0
    const rebound = await runRoute('https://app.example.com/theme.css', async () => {
      calls += 1
      return calls === 1 ? ['93.184.216.34'] : ['127.0.0.1']
    })
    assert.deepEqual(rebound, ['aborted'], 'A host that rebinds after launch must be refused')
  })

  test('form browser WebSocket guard closes off-scope sockets and fails closed without routeWebSocket', async t => {
    const storage = makeStorage(t)
    let wsHandler: ((ws: {
      url(): string
      close(options?: { code?: number; reason?: string }): Promise<void> | void
      connectToServer?(): Promise<void> | void
    }) => Promise<void> | void) | undefined
    const decisions: string[] = []
    const browser = makeFormBrowser()
    const context = {
      route: async () => undefined,
      routeWebSocket: async (_pattern: string, handler: typeof wsHandler) => { wsHandler = handler },
      addInitScript: async () => undefined,
      newPage: async () => ({
        goto: async () => undefined,
        waitForTimeout: async () => undefined,
        waitForLoadState: async () => undefined,
        url: () => `${targetOrigin}/login`,
        frames: () => [{ url: () => `${targetOrigin}/login` }],
        evaluate: async () => ({ captcha: false, mfa: false }),
        locator: () => ({ count: async () => 1, first() { return this }, fill: async () => undefined, click: async () => undefined }),
        close: async () => undefined,
      }),
      cookies: async () => [{ name: 'sid', value: 'sec2_ws_cookie_1234567890', domain: 'app.example.com' }],
      close: async () => undefined,
    }
    const manager = new PersonaAuthManager({
      launchBrowser: async () => ({ newContext: async () => context as never, close: async () => undefined }),
      resolveHost: async () => ['93.184.216.34'],
    })
    const { projectId, persona } = createPersona(storage, {
      handle: 'form_ws',
      originAllowlist: [targetOrigin],
      adapter: 'form',
      loginUrl: `${targetOrigin}/login`,
    })
    await manager.authenticatePersona(storage, projectId, persona.id)
    assert.ok(wsHandler, 'The form browser must install a WebSocket guard')

    const socket = (url: string, withConnect = true) => ({
      url: () => url,
      close: () => { decisions.push('closed') },
      ...(withConnect ? { connectToServer: () => { decisions.push('connected') } } : {}),
    })
    await wsHandler!(socket('wss://attacker.example/socket'))
    await wsHandler!(socket('wss://app.example.com/socket'))
    await wsHandler!(socket('ws://app.example.com/socket'))
    assert.deepEqual(decisions, ['closed', 'connected', 'closed'])

    // Older Playwright without routeWebSocket: the page loses the socket constructors.
    const fallback = makeFormBrowser({ withRouteWebSocket: false, withInitScript: true })
    const fallbackManager = new PersonaAuthManager({ launchBrowser: async () => fallback.browser, resolveHost: async () => ['93.184.216.34'] })
    const second = createPersona(storage, {
      handle: 'form_ws_fallback',
      originAllowlist: [targetOrigin],
      adapter: 'form',
      loginUrl: `${targetOrigin}/login`,
    })
    await fallbackManager.authenticatePersona(storage, second.projectId, second.persona.id)
    assert.ok(fallback.initScripts.some(script => /WebSocket/.test(script)), 'A fail-closed socket deny script must be installed')
    assert.ok(browser, 'baseline browser helper is used')
  })
})

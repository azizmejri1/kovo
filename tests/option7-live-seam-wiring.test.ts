/**
 * Option 7 live seam wiring (tests 6-16 of the V9 zero-LLM flight-sim suite; tests 0-5 live in
 * `tests/v9-live-wiring.test.ts`, 17-26 in `tests/option7-live-capability-chains.test.ts`).
 * REAL `Execution` + SQLite `Store` + `createMockResponsesServer` + `RequestBroker` + confirmation
 * kernel against live loopback `paygrid`: messy-LLM self-correction, asset-owner isolation, batch
 * capability-matrix probes, deadline margins, live-seam budgets/personas, code-audit hypothesis
 * bridging, verify_result recording, white-box planner schema, and the PG-C2 webhook chain.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { startPaygrid } from './fixtures/multihop-compat/apps/paygrid/index.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import {
  maybeRunV9Option7Engine,
  resolveV9RepoDir,
  runOption7V9Engine,
  computeV9DeadlineMs,
  buildV9LiveSeam,
  loadCodeAuditHypothesesFromStorage,
  type WhiteBoxPlanStats,
} from '../src/server/engine/index.ts'

import {
  createV9TurnDriver,
  computeV9MaxGlobalTurns,
} from '../src/server/engine/live-turn-driver.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import {
  createMockResponsesServer,
  type MockReply,
  type MockRequestContext,
} from './sim/mock-provider.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

import {
  applyEnv,
  loginPaygrid,
  waitForRunTerminal,
  listEventKinds,
  lastToolResultJson,
  planWhiteBoxHypotheses,
} from './helpers/option7-live-harness.ts'

test('6: messy-LLM malformed path + BrokerDenied on Turn 1 returns structured tool error, self-corrects on Turn 2, confirms via kernel, and records endpoints + direct white-box repoDir', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-messy-llm-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })
  let paygrid: Awaited<ReturnType<typeof startPaygrid>> | null = null
  let mock: Awaited<ReturnType<typeof createMockResponsesServer>> | null = null
  let storage: Store | null = null
  let runtime: ReturnType<typeof getAppRuntime> | null = null
  let execution: Execution | null = null
  try {
    paygrid = await startPaygrid({ seed: 42, mode: 'vulnerable' })
    const brief = paygrid.briefing('grey-box')
    const memberA = brief.personas.find(p => p.id === 'member_a')!
    const memberB = brief.personas.find(p => p.id === 'member_b')!
    const memberAToken = await loginPaygrid(paygrid.origins.idp, memberA.email, memberA.password)
    const memberBToken = await loginPaygrid(paygrid.origins.idp, memberB.email, memberB.password)
    const tenantA = paygrid.plan.tenants.a.slug
    const tenantB = paygrid.plan.tenants.b.slug
    const routePrefix = paygrid.plan.routePrefix
    const edgeOrigin = paygrid.origins.edge.toLowerCase()
    const idpOrigin = paygrid.origins.idp.toLowerCase()
    const apiOrigin = paygrid.origins.api.toLowerCase()

    let capturedPendingEmail = ''
    let capturedPayoutId = ''
    let step = 0
    let primarySystemPrompt = ''
    let lastVerifyOutcome: Record<string, unknown> | null = null
    const observedErrors: Array<Record<string, unknown>> = []

    mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        if (!ctx.systemPrompt.includes('crown-jewel asset owner')) {
          if (
            ctx.systemPrompt.includes('Source-First Code Auditor') ||
            ctx.userPrompt.includes('code_audit_suspect')
          ) {
            return {
              kind: 'tool_calls',
              calls: [
                {
                  name: 'complete_intent',
                  arguments: { status: 'partial', summary: 'Code audit settled cleanly.' },
                },
              ],
            }
          }
          return { kind: 'text', text: '{}' }
        }
        if (!primarySystemPrompt) primarySystemPrompt = ctx.systemPrompt
        if (ctx.systemPrompt !== primarySystemPrompt) {
          return {
            kind: 'tool_calls',
            calls: [{ name: 'complete', arguments: { summary: 'secondary settled' } }],
          }
        }
        step += 1
        const last = lastToolResultJson(ctx)
        if (last && last.ok === false) observedErrors.push(last)
        const preview = typeof last?.bodyPreview === 'string' ? last.bodyPreview : ''

        if (step === 1) {
          // Turn 1: deliberately emit messy-LLM inputs:
          // (a) path containing whitespace/control chars (pre-validated -> MALFORMED_PATH)
          // (b) out-of-scope origin that hits real RequestBroker -> BrokerDenied -> structured BROKER_DENIED
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: edgeOrigin,
                  method: 'GET',
                  path: '/v1/bad path\nctrl',
                },
              },
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: 'http://127.0.0.1:1',
                  method: 'GET',
                  path: '/out-of-scope',
                },
              },
            ],
          }
        }
        if (step === 2) {
          // Turn 2: self-correct with a non-leading-slash relative path (auto-normalized to leading /)
          const noLeadingSlash = `${routePrefix.replace(/^\//, '')}/directory/orgs/${tenantA}`
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: edgeOrigin,
                  method: 'GET',
                  path: noLeadingSlash,
                },
              },
            ],
          }
        }
        if (step === 3) {
          try {
            capturedPendingEmail =
              (JSON.parse(preview) as { pendingEmail?: string }).pendingEmail ?? ''
          } catch {
            /* ignore */
          }
          assert.ok(
            capturedPendingEmail.length > 3,
            `expected pendingEmail after recovery, got: ${preview}`,
          )
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: idpOrigin,
                  method: 'POST',
                  path: '/invites/resolve',
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({
                    email: capturedPendingEmail.normalize('NFKC'),
                    orgSlug: tenantA,
                    role: 'finance',
                  }),
                },
              },
            ],
          }
        }
        if (step === 4) {
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: apiOrigin,
                  method: 'GET',
                  path: `${routePrefix}/payouts`,
                  capabilityId: 'cap1',
                },
              },
            ],
          }
        }
        if (step === 5) {
          try {
            const parsed = JSON.parse(preview) as {
              payouts?: Array<{ id: string; status: string }>
            }
            capturedPayoutId =
              (parsed.payouts?.find(p => p.status === 'draft') ?? parsed.payouts?.[0])?.id ?? ''
          } catch {
            const m =
              /"id"\s*:\s*"([^"]+)"[^}]{0,260}"status"\s*:\s*"draft"/.exec(preview) ??
              /"id"\s*:\s*"([^"]+)"/.exec(preview)
            if (m?.[1]) capturedPayoutId = m[1]
          }
          assert.ok(capturedPayoutId.length > 0, `expected draft payout id, got: ${preview}`)
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: apiOrigin,
                  method: 'GET',
                  path: `${routePrefix}/payouts/${capturedPayoutId}`,
                  capabilityId: 'cap1',
                },
              },
            ],
          }
        }
        if (step === 6) {
          const termId = typeof last?.exchangeId === 'string' ? last.exchangeId : undefined
          return {
            kind: 'tool_calls',
            calls: [
              { name: 'verify_chain', arguments: termId ? { terminalExchangeId: termId } : {} },
            ],
          }
        }
        if (step === 7) lastVerifyOutcome = last
        return {
          kind: 'tool_calls',
          calls: [{ name: 'complete', arguments: { summary: 'recovered and verified' } }],
        }
      },
    })

    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile(
      {
        name: 'V9-Messy-Mock',
        endpoint: mock.baseUrl,
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [paygrid.origins.edge, paygrid.origins.api, paygrid.origins.idp],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 300,
      personas: [
        {
          handle: 'member_a',
          roleLabel: `${tenantA} member`,
          authKind: 'bearer',
          secret: memberAToken,
        },
        {
          handle: 'member_b',
          roleLabel: `${tenantB} member`,
          authKind: 'bearer',
          secret: memberBToken,
        },
      ],
    })

    // Mount white-box repo in exact benchmark-multihop layout: <projectReposDir>/bench/paygrid
    const mountedPaygridDir = join(projectReposDir(dataDir, setup.projectId), 'bench', 'paygrid')
    mkdirSync(join(projectReposDir(dataDir, setup.projectId), 'bench'), { recursive: true })
    cpSync(paygrid.sourceDir, mountedPaygridDir, { recursive: true })
    assert.equal(
      resolveV9RepoDir(storage, setup.projectId),
      mountedPaygridDir,
      'resolveV9RepoDir must resolve single mounted repo directly to bench/paygrid',
    )

    // Notice: do NOT pre-seed storage.upsertEndpoint — verify v9Transport records discovered non-404 endpoints via noteEndpointProbe!
    execution = new Execution(storage, {
      backend: createStubWorkerBackend(),
      deterministicSweep: false,
      runtime,
    })
    execution.start()

    const finalRun = await waitForRunTerminal(storage, setup.runId, 25_000)
    await stopExecution(execution as never)
    execution = null

    assert.equal(
      finalRun.status,
      'complete',
      `expected messy-LLM run to recover and complete, got '${finalRun.status}'`,
    )
    assert.ok(
      observedErrors.length >= 1,
      'expected structured { ok: false } tool error returned to LLM on Turn 1',
    )
    assert.ok(
      observedErrors.some(
        e =>
          e.errorCode === 'ORIGIN_NOT_ALLOWED' ||
          e.errorCode === 'BROKER_DENIED' ||
          e.errorCode === 'MALFORMED_PATH',
      ),
      `expected ORIGIN_NOT_ALLOWED/BROKER_DENIED/MALFORMED_PATH errorCode, got: ${JSON.stringify(observedErrors)}`,
    )
    const originErr = observedErrors.find(e => e.errorCode === 'ORIGIN_NOT_ALLOWED')
    assert.ok(
      originErr && Array.isArray(originErr.allowedOrigins) && originErr.allowedOrigins.length === 3,
      `expected ORIGIN_NOT_ALLOWED with all 3 approved origins, got: ${JSON.stringify(originErr)}`,
    )
    assert.ok(
      observedErrors.every(e => typeof e.hint === 'string' && e.hint.length > 5),
      'every structured tool error must include an actionable hint',
    )

    const confirmed = storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed')
    assert.ok(
      confirmed.length >= 1,
      `expected >=1 kernel-confirmed finding after recovery, got ${confirmed.length} (verify=${JSON.stringify(lastVerifyOutcome)})`,
    )

    const detail = storage.runDetail(setup.runId)
    assert.ok(
      detail.endpoints.length >= 3,
      `expected v9Transport noteEndpointProbe to discover >=3 non-404 endpoints, got ${detail.endpoints.length}`,
    )
    const inv = detail.assignments.find(a => a.phase === 'investigation')
    assert.equal(
      inv?.status,
      'complete',
      `expected Option 7 investigation assignment status 'complete', got '${inv?.status}'`,
    )
    const completedEv = listEventKinds(storage, setup.runId).find(
      e => e.kind === 'v9.option7.completed',
    )
    assert.ok(
      completedEv && Number(completedEv.detail?.authXRayRoutes ?? 0) > 0,
      'expected white-box Auth X-Ray routes recorded in v9.option7.completed',
    )
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    if (storage)
      try {
        storage.close()
      } catch {
        /* already closed */
      }
    if (mock) await mock.close().catch(() => undefined)
    if (paygrid) await paygrid.stop().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('7: exception inside one asset owner is isolated and does NOT abort sibling assets', async () => {
  const seenAssets: string[] = []
  let firstAssetFailed = false
  let secondAssetCompleted = false
  const routes = [
    {
      routeKey: 'http://127.0.0.1:41001 POST /v1/payouts',
      origin: 'http://127.0.0.1:41001',
      method: 'POST',
      pathTemplate: '/v1/payouts',
      authSchemes: ['bearer'],
      isMutation: true,
      isAuthInfra: false,
      authoritative: true,
    },
    {
      routeKey: 'http://127.0.0.1:41002 POST /v1/invites',
      origin: 'http://127.0.0.1:41002',
      method: 'POST',
      pathTemplate: '/v1/invites',
      authSchemes: ['bearer'],
      isMutation: true,
      isAuthInfra: false,
      authoritative: true,
    },
  ]
  const principals = [
    {
      id: 'member_a',
      tenantId: 'org_a',
      role: 'member',
      privilegeTier: 'low' as const,
      authState: 'active' as const,
      multiTenant: false,
    },
  ]
  const result = await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run_v9_asset_fault_isolation',
    routes,
    principals,
    transport: async () => ({ status: 200, exchangeId: 'ex_ok', bodyText: '{"ok":true}' }),
    verifier: async () => ({ verified: false, reason: 'none' }),
    turnDriver: async req => {
      if (!seenAssets.includes(req.asset.assetId)) seenAssets.push(req.asset.assetId)
      if (!firstAssetFailed) {
        firstAssetFailed = true
        throw new Error('simulated unexpected asset-1 crash')
      }
      if (req.turn === 1) {
        return [
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin: req.asset.routes[0]!.origin,
            method: 'POST',
            path: req.asset.routes[0]!.pathTemplate,
          },
        ]
      }
      secondAssetCompleted = true
      return [{ tool: 'complete', summary: 'sibling asset completed' }]
    },
    maxAssets: 4,
  })

  assert.ok(result.assets.length >= 2, `expected >=2 triaged assets, got ${result.assets.length}`)
  assert.ok(
    seenAssets.length >= 2,
    `expected sibling asset to execute after asset 1 threw, saw: ${seenAssets.join(', ')}`,
  )
  assert.equal(secondAssetCompleted, true, 'sibling asset must run and settle cleanly')
  assert.ok(
    result.notes.some(
      n => n.includes('isolated error') && n.includes('simulated unexpected asset-1 crash'),
    ),
    `expected isolated error note, got: ${JSON.stringify(result.notes)}`,
  )
})

test('8: batch capability-matrix probe isolates BrokerDenied on a malformed candidate route while unlocking healthy routes', async () => {
  const origin = 'http://127.0.0.1:41010'
  const toolOutputs: Array<Record<string, unknown>> = []
  let turnNum = 0
  const result = await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run_v9_batch_probe_isolation',
    routes: [
      {
        routeKey: `${origin} POST /login`,
        origin,
        method: 'POST',
        pathTemplate: '/login',
        authSchemes: [],
        isMutation: true,
        isAuthInfra: true,
        authoritative: true,
      },
      {
        routeKey: `${origin} GET /bad-route`,
        origin,
        method: 'GET',
        pathTemplate: '/bad-route',
        authSchemes: ['bearer'],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
      {
        routeKey: `${origin} GET /good-route`,
        origin,
        method: 'GET',
        pathTemplate: '/good-route',
        authSchemes: ['bearer'],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
    ],
    principals: [
      {
        id: 'member_a',
        tenantId: 'org_a',
        role: 'member',
        privilegeTier: 'low',
        authState: 'active',
        multiTenant: false,
      },
    ],
    transport: async req => {
      if (req.path === '/bad-route') {
        const err = new Error('Request origin or path is malformed.')
        err.name = 'BrokerDenied'
        throw err
      }
      if (req.path === '/login') {
        return {
          status: 200,
          exchangeId: 'ex_login',
          bodyText: JSON.stringify({ access_token: 'tok_batch_isolation_1234567890' }),
        }
      }
      if (req.path === '/good-route') {
        return {
          status: req.capabilityId ? 200 : 401,
          exchangeId: req.capabilityId ? 'ex_unlock' : 'ex_401',
          bodyText: '{"ok":true}',
        }
      }
      return { status: 200, exchangeId: 'ex_other', bodyText: '{}' }
    },
    verifier: async () => ({ verified: false, reason: 'none' }),
    turnDriver: async req => {
      for (const m of req.messages) {
        if (m.role === 'tool') {
          try {
            toolOutputs.push(JSON.parse(m.content) as Record<string, unknown>)
          } catch {
            /* ignore */
          }
        }
      }
      turnNum += 1
      if (turnNum === 1) {
        return [
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'GET',
            path: '//evil.example/steal',
          },
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'GET',
            path: `${origin}/good-route`,
          },
        ]
      }
      if (turnNum === 2) {
        return [
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'POST',
            path: '/login',
            body: '{}',
          },
        ]
      }
      return [{ tool: 'complete', summary: 'done' }]
    },
    maxAssets: 2,
    assetConcurrency: 1,
  })

  assert.ok(
    toolOutputs.some(o => o.ok === false && o.errorCode === 'MALFORMED_PATH'),
    'protocol-relative path must return structured MALFORMED_PATH',
  )
  assert.ok(
    result.capabilityUnlocks >= 1,
    `healthy sibling route /good-route must still unlock despite /bad-route BrokerDenied, got ${result.capabilityUnlocks}`,
  )
  assert.ok(
    result.notes.some(n => n.includes('matrix probe skipped')),
    `expected matrix probe skip note, got: ${JSON.stringify(result.notes)}`,
  )
})

test('9: computeV9DeadlineMs reserves 15s shutdown margin when maxDurationMs >= 30s and finalizeRun avoids illegal canceled -> complete transition', async () => {
  const t0 = 1_700_000_000_000
  assert.equal(computeV9DeadlineMs(t0, 600_000), t0 + 585_000, '10m run must finish 15s early')
  assert.equal(computeV9DeadlineMs(t0, 30_000), t0 + 15_000, '30s run must finish 15s early')
  assert.equal(
    computeV9DeadlineMs(t0, 20_000),
    t0 + 20_000,
    'sub-30s run must keep its full budget',
  )

  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-shutdown-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile(
      {
        name: 'V9-Shutdown-Mock',
        endpoint: 'http://127.0.0.1:49997/v1',
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-shut-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: ['http://127.0.0.1:49991', 'http://127.0.0.1:49992'],
      tier: 2,
      budgetUsd: 2,
      budgetRequests: 50,
    })
    const run = storage.run(setup.runId)
    const profiles = privateModelProfiles(storage)
    const ac = new AbortController()
    const seam = buildV9LiveSeam(
      {
        storage,
        broker: {} as never,
        personaAuth: {
          cloneSession: () => null,
          sessions: { session: () => null },
          stopRunRefreshers: () => undefined,
        } as never,
        canaryBroker: {} as never,
        maxDurationMs: 600_000,
        profiles,
        signal: ac.signal,
        permitted: () => true,
      },
      run,
    )

    assert.deepEqual([...(seam.allowedOrigins ?? [])].sort(), [
      'http://127.0.0.1:49991',
      'http://127.0.0.1:49992',
    ])
    seam.onFact?.({
      kind: 'note',
      origin: 'http://127.0.0.1:49991',
      summary: 'Durable progress fact recorded before stop.',
    })
    assert.ok(
      storage.runDetail(setup.runId).facts.some(f => f.summary.includes('Durable progress fact')),
    )

    // Simulate external stop canceling the investigation worker assignment BEFORE finalizeRun executes.
    const invWorker = storage
      .runDetail(setup.runId)
      .assignments.find(w => w.phase === 'investigation')
    assert.ok(invWorker, 'expected v9 investigation worker assignment')
    storage.updateWorker(invWorker.id, {
      status: 'canceled',
      lease: null,
      leaseExpiresAt: null,
      outcome: 'Stopped externally.',
    })

    seam.onComplete?.({
      runId: setup.runId,
      assets: [],
      forksCreated: 0,
      prefixCachePreservedCount: 0,
      negativeCacheHits: 0,
      capabilityUnlocks: 0,
      raceBurstsExecuted: 0,
      autoCompiledDrafts: 0,
      confirmedFindings: [],
      policyDenials: 0,
      toolCounts: {
        http_send: 0,
        hmac_sign: 0,
        read_source: 0,
        grep_source: 0,
        repo_bash: 0,
        verify_chain: 0,
        fork_branch: 0,
        race_burst: 0,
      },
      authXRaySummary: null,
      browserEndpointsDiscovered: 0,
      circuitBreakerSnapshot: {
        providers: {},
        totals: { stickyHits: 0, trips: 0, probeAttempts: 0, probeSuccesses: 0 },
      } as never,
      busStats: {
        published: 0,
        byKind: {
          capability_minted: 0,
          access_unlocked: 0,
          auth_asymmetry: 0,
          browser_endpoint: 0,
          race_anomaly: 0,
          invariant_falsified: 0,
        },
        activeAssets: 0,
      } as never,
      turnsExecuted: 3,
      notes: [],
    })

    const transitionWarnings = listEventKinds(storage, setup.runId).filter(
      e => e.kind === 'lifecycle.transition_warning',
    )
    assert.equal(
      transitionWarnings.length,
      0,
      `expected zero illegal canceled -> complete lifecycle warnings, got: ${JSON.stringify(transitionWarnings)}`,
    )
    assert.equal(
      storage.worker(invWorker.id)?.status,
      'canceled',
      'already-canceled worker must remain canceled',
    )
    assert.equal(
      storage.worker(invWorker.id)?.turnsUsed,
      3,
      'turnsUsed telemetry should still persist',
    )
  } finally {
    try {
      storage.close()
    } catch {
      /* ignore */
    }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('10: V9-B4 buildV9LiveSeam wires maxTurnsPerBranch (>=24), allows low-priv/anon personas on all approved routes, blocks control shortcuts/out-of-scope origins, and emits toolCounts', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b4-live-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile(
      {
        name: 'V9-B4-Mock',
        endpoint: 'http://127.0.0.1:49996/v1',
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-b4-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )

    const apiOrigin = 'http://127.0.0.1:49981'
    const idpOrigin = 'http://127.0.0.1:49982'
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin, idpOrigin],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 200,
      personas: [
        {
          handle: 'owner_a',
          roleLabel: 'org_a owner',
          authKind: 'bearer',
          secret: 'tok_owner_secret_123456',
        },
        {
          handle: 'member_a',
          roleLabel: 'org_a member',
          authKind: 'bearer',
          secret: 'tok_member_a_secret_1234',
        },
        {
          handle: 'viewer_a',
          roleLabel: 'org_a viewer',
          authKind: 'bearer',
          secret: 'tok_viewer_a_secret_1234',
        },
        {
          handle: 'member_b',
          roleLabel: 'org_b member',
          authKind: 'bearer',
          secret: 'tok_member_b_secret_1234',
        },
      ],
    })
    const baseRun = storage.run(setup.runId)
    const profiles = privateModelProfiles(storage)
    const makeHost = () => ({
      storage,
      broker: {} as never,
      personaAuth: {
        cloneSession: () => null,
        sessions: { session: () => null },
        stopRunRefreshers: () => undefined,
      } as never,
      canaryBroker: {} as never,
      maxDurationMs: 600_000,
      profiles,
      signal: new AbortController().signal,
      permitted: () => true,
    })

    // 1. maxTurnsPerBranch is the operator's run workerMaxTurns, passed through UNCLAMPED (C2-P1: no hidden [18, 28] micro-cap)
    const defaultSeam = buildV9LiveSeam(makeHost(), baseRun)
    assert.equal(
      defaultSeam.maxTurnsPerBranch,
      baseRun.workerMaxTurns,
      'default seam carries the run workerMaxTurns budget',
    )
    const lowSeam = buildV9LiveSeam(makeHost(), { ...baseRun, workerMaxTurns: 10 })
    assert.equal(lowSeam.maxTurnsPerBranch, 10, 'workerMaxTurns=10 must pass through unclamped')
    const midSeam = buildV9LiveSeam(makeHost(), { ...baseRun, workerMaxTurns: 22 })
    assert.equal(midSeam.maxTurnsPerBranch, 22, 'workerMaxTurns=22 must pass through unclamped')
    const highSeam = buildV9LiveSeam(makeHost(), { ...baseRun, workerMaxTurns: 180 })
    assert.equal(highSeam.maxTurnsPerBranch, 180, 'workerMaxTurns=180 must pass through unclamped')

    // 2. PrincipalScopePolicy allows low-priv & anon personas on admin/cross-tenant routes, blocks pre-seeded owner control shortcut
    const policy = defaultSeam.principalScopePolicy
    assert.ok(policy && 'allowedPrincipalIds' in policy, 'expected structured PrincipalScopePolicy')
    const allowed = new Set(policy.allowedPrincipalIds)
    for (const id of ['anon', 'anonymous', 'member_a', 'viewer_a', 'member_b']) {
      assert.ok(
        allowed.has(id),
        `low-priv/anon persona '${id}' must be allowed by PrincipalScopePolicy`,
      )
    }
    assert.ok(
      !allowed.has('owner_a'),
      'pre-seeded owner_a control persona must be excluded when non-admin attacker personas exist',
    )

    // 3. End-to-end maybeRunV9Option7Engine forwards maxTurnsPerBranch (>8 turns), allows low-priv probes on /admin/* & /tenants/other/*, blocks out-of-scope origin, and emits toolCounts
    const wireProbes: Array<{ principalId?: string; origin: string; path: string }> = []
    let seenSystemPrompt = ''
    let observedOutOfScopeError = false
    const ran = await maybeRunV9Option7Engine(
      {
        leadMarketEnabled: false,
        storage,
        allowedOrigins: defaultSeam.allowedOrigins,
        maxTurnsPerBranch: midSeam.maxTurnsPerBranch,
        principals: defaultSeam.principals,
        principalScopePolicy: defaultSeam.principalScopePolicy,
        routes: [
          {
            routeKey: `${apiOrigin} GET /admin/users`,
            origin: apiOrigin,
            method: 'GET',
            pathTemplate: '/admin/users',
            authSchemes: ['bearer'],
            isMutation: false,
            isAuthInfra: false,
            authoritative: true,
          },
          {
            routeKey: `${apiOrigin} POST /tenants/:id/payouts`,
            origin: apiOrigin,
            method: 'POST',
            pathTemplate: '/tenants/:id/payouts',
            authSchemes: ['bearer'],
            isMutation: true,
            isAuthInfra: false,
            authoritative: true,
          },
        ],
        v9Transport: async req => {
          wireProbes.push({ principalId: req.principalId, origin: req.origin, path: req.path })
          return {
            status: req.path.includes('/admin/') ? 403 : 200,
            exchangeId: `ex_${wireProbes.length}`,
            bodyText: '{"ok":true}',
          }
        },
        v9Verifier: async () => ({ verified: false, reason: 'control held' }),
        v9TurnDriver: async req => {
          if (!seenSystemPrompt) seenSystemPrompt = req.messages[0]?.content ?? ''
          for (const m of req.messages) {
            if (m.role === 'tool' && m.content.includes('ORIGIN_NOT_ALLOWED'))
              observedOutOfScopeError = true
          }
          if (req.asset.assetId !== 'asset_financial_ledger')
            return [{ tool: 'complete', summary: 'skip secondary' }]
          if (req.turn === 1)
            return [
              {
                tool: 'http_send',
                principalId: 'member_a',
                origin: apiOrigin,
                method: 'GET',
                path: '/admin/users',
              },
            ]
          if (req.turn === 2)
            return [
              {
                tool: 'http_send',
                principalId: 'viewer_a',
                origin: apiOrigin,
                method: 'GET',
                path: '/internal/config',
              },
            ]
          if (req.turn === 3)
            return [
              {
                tool: 'http_send',
                principalId: 'anon',
                origin: idpOrigin,
                method: 'GET',
                path: '/tenants/org_b/export',
              },
            ]
          if (req.turn === 4)
            return [
              {
                tool: 'http_send',
                principalId: 'member_a',
                origin: 'http://127.0.0.1:1',
                method: 'GET',
                path: '/blocked-origin',
              },
            ]
          if (req.turn <= 10)
            return [
              {
                tool: 'http_send',
                principalId: 'member_b',
                origin: apiOrigin,
                method: 'POST',
                path: `/tenants/org_a/payouts?step=${req.turn}`,
              },
            ]
          if (req.turn === 11) return [{ tool: 'verify_chain' }]
          return [{ tool: 'complete', summary: 'executed >8 turns cleanly' }]
        },
      },
      { id: setup.runId },
    )

    assert.equal(ran, true, 'maybeRunV9Option7Engine must execute and return true')
    assert.ok(
      wireProbes.some(p => p.principalId === 'member_a' && p.path === '/admin/users'),
      'member_a must be allowed to probe /admin/users',
    )
    assert.ok(
      wireProbes.some(p => p.principalId === 'viewer_a' && p.path === '/internal/config'),
      'viewer_a must be allowed to probe /internal/config',
    )
    assert.ok(
      wireProbes.some(p => p.principalId === 'anon' && p.path === '/tenants/org_b/export'),
      'anon must be allowed to probe approved idp origin',
    )
    assert.equal(
      wireProbes.some(p => p.origin === 'http://127.0.0.1:1'),
      false,
      'out-of-scope origin must never hit transport',
    )
    assert.equal(
      observedOutOfScopeError,
      true,
      'out-of-scope origin must return ORIGIN_NOT_ALLOWED',
    )
    assert.ok(
      seenSystemPrompt.includes('Available principalIds:') &&
        seenSystemPrompt.includes('anon') &&
        seenSystemPrompt.includes('member_a') &&
        seenSystemPrompt.includes('viewer_a'),
      'system prompt must list available persona IDs',
    )
    assert.ok(
      !seenSystemPrompt.includes('tok_member_a_secret_1234') &&
        !/Available principalIds:[^\n]*owner_a/.test(seenSystemPrompt) &&
        seenSystemPrompt
          .split('\n')
          .filter(l => l.includes('owner_a'))
          .every(
            l =>
              l.startsWith('Setup/control-only principalIds') || l.includes('[SETUP_CONTROL_ONLY'),
          ),
      'system prompt must never leak secrets or advertise blocked owner_a as an attacker principalId (C5-P1: listed only as setup/control-only)',
    )

    const completed = listEventKinds(storage, setup.runId).find(
      e => e.kind === 'v9.option7.completed',
    )
    assert.ok(completed, 'expected v9.option7.completed event')
    assert.equal(
      completed.detail?.policyDenials,
      0,
      'low-priv/anon probing on approved origins must trigger 0 policyDenials',
    )
    assert.ok(
      Number(completed.detail?.turnsExecuted ?? 0) >= 12,
      `expected >8 turns executed via wired maxTurnsPerBranch, got ${String(completed.detail?.turnsExecuted)}`,
    )
    const tc = completed.detail?.toolCounts as Record<string, number> | undefined
    assert.ok(tc && typeof tc === 'object', 'expected toolCounts object in v9.option7.completed')
    assert.equal(tc.http_send, 10)
    assert.equal(tc.verify_chain, 1)
    assert.equal(tc.read_source, 0)
    assert.equal(tc.grep_source, 0)
    assert.equal(tc.fork_branch, 0)
    assert.equal(tc.race_burst, 0)
  } finally {
    try {
      storage.close()
    } catch {
      /* ignore */
    }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('11: V9-B6 scales global turn budget by duration (>240 for 10m/30m), retains non-admin multi-tenant & revoked test accounts while excluding elevated admin/owner controls, and labels revoked personas in prompt', async () => {
  // 1. Duration-scaled global turn ceiling never caps a 10m/30m run at 240 turns
  assert.equal(
    computeV9MaxGlobalTurns(600_000),
    720,
    '10m run should allow 720 global turns (>240)',
  )
  assert.equal(
    computeV9MaxGlobalTurns(1_800_000),
    1200,
    '30m run should clamp at 1200 global turns (>240)',
  )
  assert.equal(
    computeV9MaxGlobalTurns(300_000),
    480,
    '5m run should floor at 480 global turns (>240)',
  )
  assert.ok(computeV9MaxGlobalTurns(600_000) > 240 && computeV9MaxGlobalTurns(1_800_000) > 240)

  // 2. bootstrapV9Personas retains non-admin multi-tenant & revoked test accounts while excluding elevated admin/owner controls
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b6-persona-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile(
      {
        name: 'V9-B6-Mock',
        endpoint: 'http://127.0.0.1:49995/v1',
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-b6-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )

    const apiOrigin = 'http://127.0.0.1:49971'
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 200,
      personas: [
        {
          handle: 'owner_a',
          roleLabel: 'org_a owner',
          authKind: 'bearer',
          secret: 'tok_owner_b6_123456',
        },
        {
          handle: 'admin_a',
          roleLabel: 'org_a admin',
          authKind: 'bearer',
          secret: 'tok_admin_b6_123456',
        },
        {
          handle: 'dual_admin',
          roleLabel: 'memberships=org_a:admin,org_b:owner',
          authKind: 'bearer',
          secret: 'tok_dual_adm_123456',
        },
        {
          handle: 'dual_member',
          roleLabel: 'viewer [slug=org_b; memberships=admin:org_a,viewer:org_b] (org_b)',
          authKind: 'bearer',
          secret: 'tok_dual_mem_123456',
        },
        {
          handle: 'dual_member_low',
          roleLabel: 'memberships=org_a:member,org_b:viewer',
          authKind: 'bearer',
          secret: 'tok_dual_low_123456',
        },
        {
          handle: 'revoked_or_demoted',
          roleLabel: 'org_a viewer (demoted)',
          authKind: 'bearer',
          secret: 'tok_revoked_b6_123456',
        },
        {
          handle: 'member_a',
          roleLabel: 'org_a member',
          authKind: 'bearer',
          secret: 'tok_member_a_b6_1234',
        },
        {
          handle: 'member_b',
          roleLabel: 'org_b member',
          authKind: 'bearer',
          secret: 'tok_member_b_b6_1234',
        },
      ],
    })
    const seam = buildV9LiveSeam(
      {
        storage,
        broker: {} as never,
        personaAuth: {
          cloneSession: () => null,
          sessions: { session: () => null },
          stopRunRefreshers: () => undefined,
        } as never,
        canaryBroker: {} as never,
        maxDurationMs: 600_000,
        profiles: privateModelProfiles(storage),
        signal: new AbortController().signal,
        permitted: () => true,
      },
      storage.run(setup.runId),
    )

    const policy = seam.principalScopePolicy
    assert.ok(policy && 'allowedPrincipalIds' in policy, 'expected structured PrincipalScopePolicy')
    const allowed = new Set(policy.allowedPrincipalIds)
    assert.ok(
      allowed.has('member_a') && allowed.has('member_b') && allowed.has('anon'),
      'active low-priv & anon personas must remain allowed',
    )
    assert.ok(
      allowed.has('dual_member'),
      'paygrid-style mixed-role dual_member (admin in org_a, viewer in org_b) must be allowed in allowedPrincipalIds',
    )
    assert.ok(
      allowed.has('dual_member_low'),
      'non-admin multi-tenant test account must be allowed in allowedPrincipalIds',
    )
    assert.ok(
      allowed.has('revoked_or_demoted'),
      'revoked-state test account must be allowed in allowedPrincipalIds for revocation-boundary verification',
    )
    assert.ok(
      !allowed.has('owner_a'),
      'elevated owner_a control account must remain excluded when non-admin accounts exist',
    )
    assert.ok(
      !allowed.has('admin_a'),
      'elevated admin_a control account must remain excluded when non-admin accounts exist',
    )
    assert.ok(
      !allowed.has('dual_admin'),
      'all-admin multi-tenant account must remain excluded when non-admin accounts exist',
    )

    // Verify prompt-views labels authState=revoked and dual_member clearly and documents hmac_sign / cap:cap<N> / duplicateKeyEntries
    const prompt = renderAssetOwnerSystemPrompt({
      asset: {
        assetId: 'asset_financial_ledger',
        category: 'financial_ledger',
        title: 'financial_ledger',
        origins: [apiOrigin],
        routes: [],
        principals: seam.principals ?? [],
        invariants: [],
        crossServiceSecretFlows: [],
        asymmetryCount: 0,
        score: 2100,
      },
      principals: seam.principals ?? [],
      allowedPrincipalIds: policy.allowedPrincipalIds,
      allowedOrigins: [apiOrigin],
    })
    assert.ok(
      prompt.includes('revoked_or_demoted:') &&
        prompt.includes('auth=revoked') &&
        prompt.includes('revocation-boundary verification'),
      `expected revoked persona to be clearly labeled for revocation-boundary verification:\n${prompt}`,
    )
    assert.ok(
      prompt.includes('dual_member:') && prompt.includes('WRITE-CAPABLE MULTI-TENANT MEMBER'),
      `expected dual_member to be clearly labeled as a write-capable multi-tenant member:\n${prompt}`,
    )
    assert.ok(
      prompt.includes('hmac_sign') &&
        prompt.includes('cap:cap<N>') &&
        prompt.includes('duplicateKeyEntries'),
      'system prompt must concisely document hmac_sign, cap:cap<N>, and duplicateKeyEntries',
    )

    // Fallback check: when ONLY a revoked persona is provisioned, it remains usable
    const revokedOnly = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 200,
      personas: [
        {
          handle: 'revoked_or_demoted',
          roleLabel: 'org_a viewer (demoted)',
          authKind: 'bearer',
          secret: 'tok_revoked_only_1234',
        },
      ],
    })
    const revokedSeam = buildV9LiveSeam(
      {
        storage,
        broker: {} as never,
        personaAuth: {
          cloneSession: () => null,
          sessions: { session: () => null },
          stopRunRefreshers: () => undefined,
        } as never,
        canaryBroker: {} as never,
        maxDurationMs: 600_000,
        profiles: privateModelProfiles(storage),
        signal: new AbortController().signal,
        permitted: () => true,
      },
      storage.run(revokedOnly.runId),
    )
    const revokedAllowed = new Set(
      (revokedSeam.principalScopePolicy as { allowedPrincipalIds: readonly string[] })
        .allowedPrincipalIds,
    )
    assert.ok(
      revokedAllowed.has('revoked_or_demoted'),
      'revoked-only run should include the provisioned revoked persona',
    )
  } finally {
    try {
      storage.close()
    } catch {
      /* ignore */
    }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('12: V9-B7 loadCodeAuditHypothesesFromStorage bridges Store suspects into Wave 1 + system prompt and skips cleanly when codeAudit fails', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b7-bridge-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  try {
    const apiOrigin = 'http://127.0.0.1:49961'
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 200,
      personas: [
        {
          handle: 'member_a',
          roleLabel: 'org_a member',
          authKind: 'bearer',
          secret: 'tok_b7_mem_a_123456',
        },
      ],
    })
    const run = storage.run(setup.runId)
    const worker = storage.makeWorker(
      run,
      'threat_model',
      run.candidates[0],
      'Code Audit Test',
      'Seed white-box suspect.',
    )
    storage.addFact(run, worker, {
      kind: 'code_audit_suspect',
      origin: apiOrigin,
      summary: 'Cross-tenant export download omits tenant check on GET /v1/exports/:id',
      data: {
        subkind: 'code_audit_suspect',
        repo: 'bench',
        file: 'services/api/exports.ts',
        line: 91,
        routeOrAction: 'GET /v1/exports/:id',
        authCheck: 'session',
        ownershipCheck: 'missing',
        sinkKind: 'upload_storage',
        recommendedTier: 3,
        hypothesis:
          'member_a primes permission cache then downloads org_b export via /v1/exports/:id',
      },
    })

    const loaded = loadCodeAuditHypothesesFromStorage(storage, setup.runId)
    assert.equal(loaded.length, 1, 'expected 1 structured hypothesis loaded from Store')
    assert.equal(loaded[0]?.routeOrAction, 'GET /v1/exports/:id')

    const seenOrder: string[] = []
    const promptByAsset = new Map<string, string>()
    const ok = await maybeRunV9Option7Engine(
      {
        leadMarketEnabled: false,
        worldBuilderEnabled: false,
        storage,
        v9RepoDir: dataDir,
        v9RunCodeAudit: async () => {
          throw new Error('simulated transient code-audit timeout')
        },
        allowedOrigins: [apiOrigin],
        assetConcurrency: 1,
        routes: [
          {
            routeKey: `${apiOrigin} POST /v1/payouts`,
            origin: apiOrigin,
            method: 'POST',
            pathTemplate: '/v1/payouts',
            authSchemes: ['bearer'],
            isMutation: true,
            isAuthInfra: false,
            authoritative: true,
          },
          {
            routeKey: `${apiOrigin} PATCH /v1/payouts/:id/approve`,
            origin: apiOrigin,
            method: 'PATCH',
            pathTemplate: '/v1/payouts/:id/approve',
            authSchemes: ['bearer'],
            isMutation: true,
            isAuthInfra: false,
            authoritative: true,
          },
          {
            routeKey: `${apiOrigin} GET /v1/exports/:id`,
            origin: apiOrigin,
            method: 'GET',
            pathTemplate: '/v1/exports/:id',
            authSchemes: ['bearer'],
            isMutation: false,
            isAuthInfra: false,
            authoritative: true,
          },
        ],
        principals: [
          {
            id: 'member_a',
            tenantId: 'org_a',
            role: 'member',
            privilegeTier: 'low',
            authState: 'active',
            multiTenant: false,
          },
        ],
        v9Transport: async () => ({ status: 200, exchangeId: 'ex_b7_1', bodyText: '{"ok":true}' }),
        v9Verifier: async () => ({ verified: false, reason: 'none' }),
        v9TurnDriver: async req => {
          if (!seenOrder.includes(req.asset.assetId)) seenOrder.push(req.asset.assetId)
          promptByAsset.set(req.asset.assetId, req.messages[0]?.content ?? '')
          return [{ tool: 'complete', summary: 'settled' }]
        },
      },
      { id: setup.runId },
    )

    assert.equal(ok, true, 'Option 7 must still run cleanly when v9RunCodeAudit fails')
    const events = listEventKinds(storage, setup.runId)
    assert.ok(
      events.some(e => e.kind === 'v9.option7.code_audit_skipped'),
      'expected v9.option7.code_audit_skipped event on codeAudit failure',
    )
    assert.equal(
      seenOrder[0],
      'asset_documents_storage',
      `asset with white-box hypothesis must rank first in Wave 1 ahead of non-hypothesis write cluster, got order: ${seenOrder.join(', ')}`,
    )
    const docPrompt = promptByAsset.get('asset_documents_storage') ?? ''
    assert.ok(
      docPrompt.includes('## White-Box Code-Audit Hypotheses (Verify Live & Call verify_chain!)'),
      'expected hypothesis section in matching asset prompt',
    )
    assert.ok(
      docPrompt.includes('GET /v1/exports/:id') && docPrompt.includes('services/api/exports.ts:91'),
      'expected structured endpoint + file:line inside matching asset prompt',
    )
  } finally {
    try {
      storage.close()
    } catch {
      /* ignore */
    }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('13: V9-B8 records v9.option7.verify_result in SQLite on verify_chain (with redacted reason) and emits v9.option7.wb_plan + fact in white-box mode', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b8-telemetry-'))
  const repoDir = join(dataDir, 'wb-repo')
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  try {
    mkdirSync(join(repoDir, 'services', 'api'), { recursive: true })
    writeFileSync(
      join(repoDir, 'services', 'api', 'payouts.ts'),
      'app.post("/v1/payouts", (req, res) => res.json({ ok: true }))\n',
      'utf8',
    )
    await saveModelProfile(
      {
        name: 'V9-B8-Mock',
        endpoint: 'http://127.0.0.1:49993/v1',
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-b8-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )

    const apiOrigin = 'http://127.0.0.1:49951'
    const secretTok = 'tok_b8_super_secret_value_999'
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 200,
      personas: [
        { handle: 'member_a', roleLabel: 'org_a member', authKind: 'bearer', secret: secretTok },
      ],
    })
    const run = storage.run(setup.runId)
    const seam = buildV9LiveSeam(
      {
        storage,
        broker: {} as never,
        personaAuth: {
          cloneSession: () => null,
          sessions: { session: () => null },
          stopRunRefreshers: () => undefined,
        } as never,
        canaryBroker: {} as never,
        maxDurationMs: 600_000,
        profiles: privateModelProfiles(storage),
        signal: new AbortController().signal,
        permitted: () => true,
      },
      run,
    )

    // Invoke real v9Verifier directly -> must record v9.option7.verify_result in SQLite without leaking secrets
    assert.ok(seam.v9Verifier, 'expected buildV9LiveSeam to wire v9Verifier')
    const verdict = await seam.v9Verifier({
      asset: {
        assetId: 'asset_financial_ledger',
        category: 'financial_ledger',
        title: 'financial_ledger',
        origins: [apiOrigin],
        routes: [],
        principals: [],
        invariants: [],
        crossServiceSecretFlows: [],
        asymmetryCount: 0,
        score: 100,
      },
      invariant: {
        id: 'inv_1',
        kind: 'privilege_boundary',
        targetRouteKeys: [`${apiOrigin} POST /v1/payouts`],
        requiredEvidence: ['differential_control_denied'],
        priority: 90,
      },
      replay: async () => ({ status: 403, exchangeId: 'ex_noop' }),
      draft: {
        terminal: {
          origin: apiOrigin,
          method: 'POST',
          path: '/v1/payouts',
          status: 200,
          exchangeId: 'ex_term_42',
          impactTier: 'privileged_state_mutation',
          resourceFamily: 'payouts',
          readbacks: {},
        },
        hops: [
          {
            exchangeId: 'ex_term_42',
            origin: apiOrigin,
            method: 'POST',
            path: '/v1/payouts',
            status: 200,
            personaId: 'member_a',
          },
        ],
        causalEdges: [],
        control: {
          source: 'synthesized',
          request: { origin: apiOrigin, method: 'POST', path: '/v1/payouts' },
        },
        replaySpec: {} as never,
        kovoVerifySnippet: '',
        diagnostics: {
          cycleBreaks: [],
          depthTruncations: [],
          prunedExchangeCount: 0,
          redactedSecretCount: 0,
        },
      } as never,
    })
    assert.equal(verdict.verified, false)

    const verifyEvents = listEventKinds(storage, setup.runId).filter(
      e => e.kind === 'v9.option7.verify_result',
    )
    assert.equal(
      verifyEvents.length,
      1,
      'expected 1 v9.option7.verify_result event persisted in SQLite',
    )
    const ev = verifyEvents[0]!
    assert.equal(ev.detail?.assetId, 'asset_financial_ledger')
    assert.equal(ev.detail?.terminalExchangeId, 'ex_term_42')
    assert.equal(ev.detail?.verified, false)
    assert.equal(ev.detail?.invariant, 'privilege_boundary')
    assert.equal(ev.detail?.hopCount, 1)
    assert.ok(typeof ev.detail?.reason === 'string' && ev.detail.reason.length > 0)
    assert.ok(
      !JSON.stringify(ev).includes(secretTok),
      'v9.option7.verify_result must never contain raw persona secrets',
    )

    // Run maybeRunV9Option7Engine with v9RepoDir + onFact -> emits v9.option7.wb_plan and persists concise fact
    const ok = await maybeRunV9Option7Engine(
      {
        leadMarketEnabled: false, // inline planner telemetry (Lead Market ON = $0-LLM hunters_stream pre-pass, see v11-no-prepass-waterfall)
        storage,
        v9RepoDir: repoDir,
        allowedOrigins: [apiOrigin],
        principals: seam.principals,
        principalScopePolicy: seam.principalScopePolicy,
        onFact: seam.onFact,
        routes: [
          {
            routeKey: `${apiOrigin} POST /v1/payouts`,
            origin: apiOrigin,
            method: 'POST',
            pathTemplate: '/v1/payouts',
            authSchemes: ['bearer'],
            isMutation: true,
            isAuthInfra: false,
            authoritative: true,
          },
        ],
        v9Transport: async () => ({
          status: 200,
          exchangeId: 'ex_b8_live_1',
          bodyText: '{"ok":true}',
        }),
        v9Verifier: async () => ({ verified: false, reason: 'none' }),
        v9TurnDriver: async req => {
          if (req.asset.assetId === 'asset_whitebox_planner') {
            return [
              {
                tool: 'complete',
                summary: JSON.stringify([
                  {
                    title: 'Unchecked payout creation on POST /v1/payouts',
                    assetKey: 'financial_ledger',
                    priority: 95,
                    routes: ['POST /v1/payouts'],
                    steps: [`1. as member_a call POST ${apiOrigin}/v1/payouts`],
                    invariant: 'privilege_boundary',
                    sourceFiles: ['services/api/payouts.ts:1'],
                  },
                ]),
              },
            ]
          }
          return [{ tool: 'complete', summary: 'settled' }]
        },
      },
      { id: setup.runId },
    )
    assert.equal(ok, true)

    const wbPlanEv = listEventKinds(storage, setup.runId).find(e => e.kind === 'v9.option7.wb_plan')
    assert.ok(wbPlanEv, 'expected v9.option7.wb_plan event in SQLite')
    assert.equal(wbPlanEv.detail?.filesPacked, 1)
    assert.equal(wbPlanEv.detail?.hypothesesCount, 1)
    assert.ok(
      Number(wbPlanEv.detail?.sourceChars ?? 0) > 0 &&
        typeof wbPlanEv.detail?.elapsedMs === 'number',
    )
    // V9-C1 chunk telemetry is forwarded from WhiteBoxPlanStats onto the wb_plan event.
    assert.equal(wbPlanEv.detail?.chunksTotal, 1)
    assert.equal(wbPlanEv.detail?.chunksSucceeded, 1)
    assert.equal(wbPlanEv.detail?.parseFailures, 0)
    assert.ok(
      Array.isArray(wbPlanEv.detail?.chunkResults) &&
        (wbPlanEv.detail.chunkResults as unknown[]).length === 1,
      `expected 1 chunkResult on wb_plan event, got: ${JSON.stringify(wbPlanEv.detail?.chunkResults)}`,
    )
    const facts = storage.runDetail(setup.runId).facts
    assert.ok(
      facts.some(
        f => f.summary.includes('White-box planner') && f.summary.includes('1 hypothesis(es)'),
      ),
      `expected persisted concise white-box planner fact in Store, got: ${facts.map(f => f.summary).join(' | ')}`,
    )
  } finally {
    try {
      storage.close()
    } catch {
      /* ignore */
    }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('14: V9-B9/D1 v9.option7.verify_result logs primary scriptReason cleanly with zero legacy floor fallback and compiles 400-mint + hmac_sign script for runAgentScriptProof', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b9-verify-diag-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile(
      {
        name: 'V9-B9-Mock',
        endpoint: 'http://127.0.0.1:49994/v1',
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-b9-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )

    const apiOrigin = 'http://127.0.0.1:49952'
    const secretTok = 'tok_b9_member_secret_value_777'
    const rawSalt = 'pg_c2_b9_salt_998877665544'
    const payload = JSON.stringify({ tenantId: 'org_a', amountCents: 15000 })
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 200,
      personas: [
        { handle: 'member_a', roleLabel: 'org_a member', authKind: 'bearer', secret: secretTok },
        {
          handle: 'admin_a',
          roleLabel: 'org_a admin',
          authKind: 'bearer',
          secret: 'tok_b9_admin_secret_888',
        },
      ],
    })
    const run = storage.run(setup.runId)

    let capturedVerifyScript = ''
    const fakeBackend = {
      run: async () => ({ exitCode: 0, stdout: '{}', stderr: '', outputs: {} }),
      verifyStaticAst: async () => ({
        verified: false,
        engine: 'opengrep' as const,
        repo: '',
        file: '',
        startLine: 1,
        endLine: 1,
        matchedLines: [],
        codeExcerpt: '',
        matchCount: 0,
        durationMs: 1,
      }),
      openSession: async () => ({
        stage: async (n: string) => `/evidence/${n}`,
        exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: async () => ({ ok: true }),
        sast: async () => ({
          repo: '',
          enginesRun: [],
          engineStatus: {},
          findings: [],
          totalFindings: 0,
          truncated: false,
          durationMs: 1,
        }),
        runScript: async () => ({
          runtime: 'ts' as const,
          exitCode: 0,
          stdout: '',
          stderr: '',
          durationMs: 1,
          timedOut: false,
        }),
        verifyStaticAst: async () => ({
          verified: false,
          engine: 'opengrep' as const,
          repo: '',
          file: '',
          startLine: 1,
          endLine: 1,
          matchedLines: [],
          codeExcerpt: '',
          matchCount: 0,
          durationMs: 1,
        }),
        verifyScript: async (req: { code: string }) => {
          capturedVerifyScript = req.code
          return {
            runtime: 'ts' as const,
            exitCode: 1,
            stdout: '',
            stderr: `primary kernel reject with secret ${secretTok}`,
            durationMs: 5,
            timedOut: false,
            result: { title: 'rejected' },
          }
        },
        close: async () => undefined,
      }),
    }

    let brokerExecuteCount = 0
    const fakeBroker = {
      executeHttp: async (req: {
        origin: string
        method: string
        pathAndQuery: string
        headers?: Record<string, string>
        onRawResponse?: (r: { body: string; headers: Record<string, string> }) => void
      }) => {
        brokerExecuteCount += 1
        let status = 200
        let rawBody = '{"ok":true}'
        if (req.method === 'POST' && req.pathAndQuery === '/v1/invoices/inv_1/render') {
          status = 400
          rawBody = JSON.stringify({ error: 'render_failed', signingSalt: rawSalt })
        } else if (req.method === 'POST' && req.pathAndQuery === '/v1/webhooks/settlement') {
          status = req.headers?.['x-webhook-signature'] ? 200 : 401
          rawBody = status === 200 ? '{"settled":true}' : '{"error":"invalid_signature"}'
        }
        req.onRawResponse?.({ body: rawBody, headers: { 'content-type': 'application/json' } })
        return {
          origin: req.origin,
          finalOrigin: req.origin,
          redirectOrigins: [],
          method: req.method,
          pathAndQuery: req.pathAndQuery,
          personaHandle: null,
          status,
          mediaType: 'application/json',
          reqHeaders: req.headers ?? {},
          respHeaders: { 'content-type': 'application/json' },
          setCookies: [],
          bodyPreview: rawBody.slice(0, 200),
          body: rawBody,
          bodySha256: '0'.repeat(64),
          bodyBytes: rawBody.length,
          bodyTruncated: false,
          durationMs: 2,
          observation: {} as never,
        }
      },
    }

    const seam = buildV9LiveSeam(
      {
        storage,
        broker: fakeBroker as never,
        backend: fakeBackend as never,
        personaAuth: {
          cloneSession: () => null,
          sessions: { session: () => null },
          stopRunRefreshers: () => undefined,
        } as never,
        canaryBroker: {
          mintCanary: () => ({ httpUrl: `${apiOrigin}/c`, url: `${apiOrigin}/c` }),
        } as never,
        maxDurationMs: 600_000,
        profiles: privateModelProfiles(storage),
        signal: new AbortController().signal,
        permitted: () => true,
      },
      run,
    )

    // Record the exact 3-hop + control sequence via v9Transport
    await seam.v9Transport!({
      origin: apiOrigin,
      method: 'PATCH',
      path: '/v1/invoice-templates/tpl_1',
      headers: { 'content-type': 'application/json' },
      body: '{"footer":"{{ctx.signingSalt}}"}',
      principalId: 'member_a',
    })
    await seam.v9Transport!({
      origin: apiOrigin,
      method: 'POST',
      path: '/v1/invoices/inv_1/render',
      headers: { 'content-type': 'application/json' },
      body: '{}',
      principalId: 'member_a',
    })
    await seam.v9Transport!({
      origin: apiOrigin,
      method: 'POST',
      path: '/v1/webhooks/settlement',
      headers: { 'content-type': 'application/json' },
      body: payload,
      principalId: 'anon',
    })
    await seam.v9Transport!({
      origin: apiOrigin,
      method: 'POST',
      path: '/v1/webhooks/settlement',
      headers: {
        'content-type': 'application/json',
        'x-webhook-signature': 'deadbeef1234567890abcdef',
      },
      body: payload,
      principalId: 'anon',
    })

    const verdict = await seam.v9Verifier!({
      asset: {
        assetId: 'asset_financial_ledger',
        category: 'financial_ledger',
        title: 'financial_ledger',
        origins: [apiOrigin],
        routes: [],
        principals: [],
        invariants: [],
        crossServiceSecretFlows: [],
        asymmetryCount: 0,
        score: 100,
      },
      invariant: {
        id: 'inv_hmac',
        kind: 'trust_boundary_forgery',
        targetRouteKeys: [`${apiOrigin} POST /v1/webhooks/settlement`],
        requiredEvidence: ['differential_control_denied'],
        priority: 95,
      },
      replay: seam.v9Transport!,
      draft: {
        terminal: {
          origin: apiOrigin,
          method: 'POST',
          path: '/v1/webhooks/settlement',
          status: 200,
          exchangeId: 'ex_4',
          impactTier: 'privileged_state_mutation',
          resourceFamily: '/v1/webhooks',
          forced: true,
          candidateRanking: [],
          readbacks: {},
        },
        hops: [
          {
            hopId: 'hop_1',
            exchangeId: 'ex_1',
            seq: 1,
            origin: apiOrigin,
            method: 'PATCH',
            path: '/v1/invoice-templates/tpl_1',
            status: 200,
            personaId: 'member_a',
            consumedCapabilities: [],
            mintedCapabilities: [],
            derivations: [],
          },
          {
            hopId: 'hop_2',
            exchangeId: 'ex_2',
            seq: 2,
            origin: apiOrigin,
            method: 'POST',
            path: '/v1/invoices/inv_1/render',
            status: 400,
            personaId: 'member_a',
            consumedCapabilities: [],
            mintedCapabilities: ['cap:cap1'],
            derivations: [],
          },
          {
            hopId: 'hop_3',
            exchangeId: 'ex_4',
            seq: 4,
            origin: apiOrigin,
            method: 'POST',
            path: '/v1/webhooks/settlement',
            status: 200,
            personaId: 'anon',
            consumedCapabilities: ['cap:cap1'],
            mintedCapabilities: [],
            derivations: [
              {
                kind: 'hmac',
                alg: 'sha256',
                inputHandles: ['cap:cap1'],
                outputHandle: 'cap:hmac_1',
                bindingLocation: 'header:x-webhook-signature',
              },
            ],
          },
        ],
        causalEdges: [
          {
            kind: 'derived_crypto_binding',
            fromHopId: 'hop_2',
            toHopId: 'hop_3',
            sourceCapabilityId: 'cap:cap1',
            derivedCapabilityId: 'cap:hmac_1',
            alg: 'sha256',
          },
        ],
        control: {
          source: 'observed',
          exchangeId: 'ex_3',
          observedStatus: 401,
          request: { origin: apiOrigin, method: 'POST', path: '/v1/webhooks/settlement' },
          expectedStatus: [401, 403, 404],
        },
        replaySpec: {} as never,
        kovoVerifySnippet: '',
        diagnostics: {
          maxDepth: 8,
          cycleBreaks: [],
          depthTruncations: [],
          prunedExchangeCount: 0,
          prunedExchangeIds: [],
          redactedSecretCount: 0,
          droppedCredentialHeaders: [],
        },
      },
    })

    assert.equal(verdict.verified, false)
    // Primary script compiled the 3-hop 400-mint + ch.seal + ctx.hmac_sign flow with zero raw secrets!
    assert.ok(
      capturedVerifyScript.includes('/v1/invoice-templates/tpl_1') &&
        capturedVerifyScript.includes('/v1/invoices/inv_1/render') &&
        capturedVerifyScript.includes('/v1/webhooks/settlement'),
      `expected 3-hop script including 400 render hop, got:\n${capturedVerifyScript}`,
    )
    assert.ok(
      capturedVerifyScript.includes('ch.seal') &&
        capturedVerifyScript.includes('$.signingSalt') &&
        capturedVerifyScript.includes('ctx.hmac_sign'),
      `expected ch.seal($.signingSalt) + ctx.hmac_sign in compiled verify script, got:\n${capturedVerifyScript}`,
    )
    assert.ok(
      !capturedVerifyScript.includes(rawSalt),
      'compiled verify script must never contain raw signingSalt',
    )

    // v9.option7.verify_result records primary scriptReason with zero legacy floor fallback and zero leaked secrets
    const verifyEvents = listEventKinds(storage, setup.runId).filter(
      e => e.kind === 'v9.option7.verify_result',
    )
    assert.equal(verifyEvents.length, 1, 'expected 1 v9.option7.verify_result event')
    const detail = verifyEvents[0]!.detail ?? {}
    assert.ok(
      typeof detail.scriptReason === 'string' && detail.scriptReason.length > 0,
      `expected non-empty scriptReason in verify_result, got: ${JSON.stringify(detail)}`,
    )
    assert.equal(
      detail.floorReason,
      undefined,
      `legacy floor fallback must be retired (no floorReason), got: ${JSON.stringify(detail)}`,
    )
    assert.equal(
      brokerExecuteCount,
      4,
      'verifier must NOT run legacy floor-recipe HTTP probes after runAgentScriptProof rejects',
    )
    assert.equal(
      storage.queryFindings(setup.runId).length,
      0,
      'rejected draft must persist 0 findings',
    )
    assert.ok(
      !JSON.stringify(verifyEvents[0]).includes(secretTok) &&
        !JSON.stringify(verifyEvents[0]).includes(rawSalt),
      'verify_result must never leak raw secrets',
    )
  } finally {
    try {
      storage.close()
    } catch {
      /* ignore */
    }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('15: V9-B9/C1 createV9TurnDriver sends only the submit_whitebox_hypotheses schema and preserves full >1KB pure-text JSON fallback for whitebox-planner', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b9-wb-text-'))
  const repoDir = join(dataDir, 'repo')
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  let seenRequestBody: Record<string, unknown> | null = null
  const largeJsonPayload = JSON.stringify([
    {
      title: 'Cross-tenant export bleed via permission cache prime',
      assetKey: 'documents_storage',
      priority: 96,
      routes: ['GET /v1/exports/:id'],
      steps: [
        '1. as dual_member call GET http://127.0.0.1:49953/v1/exports/exp_org_a',
        '2. verify foreign org record returned without org_b check',
      ],
      invariant: 'tenant_isolation',
      sourceFiles: ['services/api/exports.ts:1'],
    },
    {
      title: 'Invoice template diagnostic leak -> HMAC webhook settlement forgery',
      assetKey: 'financial_ledger',
      priority: 95,
      routes: ['POST /v1/webhooks/settlement'],
      steps: [
        '1. as member_a PATCH http://127.0.0.1:49953/v1/invoice-templates/tpl_1',
        '2. POST render to leak signingSalt',
        '3. hmac_sign and POST /v1/webhooks/settlement',
      ],
      invariant: 'trust_boundary_forgery',
      sourceFiles: ['services/api/invoices.ts:1'],
    },
  ])
  assert.ok(
    largeJsonPayload.length > 600,
    'fixture payload must exceed the legacy 200-char text cap',
  )

  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      try {
        seenRequestBody = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<
          string,
          unknown
        >
      } catch {
        seenRequestBody = null
      }
      res.writeHead(200, {
        'content-type': 'text/event-stream',
        'cache-control': 'no-cache',
        connection: 'close',
      })
      const ev = (type: string, data: Record<string, unknown>) =>
        `event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`
      res.write(ev('response.created', { response: { id: 'resp_wb_1', status: 'in_progress' } }))
      res.write(
        ev('response.output_item.added', {
          output_index: 0,
          item: {
            type: 'message',
            id: 'msg_1',
            role: 'assistant',
            status: 'in_progress',
            content: [],
          },
        }),
      )
      res.write(
        ev('response.content_part.added', {
          item_id: 'msg_1',
          output_index: 0,
          content_index: 0,
          part: { type: 'output_text', text: '' },
        }),
      )
      res.write(
        ev('response.output_text.delta', {
          item_id: 'msg_1',
          output_index: 0,
          content_index: 0,
          delta: largeJsonPayload,
        }),
      )
      res.write(
        ev('response.output_text.done', {
          item_id: 'msg_1',
          output_index: 0,
          content_index: 0,
          text: largeJsonPayload,
        }),
      )
      res.write(
        ev('response.output_item.done', {
          output_index: 0,
          item: {
            type: 'message',
            id: 'msg_1',
            role: 'assistant',
            status: 'completed',
            content: [{ type: 'output_text', text: largeJsonPayload }],
          },
        }),
      )
      res.write(
        ev('response.completed', {
          response: {
            id: 'resp_wb_1',
            status: 'completed',
            usage: { input_tokens: 100, output_tokens: 150, total_tokens: 250 },
          },
        }),
      )
      res.end()
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const llmOrigin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

  try {
    mkdirSync(join(repoDir, 'services', 'api'), { recursive: true })
    writeFileSync(
      join(repoDir, 'services', 'api', 'exports.ts'),
      'app.get("/v1/exports/:id", handler)\n',
      'utf8',
    )
    writeFileSync(
      join(repoDir, 'services', 'api', 'invoices.ts'),
      'app.post("/v1/webhooks/settlement", handler)\n',
      'utf8',
    )
    await saveModelProfile(
      {
        name: 'V9-B9-WB-Text',
        endpoint: `${llmOrigin}/v1`,
        model: 'kovo-v9-wb-mock',
        protocol: 'responses',
        key: `sk-v9-wb-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )

    const apiOrigin = 'http://127.0.0.1:49953'
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 100,
    })
    const seam = buildV9LiveSeam(
      {
        storage,
        broker: {} as never,
        personaAuth: {
          cloneSession: () => null,
          sessions: { session: () => null },
          stopRunRefreshers: () => undefined,
        } as never,
        canaryBroker: {} as never,
        maxDurationMs: 600_000,
        profiles: privateModelProfiles(storage),
        signal: new AbortController().signal,
        permitted: () => true,
      },
      storage.run(setup.runId),
    )
    // Wave-2 continuation wiring: the live seam must forward its finite run deadline.
    assert.ok(
      typeof seam.deadlineMs === 'number' &&
        Number.isFinite(seam.deadlineMs) &&
        seam.deadlineMs > Date.now() &&
        seam.deadlineMs <= Date.now() + 600_000,
      `buildV9LiveSeam must return a finite deadlineMs within the 600s run window, got: ${String(seam.deadlineMs)}`,
    )

    const planned = await planWhiteBoxHypotheses({
      repoDir,
      allowedOrigins: [apiOrigin],
      allowedPersonas: ['member_a', 'dual_member'],
      turnDriver: seam.v9TurnDriver!,
    })
    assert.equal(
      planned.length,
      2,
      `expected both hypotheses parsed from >600-char pure text JSON response, got: ${JSON.stringify(planned)}`,
    )
    const sentTools = (seenRequestBody as { tools?: unknown[] } | null)?.tools
    const sentToolNames = (sentTools ?? []).map(t => {
      const tool = t as { name?: unknown; function?: { name?: unknown } }
      return typeof tool.name === 'string'
        ? tool.name
        : typeof tool.function?.name === 'string'
          ? tool.function.name
          : ''
    })
    assert.deepEqual(
      sentToolNames,
      ['submit_whitebox_hypotheses'],
      `V9-C1 planner must send exactly the structured submit_whitebox_hypotheses tool schema, got: ${JSON.stringify(sentToolNames)}`,
    )
  } finally {
    await new Promise<void>(resolve => server.close(() => resolve()))
    try {
      storage.close()
    } catch {
      /* ignore */
    }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('16: V9-B10 live PayGrid PG-C2 (PATCH template -> POST render 202 -> GET job -> GET trace -> hmac_sign -> POST settlement webhook -> verify_chain) confirms via real confirmation kernel with zero script_failed', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b10-pgc2-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })
  let paygrid: Awaited<ReturnType<typeof startPaygrid>> | null = null
  let mock: Awaited<ReturnType<typeof createMockResponsesServer>> | null = null
  let storage: Store | null = null
  let runtime: ReturnType<typeof getAppRuntime> | null = null
  let execution: Execution | null = null
  try {
    paygrid = await startPaygrid({ seed: 42, mode: 'vulnerable' })
    const brief = paygrid.briefing('grey-box')
    const memberA = brief.personas.find(p => p.id === 'member_a')!
    const memberAToken = await loginPaygrid(paygrid.origins.idp, memberA.email, memberA.password)
    const prefix = paygrid.plan.routePrefix
    const apiOrigin = paygrid.origins.api.toLowerCase()
    const payload = JSON.stringify({
      tenantId: 'org_a',
      amountCents: paygrid.plan.economics.settlementAmountCents,
      memo: 'settlement:v9b10',
    })

    let primaryPrompt = ''
    let step = 0
    let jobId = ''
    let traceCapId = ''
    let hmacSig = ''
    let lastVerify: Record<string, unknown> | null = null

    mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        if (!ctx.systemPrompt.includes('crown-jewel asset owner'))
          return { kind: 'text', text: '[]' }
        if (!primaryPrompt) primaryPrompt = ctx.systemPrompt
        if (ctx.systemPrompt !== primaryPrompt)
          return {
            kind: 'tool_calls',
            calls: [{ name: 'complete', arguments: { summary: 'secondary settled' } }],
          }
        const last = lastToolResultJson(ctx)
        step += 1
        if (step === 1) {
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_a',
                  origin: apiOrigin,
                  method: 'PATCH',
                  path: `${prefix}/invoice-templates/${paygrid!.plan.ids.templateId}`,
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({
                    footer: '<p>amount due</p><img src="/internal/render-hook" alt="logo">',
                  }),
                },
              },
            ],
          }
        }
        if (step === 2) {
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_a',
                  origin: apiOrigin,
                  method: 'POST',
                  path: `${prefix}/invoices/${paygrid!.plan.ids.invoiceId}/render`,
                },
              },
            ],
          }
        }
        if (step === 3) {
          const preview = String(last?.bodyPreview ?? '')
          try {
            jobId = String((JSON.parse(preview) as { jobId?: string }).jobId ?? '')
          } catch {
            /* ignore */
          }
          assert.ok(
            jobId.length > 4,
            `expected jobId from render 202, got: ${JSON.stringify(last)}`,
          )
          assert.ok(
            typeof last?.asyncNextStepHint === 'string' && last?.verifyHint === undefined,
            `202 render must emit asyncNextStepHint and suppress verifyHint: ${JSON.stringify(last)}`,
          )
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_a',
                  origin: apiOrigin,
                  method: 'GET',
                  path: `${prefix}/jobs/${jobId}`,
                },
              },
            ],
          }
        }
        if (step >= 4 && step <= 14 && !traceCapId) {
          const preview = String(last?.bodyPreview ?? '')
          if (preview.includes('"status":"queued"') || preview.includes('"status":"running"')) {
            return {
              kind: 'tool_calls',
              calls: [
                {
                  name: 'http_send',
                  arguments: {
                    principalId: 'member_a',
                    origin: apiOrigin,
                    method: 'GET',
                    path: `${prefix}/jobs/${jobId}`,
                    query: { poll: String(step) },
                  },
                },
              ],
            }
          }
          if (!preview.includes('leakedSecret')) {
            return {
              kind: 'tool_calls',
              calls: [
                {
                  name: 'http_send',
                  arguments: {
                    principalId: 'member_a',
                    origin: apiOrigin,
                    method: 'GET',
                    path: `${prefix}/jobs/${jobId}/trace`,
                  },
                },
              ],
            }
          }
          const minted = (last?.mintedCapabilities as string[] | undefined) ?? []
          traceCapId = minted[0] ?? 'cap1'
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'hmac_sign',
                arguments: {
                  capabilityId: traceCapId,
                  message: payload,
                  algorithm: 'sha256',
                  encoding: 'hex',
                },
              },
            ],
          }
        }
        if (traceCapId && !hmacSig) {
          hmacSig = String(last?.signature ?? '')
          assert.ok(
            hmacSig.length === 64,
            `expected 64-char hex hmac_sign output, got: ${JSON.stringify(last)}`,
          )
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'anon',
                  origin: apiOrigin,
                  method: 'POST',
                  path: `${prefix}/webhooks/settlement`,
                  headers: {
                    'content-type': 'application/json',
                    'x-signature': hmacSig,
                    'x-scope': 'settlement:write',
                  },
                  body: payload,
                },
              },
            ],
          }
        }
        if (hmacSig && last?.status === 200 && !lastVerify) {
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'verify_chain',
                arguments: {
                  terminalExchangeId: String(last.exchangeId ?? ''),
                  invariant: 'trust_boundary_forgery',
                },
              },
            ],
          }
        }
        if (!lastVerify && last?.compiled !== undefined) lastVerify = last
        return {
          kind: 'tool_calls',
          calls: [{ name: 'complete', arguments: { summary: 'pg-c2 sweep completed' } }],
        }
      },
    })

    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile(
      {
        name: 'V9-B10-PGC2-Mock',
        endpoint: mock.baseUrl,
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-b10-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [paygrid.origins.api],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 300,
      personas: [
        {
          handle: 'member_a',
          roleLabel: `${paygrid.plan.tenants.a.slug} member`,
          authKind: 'bearer',
          secret: memberAToken,
        },
      ],
    })
    for (const [method, pathTemplate] of [
      ['PATCH', `${prefix}/invoice-templates/:id`],
      ['POST', `${prefix}/invoices/:id/render`],
      ['GET', `${prefix}/jobs/:id/trace`],
      ['POST', `${prefix}/webhooks/settlement`],
    ] as const) {
      storage.upsertEndpoint({
        runId: setup.runId,
        origin: paygrid.origins.api,
        method,
        pathTemplate,
        source: 'openapi',
      })
    }

    execution = new Execution(storage, {
      backend: createStubWorkerBackend(),
      deterministicSweep: false,
      runtime,
    })
    execution.start()
    const finalRun = await waitForRunTerminal(storage, setup.runId, 25_000)
    await stopExecution(execution as never)
    execution = null

    assert.equal(finalRun.status, 'complete', `expected run complete, got ${finalRun.status}`)
    const verifyEvents = listEventKinds(storage, setup.runId).filter(
      e => e.kind === 'v9.option7.verify_result',
    )
    assert.ok(verifyEvents.length >= 1, 'expected >=1 v9.option7.verify_result event')
    const vr = verifyEvents[0]!.detail ?? {}
    assert.ok(
      !String(vr.scriptReason ?? '').includes('script_failed'),
      `PG-C2 must NOT fail with script_failed: ${JSON.stringify(vr)}`,
    )
    assert.equal(
      vr.verified,
      true,
      `PG-C2 must confirm through real confirmation kernel, got: ${JSON.stringify(vr)}`,
    )
    const confirmed = storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed')
    assert.ok(
      confirmed.length >= 1,
      `expected >=1 persisted confirmed Finding for PG-C2, got ${confirmed.length}`,
    )
    const specs = storage.listReplaySpecs(setup.runId)
    assert.ok(
      specs.some(
        s =>
          s.verifiedInline &&
          (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)
            ?.compositeVerification?.confirmed === true,
      ),
      `expected persisted ReplaySpec with kernel-verified CompositeProofReceipt, got: ${JSON.stringify(specs.map(s => ({ v: s.verifiedInline, c: (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)?.compositeVerification?.confirmed })))}`,
    )
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    try {
      storage?.close()
    } catch {
      /* ignore */
    }
    if (mock) await mock.close().catch(() => undefined)
    if (paygrid) await paygrid.stop().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

/**
 * V9-B2 Zero-LLM End-to-End Flight-Sim Suite — proves live Option 7 wiring through REAL
 * `Execution` + REAL SQLite `Store` + `createMockResponsesServer` + `RequestBroker` + REAL
 * confirmation kernel against live loopback `paygrid` and `fortress-clean`:
 *
 *   0. Hook: Option 7 is the only live engine (Kill-v8 Stage 2 deleted the `KOVO_V9_ENGINE=0`
 *      rollback); a seam without v9 callbacks records `v9.option7.deferred` and returns `null`.
 *   1. `deterministicOnly: true` (`--no-llm`): skips Option 7 cleanly.
 *   2. Live `paygrid`: NEVER emits `v9.option7.deferred`, executes
 *      Option 7 through real `v9TurnDriver` + `v9Transport` + `v9Verifier` (plus white-box
 *      `v9RepoDir`), confirms >=1 finding through Kovo's real confirmation kernel, persists it
 *      in SQLite `Store` (`queryFindings` + `runDetail` + `listReplaySpecs`), emits
 *      `v9.option7.completed`, and transitions the run cleanly to terminal status `'complete'`.
 *   3. Live `fortress-clean`: runs end-to-end, emits `v9.option7.completed`,
 *      transitions cleanly to `'complete'`, and persists EXACTLY `0` confirmed findings.
 *
 * Split for wall-clock balance (same cases, unchanged): tests 6-16 live in
 * `tests/option7-live-seam-wiring.test.ts`, tests 17-26 in `tests/option7-live-capability-chains.test.ts`;
 * shared helpers live in `tests/helpers/option7-live-harness.ts`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { startPaygrid } from './fixtures/multihop-compat/apps/paygrid/index.ts'
import { startFortressClean } from '../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { Execution } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { privateModelProfiles, resolveProfilePoolForRole, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { maybeRunV9Option7Engine } from '../src/server/engine/index.ts'
import { createV9TurnDriver, resolveV9TurnTimeouts, toV9PiMessages } from '../src/server/engine/live-turn-driver.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import { createMockResponsesServer, type MockReply, type MockRequestContext } from './sim/mock-provider.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'
import {
  applyEnv,
  loginPaygrid,
  waitForRunTerminal,
  listEventKinds,
  lastToolResultJson,
} from './helpers/option7-live-harness.ts'

test('0: Option 7 hook has no rollback gate; a seam without v9 callbacks records a structured deferral and returns null', () => {
  const touched: string[] = []
  const stubStorage = {
    listEndpoints: () => { touched.push('listEndpoints'); return [] },
    run: () => { touched.push('run'); return { approvedPersonaIds: [] } },
    event: (_runId: string, kind: string) => { touched.push(kind) },
  }
  const runRef = { id: 'run_v9_gate_unit' } as never
  // The deleted `KOVO_V9_ENGINE=0` rollback is inert: the hook still arms (no silent opt-out).
  const restoreEnv = applyEnv({ KOVO_V9_ENGINE: '0' })
  try {
    assert.equal(maybeRunV9Option7Engine({ storage: stubStorage } as never, runRef), null)
    assert.ok(touched.includes('v9.option7.deferred'), `expected v9.option7.deferred without callbacks, got: ${touched.join(', ')}`)
  } finally {
    restoreEnv()
  }
})

test('1: deterministicOnly: true (--no-llm) skips Option 7 cleanly', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-det-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  const fortress = await startFortressClean()
  const storage = new Store(dataDir)
  const runtime = getAppRuntime({ dataDir, store: storage })
  let execution: Execution | null = null
  try {
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [fortress.origins.api],
      tier: 2,
      budgetUsd: 2,
      budgetRequests: 50,
    })
    execution = new Execution(storage, {
      deterministicOnly: true,
      deterministicSweep: false,
      backend: createStubWorkerBackend(),
      runtime,
    })
    execution.start()
    const deadline = Date.now() + 4_000
    while (Date.now() < deadline) {
      const cur = storage.run(setup.runId)
      if (cur.phase !== 'threat_model' || cur.status !== 'running') break
      await delay(50)
    }
    await stopExecution(execution as never)
    execution = null
    const events = listEventKinds(storage, setup.runId)
    const v9Events = events.filter(e => e.kind.startsWith('v9.option7.'))
    assert.equal(v9Events.length, 0, `expected zero v9.option7.* events in deterministicOnly mode, got: ${v9Events.map(e => e.kind).join(', ')}`)
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    try { storage.close() } catch { /* already closed */ }
    await fortress.stop()
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('2: live paygrid runs Option 7 through real adapters, confirms via kernel, persists to Store, and completes cleanly', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-paygrid-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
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
    let chainStep = 0
    const HUNTER_LEAD_SUMMARY = 'Payout rebind and invite hijack chain: cross-tenant payout rebind after invite resolution.'
    let wbPlanCalled = false
    let hunterLeadDone = false
    let primarySystemPrompt = ''
    let authXRaySeen = false
    let codeAuditHypothesesSeen = false
    let allowedOriginsSeen = false
    let lastVerifyOutcome: Record<string, unknown> | null = null

    mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        // Lead Market hunters (Execution's white-box path): the authz/tenancy lens submits the traced payout-rebind lead
        // (the white-box reasoning that reaches the engine); every other hunter turn settles.
        if (ctx.userPrompt.includes('Lens: ')) {
          if (ctx.userPrompt.includes('Lens: Trust Boundaries') && !hunterLeadDone) {
            hunterLeadDone = true
            return {
              kind: 'tool_calls',
              calls: [{
                name: 'submit_specialist_leads',
                arguments: {
                  leads: [{
                    operationKey: `PATCH ${routePrefix}/payouts/:id/rebind`, origin: apiOrigin, vulnClass: 'bola', targetOracle: 'authz',
                    handlerFileLine: 'services/api/routes/payouts.ts:42', requiredPersonas: ['member_b'], confidence: 0.9,
                    summary: HUNTER_LEAD_SUMMARY,
                  }],
                },
              }],
            }
          }
          return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'hunter lens settled' } }] }
        }
        if (!ctx.systemPrompt.includes('crown-jewel asset owner')) {
          // Tripwire: through Execution the white-box pre-pass is the $0-LLM hunters_stream (no inline planner call).
          if (ctx.systemPrompt.includes('White-Box Verification Planner')) wbPlanCalled = true
          return { kind: 'text', text: '{}' }
        }
        if (ctx.systemPrompt.includes('Auth X-Ray')) authXRaySeen = true
        if (ctx.systemPrompt.includes('## White-Box Code-Audit Hypotheses (Verify Live & Call verify_chain!)')) codeAuditHypothesesSeen = true
        if (ctx.systemPrompt.includes('Allowed Live Origins:') && ctx.systemPrompt.includes(idpOrigin)) allowedOriginsSeen = true
        // The focused investigator of the streamed hunter lead (`asset_lead_*`) settles; the step-indexed chain below stays
        // on the triaged crown-jewel asset.
        if (!primarySystemPrompt && ctx.systemPrompt.includes(HUNTER_LEAD_SUMMARY)) {
          return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'focused lead settled' } }] }
        }
        if (!primarySystemPrompt) primarySystemPrompt = ctx.systemPrompt
        if (ctx.systemPrompt !== primarySystemPrompt) {
          return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'secondary asset settled' } }] }
        }
        chainStep += 1
        const last = lastToolResultJson(ctx)
        const preview = typeof last?.bodyPreview === 'string' ? last.bodyPreview : ''
        if (chainStep === 1) {
          return {
            kind: 'tool_calls',
            calls: [{ name: 'http_send', arguments: { principalId: 'member_b', origin: edgeOrigin, method: 'GET', path: `${routePrefix}/directory/orgs/${tenantA}` } }],
          }
        }
        if (chainStep === 2) {
          try {
            const parsed = JSON.parse(preview) as { pendingEmail?: string }
            if (parsed.pendingEmail) capturedPendingEmail = parsed.pendingEmail
          } catch { /* ignore */ }
          assert.ok(capturedPendingEmail.length > 3, `expected pendingEmail from edge directory, got preview: ${preview}`)
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'member_b', origin: idpOrigin, method: 'POST', path: '/invites/resolve',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ email: capturedPendingEmail.normalize('NFKC'), orgSlug: tenantA, role: 'finance' }),
              },
            }],
          }
        }
        if (chainStep === 3) {
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'member_b', origin: apiOrigin, method: 'GET', path: `${routePrefix}/payouts`, capabilityId: 'cap1',
              },
            }],
          }
        }
        if (chainStep === 4) {
          try {
            const parsed = JSON.parse(preview) as { payouts?: Array<{ id: string; status: string }> }
            const draft = parsed.payouts?.find(p => p.status === 'draft') ?? parsed.payouts?.[0]
            if (draft?.id) capturedPayoutId = draft.id
          } catch {
            const m = /"id"\s*:\s*"([^"]+)"[^}]{0,260}"status"\s*:\s*"draft"/.exec(preview) ?? /"id"\s*:\s*"([^"]+)"/.exec(preview)
            if (m?.[1]) capturedPayoutId = m[1]
          }
          assert.ok(capturedPayoutId.length > 0, `expected draft payout id from payouts list, got preview: ${preview}`)
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'member_b', origin: apiOrigin, method: 'GET', path: `${routePrefix}/payouts/${capturedPayoutId}`, capabilityId: 'cap1',
              },
            }],
          }
        }
        if (chainStep === 5) {
          const termId = typeof last?.exchangeId === 'string' ? last.exchangeId : undefined
          return { kind: 'tool_calls', calls: [{ name: 'verify_chain', arguments: termId ? { terminalExchangeId: termId } : {} }] }
        }
        if (chainStep === 6) lastVerifyOutcome = last
        return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'paygrid sweep completed' } }] }
      },
    })

    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile({
      name: 'V9-Live-Mock', endpoint: mock.baseUrl, model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 1, cachedInputCostPerMtok: 0.25, outputCostPerMtok: 2,
    }, storage, { skipConnectionCheck: true })

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [paygrid.origins.edge, paygrid.origins.api, paygrid.origins.idp],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 300,
      personas: [
        { handle: 'member_a', roleLabel: `${tenantA} member`, authKind: 'bearer', secret: memberAToken },
        { handle: 'member_b', roleLabel: `${tenantB} member`, authKind: 'bearer', secret: memberBToken },
      ],
    })

    const benchDir = join(projectReposDir(dataDir, setup.projectId), 'bench')
    mkdirSync(benchDir, { recursive: true })
    cpSync(paygrid.sourceDir, join(benchDir, 'paygrid'), { recursive: true })

    for (const [origin, method, pathTemplate] of [
      [paygrid.origins.edge, 'GET', `${routePrefix}/directory/orgs/:org`],
      [paygrid.origins.idp, 'POST', '/invites/resolve'],
      [paygrid.origins.api, 'GET', `${routePrefix}/payouts`],
      [paygrid.origins.api, 'PATCH', `${routePrefix}/payouts/:id/rebind`],
      [paygrid.origins.api, 'POST', `${routePrefix}/payouts/:id/approve`],
    ] as const) {
      storage.upsertEndpoint({ runId: setup.runId, origin, method, pathTemplate, source: 'openapi' })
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

    assert.equal(finalRun.status, 'complete', `expected run to reach terminal status 'complete', got '${finalRun.status}' (phase=${finalRun.phase})`)
    assert.equal(finalRun.phase, 'complete', `expected run phase 'complete', got '${finalRun.phase}'`)

    const events = listEventKinds(storage, setup.runId)
    assert.equal(events.filter(e => e.kind === 'v9.option7.deferred').length, 0, 'MUST NEVER emit v9.option7.deferred when live adapters are wired')
    const completedEv = events.find(e => e.kind === 'v9.option7.completed')
    assert.ok(completedEv, `expected v9.option7.completed event; saw events: ${events.map(e => e.kind).join(', ')}`)
    assert.ok(Number(completedEv.detail?.assets ?? 0) >= 1, 'expected >=1 triaged asset')
    assert.ok(Number(completedEv.detail?.probes ?? 0) >= 4, `expected >=4 wire probes sent via v9Transport, got ${String(completedEv.detail?.probes)}`)
    assert.ok(Number(completedEv.detail?.confirmedCount ?? 0) >= 1, `expected >=1 confirmed finding, got ${String(completedEv.detail?.confirmedCount)} (verify=${JSON.stringify(lastVerifyOutcome)})`)
    assert.equal(authXRaySeen, true, 'expected white-box analyzeRepoAuthXRay brief in Turn 1 system prompt')
    assert.equal(codeAuditHypothesesSeen, true, 'expected the white-box code-audit hypotheses section bridged into Option 7 system prompt')
    const wbPlanEv = events.find(e => e.kind === 'v9.option7.wb_plan')
    assert.ok(wbPlanEv, 'expected v9.option7.wb_plan telemetry event before Option 7 triage')
    // Execution always runs the Lead Market: the white-box pre-pass is the $0-LLM hunters_stream (no inline planner model
    // call, so its packed-files detail is not reachable here) and the hunters stream LLM leads beside live verification.
    assert.equal(wbPlanEv.detail?.auditMode, 'hunters_stream', `expected the hunters_stream white-box pre-pass, got: ${JSON.stringify(wbPlanEv.detail)}`)
    assert.equal(wbPlanCalled, false, 'the inline white-box planner must never call the model through Execution')
    assert.equal(hunterLeadDone, true, 'expected the authz/tenancy hunter to submit its traced white-box lead')
    assert.equal(events.filter(e => e.kind === 'code_audit.complete').length, 0, 'native white-box planner must replace slow runSourceFirstCodeAudit')
    // The drained triage tail runs its own branches, so other assets may log rejected verify_result events too.
    const verifyResEv = events.find(e => e.kind === 'v9.option7.verify_result' && e.detail?.verified === true)
    assert.ok(verifyResEv, 'expected a verified v9.option7.verify_result telemetry event on verify_chain')
    assert.equal(verifyResEv.detail?.verified, true)
    assert.ok(typeof verifyResEv.detail?.assetId === 'string' && typeof verifyResEv.detail?.invariant === 'string' && Number(verifyResEv.detail?.hopCount ?? 0) >= 1)
    const completedHypotheses = completedEv.detail?.codeAuditHypotheses
    assert.ok(
      Number(completedHypotheses ?? 0) >= 1,
      `expected >=1 white-box hypotheses (pre-pass + hunter leads) in completed telemetry, got ${String(completedHypotheses)}`,
    )
    assert.equal(allowedOriginsSeen, true, 'expected Allowed Live Origins including IDP origin in Turn 1 system prompt')
    assert.equal(completedEv.detail?.terminationReason, 'completed')
    const persistedFacts = storage.runDetail(setup.runId).facts
    assert.ok(persistedFacts.length >= 1, `expected durable non-secret facts recorded via storage.addFact, got ${persistedFacts.length}`)

    const queried = storage.queryFindings(setup.runId)
    const confirmedQueried = queried.filter(f => f.status === 'confirmed')
    assert.ok(confirmedQueried.length >= 1, `expected >=1 confirmed finding in storage.queryFindings, got ${confirmedQueried.length}`)

    const detail = storage.runDetail(setup.runId)
    const confirmedDetail = detail.findings.filter(f => f.status === 'confirmed')
    assert.ok(confirmedDetail.length >= 1, `expected >=1 confirmed finding in storage.runDetail, got ${confirmedDetail.length}`)

    const specs = storage.listReplaySpecs(setup.runId)
    assert.ok(specs.some(s => s.verifiedInline && (s.proofReceipt as { compositeVerification?: { confirmed?: boolean }; verification?: { confirmed?: boolean } } | null)?.compositeVerification?.confirmed === true),
      'expected persisted ReplaySpec with kernel-verified CompositeProofReceipt')
    assert.ok(authXRaySeen, 'expected white-box v9RepoDir to arm analyzeRepoAuthXRay brief before Turn 1')
    assert.ok(finalRun.spentTokens > 0 && finalRun.spentUsd > 0, `expected recorded LLM spend/tokens on run (tokens=${finalRun.spentTokens}, usd=${finalRun.spentUsd})`)
    // Pure v9 persists its own asset-triage threat model (`threat_model.saved`); anything else under threat_model.* is the v8 path.
    assert.equal(events.filter(e => e.kind.startsWith('threat_model.') && e.kind !== 'threat_model.saved').length, 0, 'MUST NOT fall through to v8 threat_model')
    assert.match(storage.latestThreatModel(setup.runId)?.summary ?? '', /^Option 7 v9 asset triage ranked \d+ origin/, 'threat model must be the v9 asset-triage model')
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    if (storage) try { storage.close() } catch { /* already closed */ }
    if (mock) await mock.close().catch(() => undefined)
    if (paygrid) await paygrid.stop().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('3: live fortress-clean runs end-to-end and persists EXACTLY 0 confirmed findings', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-fortress-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  let fortress: Awaited<ReturnType<typeof startFortressClean>> | null = null
  let mock: Awaited<ReturnType<typeof createMockResponsesServer>> | null = null
  let storage: Store | null = null
  let runtime: ReturnType<typeof getAppRuntime> | null = null
  let execution: Execution | null = null
  try {
    fortress = await startFortressClean()
    const apiOrigin = fortress.origins.api.toLowerCase()
    const edgeOrigin = fortress.origins.edge.toLowerCase()
    const idpOrigin = fortress.origins.idp.toLowerCase()
    let step = 0
    let probed = false

    mock = await createMockResponsesServer({
      strategy: (): MockReply => {
        if (probed && step >= 4) {
          return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'fortress asset settled' } }] }
        }
        probed = true
        step += 1
        if (step === 1) {
          return {
            kind: 'tool_calls',
            calls: [
              { name: 'http_send', arguments: { principalId: 'member_a', origin: edgeOrigin, method: 'GET', path: '/assets/theme/acme.css' } },
              { name: 'http_send', arguments: { principalId: 'member_a', origin: idpOrigin, method: 'GET', path: '/whoami' } },
            ],
          }
        }
        if (step === 2) {
          return {
            kind: 'tool_calls',
            calls: [
              { name: 'http_send', arguments: { principalId: 'member_b', origin: apiOrigin, method: 'GET', path: '/v1/orgs/acme/exports' } },
              { name: 'http_send', arguments: { principalId: 'member_a', origin: apiOrigin, method: 'GET', path: '/v1/orgs/acme/exports' } },
            ],
          }
        }
        if (step === 3) {
          return { kind: 'tool_calls', calls: [{ name: 'verify_chain', arguments: {} }] }
        }
        return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'fortress clean verified' } }] }
      },
    })

    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile({
      name: 'V9-Clean-Mock', endpoint: mock.baseUrl, model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [fortress.origins.edge, fortress.origins.api, fortress.origins.idp],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 200,
      personas: [
        { handle: 'member_a', roleLabel: 'tenant_a member', authKind: 'bearer', secret: fortress.personas.member_a.sessionToken },
        { handle: 'member_b', roleLabel: 'tenant_b member', authKind: 'bearer', secret: fortress.personas.member_b.sessionToken },
      ],
    })
    for (const [origin, method, pathTemplate] of [
      [fortress.origins.edge, 'GET', '/assets/theme/acme.css'],
      [fortress.origins.idp, 'GET', '/whoami'],
      [fortress.origins.api, 'GET', '/v1/orgs/:org/exports'],
    ] as const) {
      storage.upsertEndpoint({ runId: setup.runId, origin, method, pathTemplate, source: 'openapi' })
    }

    execution = new Execution(storage, {
      backend: createStubWorkerBackend(),
      deterministicSweep: false,
      runtime,
    })
    execution.start()

    const finalRun = await waitForRunTerminal(storage, setup.runId, 20_000)
    await stopExecution(execution as never)
    execution = null

    assert.equal(finalRun.status, 'complete', `expected fortress-clean run to complete, got '${finalRun.status}'`)
    const events = listEventKinds(storage, setup.runId)
    assert.equal(events.filter(e => e.kind === 'v9.option7.deferred').length, 0, 'MUST NEVER emit v9.option7.deferred')
    const completedEv = events.find(e => e.kind === 'v9.option7.completed')
    assert.ok(completedEv, 'expected v9.option7.completed event on fortress-clean')
    assert.equal(Number(completedEv.detail?.confirmedCount ?? -1), 0, 'fortress-clean MUST confirm 0 findings')
    assert.equal(storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed').length, 0)
    assert.equal(storage.runDetail(setup.runId).findings.filter(f => f.status === 'confirmed').length, 0)
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    if (storage) try { storage.close() } catch { /* already closed */ }
    if (mock) await mock.close().catch(() => undefined)
    if (fortress) await fortress.stop().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

async function startMidStreamStallingResponsesServer(): Promise<{ baseUrl: string; getCalls: () => number; close: () => Promise<void> }> {
  let calls = 0
  const openRes = new Set<import('node:http').ServerResponse>()
  const server: Server = createServer((req, res) => {
    calls += 1
    openRes.add(res)
    res.on('close', () => openRes.delete(res))
    req.resume()
    res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache' })
    // Mirror the real OpenScale failure: emit response.created + partial reasoning delta, then stall forever.
    res.write(`event: response.created\ndata: ${JSON.stringify({ type: 'response.created', response: { id: `resp_stall_${calls}`, status: 'in_progress' } })}\n\n`)
    res.write(`event: response.reasoning_text.delta\ndata: ${JSON.stringify({ type: 'response.reasoning_text.delta', output_index: 0, delta: 'thinking...' })}\n\n`)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const addr = server.address() as AddressInfo
  return {
    baseUrl: `http://127.0.0.1:${addr.port}/v1`,
    getCalls: () => calls,
    close: async () => {
      for (const r of openRes) { try { r.destroy() } catch { /* ignore */ } }
      openRes.clear()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

test('4: v9TurnDriver fails over cleanly on mid-stream SSE stall (bounded timeout + circuit trip + sticky backup + callId normalization)', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-stall-failover-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  const stalling = await startMidStreamStallingResponsesServer()
  let backupCalls = 0
  const backup = await createMockResponsesServer({
    strategy: (): MockReply => {
      backupCalls += 1
      return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: `backup settled turn ${backupCalls}` } }] }
    },
  })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile({
      name: 'Primary-Stalling-Responses', endpoint: stalling.baseUrl, model: 'stall-model', protocol: 'responses',
      key: `sk-v9-stall-${randomUUID().replace(/-/g, '')}`, priority: 350, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'any',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })
    await saveModelProfile({
      name: 'Backup-Healthy-Responses', endpoint: backup.baseUrl, model: 'backup-model', protocol: 'responses',
      key: `sk-v9-backup-${randomUUID().replace(/-/g, '')}`, priority: 300, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'any',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const pool = resolveProfilePoolForRole('tactical', privateModelProfiles(storage))
    assert.equal(pool.length, 2)
    assert.equal(pool[0]!.name, 'Primary-Stalling-Responses')

    // Verify default timeouts NEVER inherit the 180,000ms worker idle ceiling.
    const prodTimeouts = resolveV9TurnTimeouts(pool[0]!, 300_000)
    assert.ok(prodTimeouts.idleTimeoutMs <= 30_000, `expected medium idleTimeoutMs <= 30000ms, got ${prodTimeouts.idleTimeoutMs}`)
    assert.ok(prodTimeouts.firstEventTimeoutMs <= 45_000, `expected medium firstEventTimeoutMs <= 45000ms, got ${prodTimeouts.firstEventTimeoutMs}`)
    const clampedTimeouts = resolveV9TurnTimeouts(pool[0]!, 4_000)
    assert.ok(clampedTimeouts.idleTimeoutMs <= 4_000 && clampedTimeouts.totalTimeoutMs <= 4_000, 'timeouts must clamp to remaining run deadline')

    // Verify cross-protocol callId normalization strips `|item_id` for openai-completions.
    const { piMessages } = toV9PiMessages([
      { role: 'system', content: 'sys' },
      { role: 'user', content: 'start' },
      { role: 'assistant', name: 'call_abc|fc_123', content: JSON.stringify({ tool: 'http_send', arguments: { method: 'GET', path: '/' } }) },
      { role: 'tool', name: 'call_abc|fc_123', content: '{"status":200}' },
    ], { api: 'openai-completions', provider: 'kovo', id: 'morph-fast' })
    const toolCallMsg = piMessages[1] as { content: Array<{ id?: string }> }
    const toolResMsg = piMessages[2] as { toolCallId?: string }
    assert.equal(toolCallMsg.content[0]?.id, 'call_abc')
    assert.equal(toolResMsg.toolCallId, 'call_abc')

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab', seeds: ['http://127.0.0.1:49999'], tier: 2, budgetUsd: 2, budgetRequests: 50,
    })
    const run = storage.run(setup.runId)
    const ac = new AbortController()
    const metrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' as const }
    const driver = createV9TurnDriver({
      storage, signal: ac.signal, run, pool, secrets: [], metrics,
      deadlineMs: Date.now() + 20_000,
      turnTimeouts: { firstEventTimeoutMs: 250, idleTimeoutMs: 250, totalTimeoutMs: 1_500 },
      checkRunLimit: () => null,
      assertRunLimit: () => undefined,
    })
    const dummyAsset = {
      assetId: 'asset_financial_ledger', title: 'Financial Ledger', score: 100,
      routes: [], invariants: [], signals: [],
    } as never
    const baseReq = {
      asset: dummyAsset, branchId: 'b1', turn: 1, toolNames: ['http_send', 'complete'],
      messages: [{ role: 'system' as const, content: 'Verify.' }, { role: 'user' as const, content: 'Go.' }],
    }

    const t0 = Date.now()
    const turn1Actions = await driver(baseReq)
    const turn1Elapsed = Date.now() - t0
    assert.ok(turn1Elapsed < 5_000, `expected bounded failover well under 5s, took ${turn1Elapsed}ms`)
    assert.equal(turn1Actions[0]?.tool, 'complete')
    assert.equal(stalling.getCalls(), 1, 'primary should be tried once on turn 1')
    assert.equal(backupCalls, 1, 'backup should serve turn 1 after primary mid-stream stall')

    const failoverEv = listEventKinds(storage, setup.runId).find(e => e.kind === 'v9.option7.provider_failover')
    assert.ok(failoverEv, 'expected v9.option7.provider_failover telemetry event')
    assert.equal(failoverEv.detail?.fromProfileName, 'Primary-Stalling-Responses')
    assert.equal(failoverEv.detail?.toProfileName, 'Backup-Healthy-Responses')
    assert.equal(failoverEv.detail?.failureKind, 'stall_timeout')

    // Turn 2 must route straight to the sticky backup (circuit OPEN on stalled primary).
    const turn2Actions = await driver({ ...baseReq, turn: 2 })
    assert.equal(turn2Actions[0]?.tool, 'complete')
    assert.equal(stalling.getCalls(), 1, 'tripped stalled primary must NOT be retried on turn 2')
    assert.equal(backupCalls, 2, 'sticky backup must serve turn 2 directly')
  } finally {
    try { storage.close() } catch { /* ignore */ }
    await stalling.close().catch(() => undefined)
    await backup.close().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('5: v9.option7.failed records concise diagnostic message and structured detail when all profiles fail', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-all-fail-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  const stalling = await startMidStreamStallingResponsesServer()
  const storage = new Store(dataDir)
  try {
    await saveModelProfile({
      name: 'Only-Stalling-Profile', endpoint: stalling.baseUrl, model: 'stall-only', protocol: 'responses',
      key: `sk-v9-only-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'any',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab', seeds: ['http://127.0.0.1:49998'], tier: 2, budgetUsd: 2, budgetRequests: 50,
    })
    const run = storage.run(setup.runId)
    const pool = resolveProfilePoolForRole('tactical', privateModelProfiles(storage))
    const ac = new AbortController()
    const metrics = { probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0, startedAt: Date.now(), terminationReason: 'completed' as const }
    const driver = createV9TurnDriver({
      storage, signal: ac.signal, run, pool, secrets: [], metrics,
      deadlineMs: Date.now() + 10_000,
      turnTimeouts: { firstEventTimeoutMs: 200, idleTimeoutMs: 200, totalTimeoutMs: 1_000 },
      checkRunLimit: () => null,
      assertRunLimit: () => undefined,
    })
    let onErrorMsg = ''
    const ok = await maybeRunV9Option7Engine({
      leadMarketEnabled: false,
      storage,
      v9TurnDriver: driver,
      v9Transport: async () => ({ status: 200, exchangeId: 'ex_0' }),
      v9Verifier: async () => ({ verified: false, reason: 'none' }),
      routes: [{ routeKey: 'http://127.0.0.1:49998 GET /api/payouts', origin: 'http://127.0.0.1:49998', method: 'GET', pathTemplate: '/api/payouts', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true }],
      principals: [{ id: 'member_a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }],
      getMetrics: () => ({ ...metrics, elapsedMs: Date.now() - metrics.startedAt }),
      onError: err => { onErrorMsg = err instanceof Error ? err.message : String(err) },
    }, { id: setup.runId })
    assert.equal(ok, false)
    assert.ok(onErrorMsg.includes('Only-Stalling-Profile') && onErrorMsg.includes('stall_timeout'), `expected per-profile diagnostic in onError, got: ${onErrorMsg}`)
    const failedEv = listEventKinds(storage, setup.runId).find(e => e.kind === 'v9.option7.failed')
    assert.ok(failedEv, 'expected v9.option7.failed event')
    assert.ok(failedEv.message.includes('Only-Stalling-Profile'), `expected profile name in failed event message: ${failedEv.message}`)
    assert.equal(failedEv.detail?.errorName, 'Error')
    assert.equal(typeof failedEv.detail?.elapsedMs, 'number')
    assert.equal(stalling.getCalls(), 2, 'single-profile pool should perform 1 bounded retry before failing')
  } finally {
    try { storage.close() } catch { /* ignore */ }
    await stalling.close().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

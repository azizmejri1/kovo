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
 */
import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { startPaygrid } from './fixtures/multihop-compat/apps/paygrid/index.ts'
import { startFortressClean } from '../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { privateModelProfiles, resolveProfilePoolForRole, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { maybeRunV9Option7Engine, planWhiteBoxHypothesesDetailed, resolveV9RepoDir, runOption7V9Engine, computeV9DeadlineMs, buildV9LiveSeam, loadCodeAuditHypothesesFromStorage, type WhiteBoxPlanInput, type WhiteBoxPlanStats } from '../src/server/engine/index.ts'

// Hypotheses-only view over the single planner entry point (the thin wrapper export was retired in WB-4).
const planWhiteBoxHypotheses = async (input: WhiteBoxPlanInput) => [...(await planWhiteBoxHypothesesDetailed(input)).hypotheses]
import { compileCausalReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import { createV9TurnDriver, computeV9MaxGlobalTurns, resolveV9TurnTimeouts, toV9PiMessages } from '../src/server/engine/live-turn-driver.ts'
import { buildVerifyHint, extractMintedCandidates, matchHostExchangeIds, selectAutoVerifyCandidates } from '../src/server/engine/option7-helpers.ts'
import { normalizePathTemplate } from '../src/server/engine/negative-knowledge.ts'
import { buildVerifyRecoveryHint, type DiscoveredCapabilitySummary } from '../src/server/engine/option7-tools.ts'
import { renderAssetOwnerSystemPrompt } from '../src/server/engine/prompt-views.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import { createMockResponsesServer, type MockReply, type MockRequestContext } from './sim/mock-provider.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'

function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = new Map<string, string | undefined>()
  for (const [k, v] of Object.entries(vars)) {
    prev.set(k, process.env[k])
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => {
    for (const [k, v] of prev) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  }
}

async function loginPaygrid(idpOrigin: string, email: string, password: string): Promise<string> {
  const res = await fetch(`${idpOrigin}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password }),
  })
  assert.equal(res.status, 200, `paygrid login failed for ${email}: HTTP ${res.status}`)
  const body = (await res.json()) as { token?: string }
  assert.ok(typeof body.token === 'string' && body.token.length > 8, `missing session token for ${email}`)
  return body.token
}

async function waitForRunTerminal(storage: Store, runId: string, timeoutMs = 20_000): Promise<ReturnType<Store['run']>> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const cur = storage.run(runId)
    if (cur.status === 'complete' || cur.status === 'failed' || cur.status === 'stopped' || cur.status === 'budget_paused') {
      return cur
    }
    await delay(50)
  }
  return storage.run(runId)
}

function listEventKinds(storage: Store, runId: string): Array<{ kind: string; message: string; detail: Record<string, unknown> | null }> {
  const rows = storage.client.prepare(`SELECT kind, message, detail FROM events WHERE run_id = ? ORDER BY id ASC`).all(runId) as Array<{ kind: string; message: string; detail: string | null }>
  return rows.map(r => ({ kind: r.kind, message: r.message, detail: r.detail ? JSON.parse(r.detail) as Record<string, unknown> : null }))
}

function lastToolResultJson(ctx: MockRequestContext): Record<string, unknown> | null {
  if (!ctx.lastToolOutput) return null
  try { return JSON.parse(ctx.lastToolOutput) as Record<string, unknown> } catch { return null }
}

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
    const verifyResEv = events.find(e => e.kind === 'v9.option7.verify_result')
    assert.ok(verifyResEv, 'expected v9.option7.verify_result telemetry event on verify_chain')
    assert.equal(verifyResEv.detail?.verified, true)
    assert.ok(typeof verifyResEv.detail?.assetId === 'string' && typeof verifyResEv.detail?.invariant === 'string' && Number(verifyResEv.detail?.hopCount ?? 0) >= 1)
    assert.ok(Number(completedEv.detail?.codeAuditHypotheses ?? 0) >= 1, `expected >=1 white-box hypotheses (pre-pass + hunter leads) in completed telemetry, got ${String(completedEv.detail?.codeAuditHypotheses)}`)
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

test('6: messy-LLM malformed path + BrokerDenied on Turn 1 returns structured tool error, self-corrects on Turn 2, confirms via kernel, and records endpoints + direct white-box repoDir', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-messy-llm-'))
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
    let step = 0
    let primarySystemPrompt = ''
    let lastVerifyOutcome: Record<string, unknown> | null = null
    const observedErrors: Array<Record<string, unknown>> = []

    mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        if (!ctx.systemPrompt.includes('crown-jewel asset owner')) {
          if (ctx.systemPrompt.includes('Source-First Code Auditor') || ctx.userPrompt.includes('code_audit_suspect')) {
            return { kind: 'tool_calls', calls: [{ name: 'complete_intent', arguments: { status: 'partial', summary: 'Code audit settled cleanly.' } }] }
          }
          return { kind: 'text', text: '{}' }
        }
        if (!primarySystemPrompt) primarySystemPrompt = ctx.systemPrompt
        if (ctx.systemPrompt !== primarySystemPrompt) {
          return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'secondary settled' } }] }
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
              { name: 'http_send', arguments: { principalId: 'member_b', origin: edgeOrigin, method: 'GET', path: '/v1/bad path\nctrl' } },
              { name: 'http_send', arguments: { principalId: 'member_b', origin: 'http://127.0.0.1:1', method: 'GET', path: '/out-of-scope' } },
            ],
          }
        }
        if (step === 2) {
          // Turn 2: self-correct with a non-leading-slash relative path (auto-normalized to leading /)
          const noLeadingSlash = `${routePrefix.replace(/^\//, '')}/directory/orgs/${tenantA}`
          return {
            kind: 'tool_calls',
            calls: [{ name: 'http_send', arguments: { principalId: 'member_b', origin: edgeOrigin, method: 'GET', path: noLeadingSlash } }],
          }
        }
        if (step === 3) {
          try { capturedPendingEmail = (JSON.parse(preview) as { pendingEmail?: string }).pendingEmail ?? '' } catch { /* ignore */ }
          assert.ok(capturedPendingEmail.length > 3, `expected pendingEmail after recovery, got: ${preview}`)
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
        if (step === 4) {
          return {
            kind: 'tool_calls',
            calls: [{ name: 'http_send', arguments: { principalId: 'member_b', origin: apiOrigin, method: 'GET', path: `${routePrefix}/payouts`, capabilityId: 'cap1' } }],
          }
        }
        if (step === 5) {
          try {
            const parsed = JSON.parse(preview) as { payouts?: Array<{ id: string; status: string }> }
            capturedPayoutId = (parsed.payouts?.find(p => p.status === 'draft') ?? parsed.payouts?.[0])?.id ?? ''
          } catch {
            const m = /"id"\s*:\s*"([^"]+)"[^}]{0,260}"status"\s*:\s*"draft"/.exec(preview) ?? /"id"\s*:\s*"([^"]+)"/.exec(preview)
            if (m?.[1]) capturedPayoutId = m[1]
          }
          assert.ok(capturedPayoutId.length > 0, `expected draft payout id, got: ${preview}`)
          return {
            kind: 'tool_calls',
            calls: [{ name: 'http_send', arguments: { principalId: 'member_b', origin: apiOrigin, method: 'GET', path: `${routePrefix}/payouts/${capturedPayoutId}`, capabilityId: 'cap1' } }],
          }
        }
        if (step === 6) {
          const termId = typeof last?.exchangeId === 'string' ? last.exchangeId : undefined
          return { kind: 'tool_calls', calls: [{ name: 'verify_chain', arguments: termId ? { terminalExchangeId: termId } : {} }] }
        }
        if (step === 7) lastVerifyOutcome = last
        return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'recovered and verified' } }] }
      },
    })

    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile({
      name: 'V9-Messy-Mock', endpoint: mock.baseUrl, model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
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

    // Mount white-box repo in exact benchmark-multihop layout: <projectReposDir>/bench/paygrid
    const mountedPaygridDir = join(projectReposDir(dataDir, setup.projectId), 'bench', 'paygrid')
    mkdirSync(join(projectReposDir(dataDir, setup.projectId), 'bench'), { recursive: true })
    cpSync(paygrid.sourceDir, mountedPaygridDir, { recursive: true })
    assert.equal(resolveV9RepoDir(storage, setup.projectId), mountedPaygridDir, 'resolveV9RepoDir must resolve single mounted repo directly to bench/paygrid')

    // Notice: do NOT pre-seed storage.upsertEndpoint — verify v9Transport records discovered non-404 endpoints via noteEndpointProbe!
    execution = new Execution(storage, { backend: createStubWorkerBackend(), deterministicSweep: false, runtime })
    execution.start()

    const finalRun = await waitForRunTerminal(storage, setup.runId, 25_000)
    await stopExecution(execution as never)
    execution = null

    assert.equal(finalRun.status, 'complete', `expected messy-LLM run to recover and complete, got '${finalRun.status}'`)
    assert.ok(observedErrors.length >= 1, 'expected structured { ok: false } tool error returned to LLM on Turn 1')
    assert.ok(
      observedErrors.some(e => e.errorCode === 'ORIGIN_NOT_ALLOWED' || e.errorCode === 'BROKER_DENIED' || e.errorCode === 'MALFORMED_PATH'),
      `expected ORIGIN_NOT_ALLOWED/BROKER_DENIED/MALFORMED_PATH errorCode, got: ${JSON.stringify(observedErrors)}`,
    )
    const originErr = observedErrors.find(e => e.errorCode === 'ORIGIN_NOT_ALLOWED')
    assert.ok(originErr && Array.isArray(originErr.allowedOrigins) && originErr.allowedOrigins.length === 3, `expected ORIGIN_NOT_ALLOWED with all 3 approved origins, got: ${JSON.stringify(originErr)}`)
    assert.ok(observedErrors.every(e => typeof e.hint === 'string' && e.hint.length > 5), 'every structured tool error must include an actionable hint')

    const confirmed = storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed')
    assert.ok(confirmed.length >= 1, `expected >=1 kernel-confirmed finding after recovery, got ${confirmed.length} (verify=${JSON.stringify(lastVerifyOutcome)})`)

    const detail = storage.runDetail(setup.runId)
    assert.ok(detail.endpoints.length >= 3, `expected v9Transport noteEndpointProbe to discover >=3 non-404 endpoints, got ${detail.endpoints.length}`)
    const inv = detail.assignments.find(a => a.phase === 'investigation')
    assert.equal(inv?.status, 'complete', `expected Option 7 investigation assignment status 'complete', got '${inv?.status}'`)
    const completedEv = listEventKinds(storage, setup.runId).find(e => e.kind === 'v9.option7.completed')
    assert.ok(completedEv && Number(completedEv.detail?.authXRayRoutes ?? 0) > 0, 'expected white-box Auth X-Ray routes recorded in v9.option7.completed')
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

test('7: exception inside one asset owner is isolated and does NOT abort sibling assets', async () => {
  const seenAssets: string[] = []
  let firstAssetFailed = false
  let secondAssetCompleted = false
  const routes = [
    { routeKey: 'http://127.0.0.1:41001 POST /v1/payouts', origin: 'http://127.0.0.1:41001', method: 'POST', pathTemplate: '/v1/payouts', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: 'http://127.0.0.1:41002 POST /v1/invites', origin: 'http://127.0.0.1:41002', method: 'POST', pathTemplate: '/v1/invites', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
  ]
  const principals = [
    { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low' as const, authState: 'active' as const, multiTenant: false },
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
        return [{ tool: 'http_send', principalId: 'member_a', origin: req.asset.routes[0]!.origin, method: 'POST', path: req.asset.routes[0]!.pathTemplate }]
      }
      secondAssetCompleted = true
      return [{ tool: 'complete', summary: 'sibling asset completed' }]
    },
    maxAssets: 4,
  })

  assert.ok(result.assets.length >= 2, `expected >=2 triaged assets, got ${result.assets.length}`)
  assert.ok(seenAssets.length >= 2, `expected sibling asset to execute after asset 1 threw, saw: ${seenAssets.join(', ')}`)
  assert.equal(secondAssetCompleted, true, 'sibling asset must run and settle cleanly')
  assert.ok(result.notes.some(n => n.includes('isolated error') && n.includes('simulated unexpected asset-1 crash')), `expected isolated error note, got: ${JSON.stringify(result.notes)}`)
})

test('8: batch capability-matrix probe isolates BrokerDenied on a malformed candidate route while unlocking healthy routes', async () => {
  const origin = 'http://127.0.0.1:41010'
  const toolOutputs: Array<Record<string, unknown>> = []
  let turnNum = 0
  const result = await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run_v9_batch_probe_isolation',
    routes: [
      { routeKey: `${origin} POST /login`, origin, method: 'POST', pathTemplate: '/login', authSchemes: [], isMutation: true, isAuthInfra: true, authoritative: true },
      { routeKey: `${origin} GET /bad-route`, origin, method: 'GET', pathTemplate: '/bad-route', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /good-route`, origin, method: 'GET', pathTemplate: '/good-route', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    ],
    principals: [{ id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }],
    transport: async req => {
      if (req.path === '/bad-route') {
        const err = new Error('Request origin or path is malformed.')
        err.name = 'BrokerDenied'
        throw err
      }
      if (req.path === '/login') {
        return { status: 200, exchangeId: 'ex_login', bodyText: JSON.stringify({ access_token: 'tok_batch_isolation_1234567890' }) }
      }
      if (req.path === '/good-route') {
        return { status: req.capabilityId ? 200 : 401, exchangeId: req.capabilityId ? 'ex_unlock' : 'ex_401', bodyText: '{"ok":true}' }
      }
      return { status: 200, exchangeId: 'ex_other', bodyText: '{}' }
    },
    verifier: async () => ({ verified: false, reason: 'none' }),
    turnDriver: async req => {
      for (const m of req.messages) {
        if (m.role === 'tool') {
          try { toolOutputs.push(JSON.parse(m.content) as Record<string, unknown>) } catch { /* ignore */ }
        }
      }
      turnNum += 1
      if (turnNum === 1) {
        return [
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '//evil.example/steal' },
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: `${origin}/good-route` },
        ]
      }
      if (turnNum === 2) {
        return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: '/login', body: '{}' }]
      }
      return [{ tool: 'complete', summary: 'done' }]
    },
    maxAssets: 2,
    assetConcurrency: 1,
  })

  assert.ok(toolOutputs.some(o => o.ok === false && o.errorCode === 'MALFORMED_PATH'), 'protocol-relative path must return structured MALFORMED_PATH')
  assert.ok(result.capabilityUnlocks >= 1, `healthy sibling route /good-route must still unlock despite /bad-route BrokerDenied, got ${result.capabilityUnlocks}`)
  assert.ok(result.notes.some(n => n.includes('matrix probe skipped')), `expected matrix probe skip note, got: ${JSON.stringify(result.notes)}`)
})

test('9: computeV9DeadlineMs reserves 15s shutdown margin when maxDurationMs >= 30s and finalizeRun avoids illegal canceled -> complete transition', async () => {
  const t0 = 1_700_000_000_000
  assert.equal(computeV9DeadlineMs(t0, 600_000), t0 + 585_000, '10m run must finish 15s early')
  assert.equal(computeV9DeadlineMs(t0, 30_000), t0 + 15_000, '30s run must finish 15s early')
  assert.equal(computeV9DeadlineMs(t0, 20_000), t0 + 20_000, 'sub-30s run must keep its full budget')

  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-shutdown-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile({
      name: 'V9-Shutdown-Mock', endpoint: 'http://127.0.0.1:49997/v1', model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-shut-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: ['http://127.0.0.1:49991', 'http://127.0.0.1:49992'],
      tier: 2, budgetUsd: 2, budgetRequests: 50,
    })
    const run = storage.run(setup.runId)
    const profiles = privateModelProfiles(storage)
    const ac = new AbortController()
    const seam = buildV9LiveSeam({
      storage,
      broker: {} as never,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      canaryBroker: {} as never,
      maxDurationMs: 600_000,
      profiles,
      signal: ac.signal,
      permitted: () => true,
    }, run)

    assert.deepEqual([...(seam.allowedOrigins ?? [])].sort(), ['http://127.0.0.1:49991', 'http://127.0.0.1:49992'])
    seam.onFact?.({ kind: 'note', origin: 'http://127.0.0.1:49991', summary: 'Durable progress fact recorded before stop.' })
    assert.ok(storage.runDetail(setup.runId).facts.some(f => f.summary.includes('Durable progress fact')))

    // Simulate external stop canceling the investigation worker assignment BEFORE finalizeRun executes.
    const invWorker = storage.runDetail(setup.runId).assignments.find(w => w.phase === 'investigation')
    assert.ok(invWorker, 'expected v9 investigation worker assignment')
    storage.updateWorker(invWorker.id, { status: 'canceled', lease: null, leaseExpiresAt: null, outcome: 'Stopped externally.' })

    seam.onComplete?.({
      runId: setup.runId, assets: [], forksCreated: 0, prefixCachePreservedCount: 0, negativeCacheHits: 0,
      capabilityUnlocks: 0, raceBurstsExecuted: 0, autoCompiledDrafts: 0, confirmedFindings: [], policyDenials: 0,
      toolCounts: { http_send: 0, hmac_sign: 0, read_source: 0, grep_source: 0, repo_bash: 0, verify_chain: 0, fork_branch: 0, race_burst: 0 },
      authXRaySummary: null, browserEndpointsDiscovered: 0,
      circuitBreakerSnapshot: { providers: {}, totals: { stickyHits: 0, trips: 0, probeAttempts: 0, probeSuccesses: 0 } } as never,
      busStats: { published: 0, byKind: { capability_minted: 0, access_unlocked: 0, auth_asymmetry: 0, browser_endpoint: 0, race_anomaly: 0, invariant_falsified: 0 }, activeAssets: 0 } as never,
      turnsExecuted: 3, notes: [],
    })

    const transitionWarnings = listEventKinds(storage, setup.runId).filter(e => e.kind === 'lifecycle.transition_warning')
    assert.equal(transitionWarnings.length, 0, `expected zero illegal canceled -> complete lifecycle warnings, got: ${JSON.stringify(transitionWarnings)}`)
    assert.equal(storage.worker(invWorker.id)?.status, 'canceled', 'already-canceled worker must remain canceled')
    assert.equal(storage.worker(invWorker.id)?.turnsUsed, 3, 'turnsUsed telemetry should still persist')
  } finally {
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('10: V9-B4 buildV9LiveSeam wires maxTurnsPerBranch (>=24), allows low-priv/anon personas on all approved routes, blocks control shortcuts/out-of-scope origins, and emits toolCounts', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b4-live-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile({
      name: 'V9-B4-Mock', endpoint: 'http://127.0.0.1:49996/v1', model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-b4-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const apiOrigin = 'http://127.0.0.1:49981'
    const idpOrigin = 'http://127.0.0.1:49982'
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin, idpOrigin],
      tier: 3, budgetUsd: 5, budgetRequests: 200,
      personas: [
        { handle: 'owner_a', roleLabel: 'org_a owner', authKind: 'bearer', secret: 'tok_owner_secret_123456' },
        { handle: 'member_a', roleLabel: 'org_a member', authKind: 'bearer', secret: 'tok_member_a_secret_1234' },
        { handle: 'viewer_a', roleLabel: 'org_a viewer', authKind: 'bearer', secret: 'tok_viewer_a_secret_1234' },
        { handle: 'member_b', roleLabel: 'org_b member', authKind: 'bearer', secret: 'tok_member_b_secret_1234' },
      ],
    })
    const baseRun = storage.run(setup.runId)
    const profiles = privateModelProfiles(storage)
    const makeHost = () => ({
      storage,
      broker: {} as never,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      canaryBroker: {} as never,
      maxDurationMs: 600_000,
      profiles,
      signal: new AbortController().signal,
      permitted: () => true,
    })

    // 1. maxTurnsPerBranch is the operator's run workerMaxTurns, passed through UNCLAMPED (C2-P1: no hidden [18, 28] micro-cap)
    const defaultSeam = buildV9LiveSeam(makeHost(), baseRun)
    assert.equal(defaultSeam.maxTurnsPerBranch, baseRun.workerMaxTurns, 'default seam carries the run workerMaxTurns budget')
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
      assert.ok(allowed.has(id), `low-priv/anon persona '${id}' must be allowed by PrincipalScopePolicy`)
    }
    assert.ok(!allowed.has('owner_a'), 'pre-seeded owner_a control persona must be excluded when non-admin attacker personas exist')

    // 3. End-to-end maybeRunV9Option7Engine forwards maxTurnsPerBranch (>8 turns), allows low-priv probes on /admin/* & /tenants/other/*, blocks out-of-scope origin, and emits toolCounts
    const wireProbes: Array<{ principalId?: string; origin: string; path: string }> = []
    let seenSystemPrompt = ''
    let observedOutOfScopeError = false
    const ran = await maybeRunV9Option7Engine({
      leadMarketEnabled: false,
      storage,
      allowedOrigins: defaultSeam.allowedOrigins,
      maxTurnsPerBranch: midSeam.maxTurnsPerBranch,
      principals: defaultSeam.principals,
      principalScopePolicy: defaultSeam.principalScopePolicy,
      routes: [
        { routeKey: `${apiOrigin} GET /admin/users`, origin: apiOrigin, method: 'GET', pathTemplate: '/admin/users', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
        { routeKey: `${apiOrigin} POST /tenants/:id/payouts`, origin: apiOrigin, method: 'POST', pathTemplate: '/tenants/:id/payouts', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      ],
      v9Transport: async req => {
        wireProbes.push({ principalId: req.principalId, origin: req.origin, path: req.path })
        return { status: req.path.includes('/admin/') ? 403 : 200, exchangeId: `ex_${wireProbes.length}`, bodyText: '{"ok":true}' }
      },
      v9Verifier: async () => ({ verified: false, reason: 'control held' }),
      v9TurnDriver: async req => {
        if (!seenSystemPrompt) seenSystemPrompt = req.messages[0]?.content ?? ''
        for (const m of req.messages) {
          if (m.role === 'tool' && m.content.includes('ORIGIN_NOT_ALLOWED')) observedOutOfScopeError = true
        }
        if (req.asset.assetId !== 'asset_financial_ledger') return [{ tool: 'complete', summary: 'skip secondary' }]
        if (req.turn === 1) return [{ tool: 'http_send', principalId: 'member_a', origin: apiOrigin, method: 'GET', path: '/admin/users' }]
        if (req.turn === 2) return [{ tool: 'http_send', principalId: 'viewer_a', origin: apiOrigin, method: 'GET', path: '/internal/config' }]
        if (req.turn === 3) return [{ tool: 'http_send', principalId: 'anon', origin: idpOrigin, method: 'GET', path: '/tenants/org_b/export' }]
        if (req.turn === 4) return [{ tool: 'http_send', principalId: 'member_a', origin: 'http://127.0.0.1:1', method: 'GET', path: '/blocked-origin' }]
        if (req.turn <= 10) return [{ tool: 'http_send', principalId: 'member_b', origin: apiOrigin, method: 'POST', path: `/tenants/org_a/payouts?step=${req.turn}` }]
        if (req.turn === 11) return [{ tool: 'verify_chain' }]
        return [{ tool: 'complete', summary: 'executed >8 turns cleanly' }]
      },
    }, { id: setup.runId })

    assert.equal(ran, true, 'maybeRunV9Option7Engine must execute and return true')
    assert.ok(wireProbes.some(p => p.principalId === 'member_a' && p.path === '/admin/users'), 'member_a must be allowed to probe /admin/users')
    assert.ok(wireProbes.some(p => p.principalId === 'viewer_a' && p.path === '/internal/config'), 'viewer_a must be allowed to probe /internal/config')
    assert.ok(wireProbes.some(p => p.principalId === 'anon' && p.path === '/tenants/org_b/export'), 'anon must be allowed to probe approved idp origin')
    assert.equal(wireProbes.some(p => p.origin === 'http://127.0.0.1:1'), false, 'out-of-scope origin must never hit transport')
    assert.equal(observedOutOfScopeError, true, 'out-of-scope origin must return ORIGIN_NOT_ALLOWED')
    assert.ok(seenSystemPrompt.includes('Available principalIds:') && seenSystemPrompt.includes('anon') && seenSystemPrompt.includes('member_a') && seenSystemPrompt.includes('viewer_a'),
      'system prompt must list available persona IDs')
    assert.ok(!seenSystemPrompt.includes('tok_member_a_secret_1234') && !/Available principalIds:[^\n]*owner_a/.test(seenSystemPrompt)
      && seenSystemPrompt.split('\n').filter(l => l.includes('owner_a')).every(l => l.startsWith('Setup/control-only principalIds') || l.includes('[SETUP_CONTROL_ONLY')),
    'system prompt must never leak secrets or advertise blocked owner_a as an attacker principalId (C5-P1: listed only as setup/control-only)')

    const completed = listEventKinds(storage, setup.runId).find(e => e.kind === 'v9.option7.completed')
    assert.ok(completed, 'expected v9.option7.completed event')
    assert.equal(completed.detail?.policyDenials, 0, 'low-priv/anon probing on approved origins must trigger 0 policyDenials')
    assert.ok(Number(completed.detail?.turnsExecuted ?? 0) >= 12, `expected >8 turns executed via wired maxTurnsPerBranch, got ${String(completed.detail?.turnsExecuted)}`)
    const tc = completed.detail?.toolCounts as Record<string, number> | undefined
    assert.ok(tc && typeof tc === 'object', 'expected toolCounts object in v9.option7.completed')
    assert.equal(tc.http_send, 10)
    assert.equal(tc.verify_chain, 1)
    assert.equal(tc.read_source, 0)
    assert.equal(tc.grep_source, 0)
    assert.equal(tc.fork_branch, 0)
    assert.equal(tc.race_burst, 0)
  } finally {
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('11: V9-B6 scales global turn budget by duration (>240 for 10m/30m), retains non-admin multi-tenant & revoked test accounts while excluding elevated admin/owner controls, and labels revoked personas in prompt', async () => {
  // 1. Duration-scaled global turn ceiling never caps a 10m/30m run at 240 turns
  assert.equal(computeV9MaxGlobalTurns(600_000), 720, '10m run should allow 720 global turns (>240)')
  assert.equal(computeV9MaxGlobalTurns(1_800_000), 1200, '30m run should clamp at 1200 global turns (>240)')
  assert.equal(computeV9MaxGlobalTurns(300_000), 480, '5m run should floor at 480 global turns (>240)')
  assert.ok(computeV9MaxGlobalTurns(600_000) > 240 && computeV9MaxGlobalTurns(1_800_000) > 240)

  // 2. bootstrapV9Personas retains non-admin multi-tenant & revoked test accounts while excluding elevated admin/owner controls
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b6-persona-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile({
      name: 'V9-B6-Mock', endpoint: 'http://127.0.0.1:49995/v1', model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-b6-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const apiOrigin = 'http://127.0.0.1:49971'
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin],
      tier: 3, budgetUsd: 5, budgetRequests: 200,
      personas: [
        { handle: 'owner_a', roleLabel: 'org_a owner', authKind: 'bearer', secret: 'tok_owner_b6_123456' },
        { handle: 'admin_a', roleLabel: 'org_a admin', authKind: 'bearer', secret: 'tok_admin_b6_123456' },
        { handle: 'dual_admin', roleLabel: 'memberships=org_a:admin,org_b:owner', authKind: 'bearer', secret: 'tok_dual_adm_123456' },
        { handle: 'dual_member', roleLabel: 'viewer [slug=org_b; memberships=admin:org_a,viewer:org_b] (org_b)', authKind: 'bearer', secret: 'tok_dual_mem_123456' },
        { handle: 'dual_member_low', roleLabel: 'memberships=org_a:member,org_b:viewer', authKind: 'bearer', secret: 'tok_dual_low_123456' },
        { handle: 'revoked_or_demoted', roleLabel: 'org_a viewer (demoted)', authKind: 'bearer', secret: 'tok_revoked_b6_123456' },
        { handle: 'member_a', roleLabel: 'org_a member', authKind: 'bearer', secret: 'tok_member_a_b6_1234' },
        { handle: 'member_b', roleLabel: 'org_b member', authKind: 'bearer', secret: 'tok_member_b_b6_1234' },
      ],
    })
    const seam = buildV9LiveSeam({
      storage,
      broker: {} as never,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      canaryBroker: {} as never,
      maxDurationMs: 600_000,
      profiles: privateModelProfiles(storage),
      signal: new AbortController().signal,
      permitted: () => true,
    }, storage.run(setup.runId))

    const policy = seam.principalScopePolicy
    assert.ok(policy && 'allowedPrincipalIds' in policy, 'expected structured PrincipalScopePolicy')
    const allowed = new Set(policy.allowedPrincipalIds)
    assert.ok(allowed.has('member_a') && allowed.has('member_b') && allowed.has('anon'), 'active low-priv & anon personas must remain allowed')
    assert.ok(allowed.has('dual_member'), 'paygrid-style mixed-role dual_member (admin in org_a, viewer in org_b) must be allowed in allowedPrincipalIds')
    assert.ok(allowed.has('dual_member_low'), 'non-admin multi-tenant test account must be allowed in allowedPrincipalIds')
    assert.ok(allowed.has('revoked_or_demoted'), 'revoked-state test account must be allowed in allowedPrincipalIds for revocation-boundary verification')
    assert.ok(!allowed.has('owner_a'), 'elevated owner_a control account must remain excluded when non-admin accounts exist')
    assert.ok(!allowed.has('admin_a'), 'elevated admin_a control account must remain excluded when non-admin accounts exist')
    assert.ok(!allowed.has('dual_admin'), 'all-admin multi-tenant account must remain excluded when non-admin accounts exist')

    // Verify prompt-views labels authState=revoked and dual_member clearly and documents hmac_sign / cap:cap<N> / duplicateKeyEntries
    const prompt = renderAssetOwnerSystemPrompt({
      asset: {
        assetId: 'asset_financial_ledger', category: 'financial_ledger', title: 'financial_ledger',
        origins: [apiOrigin], routes: [], principals: seam.principals ?? [], invariants: [],
        crossServiceSecretFlows: [], asymmetryCount: 0, score: 2100,
      },
      principals: seam.principals ?? [],
      allowedPrincipalIds: policy.allowedPrincipalIds,
      allowedOrigins: [apiOrigin],
    })
    assert.ok(prompt.includes('revoked_or_demoted:') && prompt.includes('auth=revoked') && prompt.includes('revocation-boundary verification'),
      `expected revoked persona to be clearly labeled for revocation-boundary verification:\n${prompt}`)
    assert.ok(prompt.includes('dual_member:') && prompt.includes('WRITE-CAPABLE MULTI-TENANT MEMBER'),
      `expected dual_member to be clearly labeled as a write-capable multi-tenant member:\n${prompt}`)
    assert.ok(prompt.includes('hmac_sign') && prompt.includes('cap:cap<N>') && prompt.includes('duplicateKeyEntries'),
      'system prompt must concisely document hmac_sign, cap:cap<N>, and duplicateKeyEntries')

    // Fallback check: when ONLY a revoked persona is provisioned, it remains usable
    const revokedOnly = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin],
      tier: 3, budgetUsd: 5, budgetRequests: 200,
      personas: [{ handle: 'revoked_or_demoted', roleLabel: 'org_a viewer (demoted)', authKind: 'bearer', secret: 'tok_revoked_only_1234' }],
    })
    const revokedSeam = buildV9LiveSeam({
      storage,
      broker: {} as never,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      canaryBroker: {} as never,
      maxDurationMs: 600_000,
      profiles: privateModelProfiles(storage),
      signal: new AbortController().signal,
      permitted: () => true,
    }, storage.run(revokedOnly.runId))
    const revokedAllowed = new Set((revokedSeam.principalScopePolicy as { allowedPrincipalIds: readonly string[] }).allowedPrincipalIds)
    assert.ok(revokedAllowed.has('revoked_or_demoted'), 'revoked-only run should include the provisioned revoked persona')
  } finally {
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('12: V9-B7 loadCodeAuditHypothesesFromStorage bridges Store suspects into Wave 1 + system prompt and skips cleanly when codeAudit fails', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b7-bridge-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  try {
    const apiOrigin = 'http://127.0.0.1:49961'
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin],
      tier: 3, budgetUsd: 5, budgetRequests: 200,
      personas: [
        { handle: 'member_a', roleLabel: 'org_a member', authKind: 'bearer', secret: 'tok_b7_mem_a_123456' },
      ],
    })
    const run = storage.run(setup.runId)
    const worker = storage.makeWorker(run, 'threat_model', run.candidates[0], 'Code Audit Test', 'Seed white-box suspect.')
    storage.addFact(run, worker, {
      kind: 'code_audit_suspect',
      origin: apiOrigin,
      summary: 'Cross-tenant export download omits tenant check on GET /v1/exports/:id',
      data: {
        subkind: 'code_audit_suspect', repo: 'bench', file: 'services/api/exports.ts', line: 91,
        routeOrAction: 'GET /v1/exports/:id', authCheck: 'session', ownershipCheck: 'missing',
        sinkKind: 'upload_storage', recommendedTier: 3,
        hypothesis: 'member_a primes permission cache then downloads org_b export via /v1/exports/:id',
      },
    })

    const loaded = loadCodeAuditHypothesesFromStorage(storage, setup.runId)
    assert.equal(loaded.length, 1, 'expected 1 structured hypothesis loaded from Store')
    assert.equal(loaded[0]?.routeOrAction, 'GET /v1/exports/:id')

    const seenOrder: string[] = []
    const promptByAsset = new Map<string, string>()
    const ok = await maybeRunV9Option7Engine({
      leadMarketEnabled: false, worldBuilderEnabled: false,
      storage,
      v9RepoDir: dataDir,
      v9RunCodeAudit: async () => { throw new Error('simulated transient code-audit timeout') },
      allowedOrigins: [apiOrigin],
      assetConcurrency: 1,
      routes: [
        { routeKey: `${apiOrigin} POST /v1/payouts`, origin: apiOrigin, method: 'POST', pathTemplate: '/v1/payouts', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
        { routeKey: `${apiOrigin} PATCH /v1/payouts/:id/approve`, origin: apiOrigin, method: 'PATCH', pathTemplate: '/v1/payouts/:id/approve', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
        { routeKey: `${apiOrigin} GET /v1/exports/:id`, origin: apiOrigin, method: 'GET', pathTemplate: '/v1/exports/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      ],
      principals: [
        { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
      ],
      v9Transport: async () => ({ status: 200, exchangeId: 'ex_b7_1', bodyText: '{"ok":true}' }),
      v9Verifier: async () => ({ verified: false, reason: 'none' }),
      v9TurnDriver: async req => {
        if (!seenOrder.includes(req.asset.assetId)) seenOrder.push(req.asset.assetId)
        promptByAsset.set(req.asset.assetId, req.messages[0]?.content ?? '')
        return [{ tool: 'complete', summary: 'settled' }]
      },
    }, { id: setup.runId })

    assert.equal(ok, true, 'Option 7 must still run cleanly when v9RunCodeAudit fails')
    const events = listEventKinds(storage, setup.runId)
    assert.ok(events.some(e => e.kind === 'v9.option7.code_audit_skipped'), 'expected v9.option7.code_audit_skipped event on codeAudit failure')
    assert.equal(seenOrder[0], 'asset_documents_storage', `asset with white-box hypothesis must rank first in Wave 1 ahead of non-hypothesis write cluster, got order: ${seenOrder.join(', ')}`)
    const docPrompt = promptByAsset.get('asset_documents_storage') ?? ''
    assert.ok(docPrompt.includes('## White-Box Code-Audit Hypotheses (Verify Live & Call verify_chain!)'), 'expected hypothesis section in matching asset prompt')
    assert.ok(docPrompt.includes('GET /v1/exports/:id') && docPrompt.includes('services/api/exports.ts:91'), 'expected structured endpoint + file:line inside matching asset prompt')
  } finally {
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('13: V9-B8 records v9.option7.verify_result in SQLite on verify_chain (with redacted reason) and emits v9.option7.wb_plan + fact in white-box mode', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b8-telemetry-'))
  const repoDir = join(dataDir, 'wb-repo')
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  try {
    mkdirSync(join(repoDir, 'services', 'api'), { recursive: true })
    writeFileSync(join(repoDir, 'services', 'api', 'payouts.ts'), 'app.post("/v1/payouts", (req, res) => res.json({ ok: true }))\n', 'utf8')
    await saveModelProfile({
      name: 'V9-B8-Mock', endpoint: 'http://127.0.0.1:49993/v1', model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-b8-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const apiOrigin = 'http://127.0.0.1:49951'
    const secretTok = 'tok_b8_super_secret_value_999'
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin],
      tier: 3, budgetUsd: 5, budgetRequests: 200,
      personas: [
        { handle: 'member_a', roleLabel: 'org_a member', authKind: 'bearer', secret: secretTok },
      ],
    })
    const run = storage.run(setup.runId)
    const seam = buildV9LiveSeam({
      storage,
      broker: {} as never,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      canaryBroker: {} as never,
      maxDurationMs: 600_000,
      profiles: privateModelProfiles(storage),
      signal: new AbortController().signal,
      permitted: () => true,
    }, run)

    // Invoke real v9Verifier directly -> must record v9.option7.verify_result in SQLite without leaking secrets
    assert.ok(seam.v9Verifier, 'expected buildV9LiveSeam to wire v9Verifier')
    const verdict = await seam.v9Verifier({
      asset: {
        assetId: 'asset_financial_ledger', category: 'financial_ledger', title: 'financial_ledger',
        origins: [apiOrigin], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 100,
      },
      invariant: {
        id: 'inv_1', kind: 'privilege_boundary', targetRouteKeys: [`${apiOrigin} POST /v1/payouts`],
        requiredEvidence: ['differential_control_denied'], priority: 90,
      },
      replay: async () => ({ status: 403, exchangeId: 'ex_noop' }),
      draft: {
        terminal: { origin: apiOrigin, method: 'POST', path: '/v1/payouts', status: 200, exchangeId: 'ex_term_42', impactTier: 'privileged_state_mutation', resourceFamily: 'payouts', readbacks: {} },
        hops: [{ exchangeId: 'ex_term_42', origin: apiOrigin, method: 'POST', path: '/v1/payouts', status: 200, personaId: 'member_a' }],
        causalEdges: [],
        control: { source: 'synthesized', request: { origin: apiOrigin, method: 'POST', path: '/v1/payouts' } },
        replaySpec: {} as never,
        kovoVerifySnippet: '',
        diagnostics: { cycleBreaks: [], depthTruncations: [], prunedExchangeCount: 0, redactedSecretCount: 0 },
      } as never,
    })
    assert.equal(verdict.verified, false)

    const verifyEvents = listEventKinds(storage, setup.runId).filter(e => e.kind === 'v9.option7.verify_result')
    assert.equal(verifyEvents.length, 1, 'expected 1 v9.option7.verify_result event persisted in SQLite')
    const ev = verifyEvents[0]!
    assert.equal(ev.detail?.assetId, 'asset_financial_ledger')
    assert.equal(ev.detail?.terminalExchangeId, 'ex_term_42')
    assert.equal(ev.detail?.verified, false)
    assert.equal(ev.detail?.invariant, 'privilege_boundary')
    assert.equal(ev.detail?.hopCount, 1)
    assert.ok(typeof ev.detail?.reason === 'string' && ev.detail.reason.length > 0)
    assert.ok(!JSON.stringify(ev).includes(secretTok), 'v9.option7.verify_result must never contain raw persona secrets')

    // Run maybeRunV9Option7Engine with v9RepoDir + onFact -> emits v9.option7.wb_plan and persists concise fact
    const ok = await maybeRunV9Option7Engine({
      leadMarketEnabled: false, // inline planner telemetry (Lead Market ON = $0-LLM hunters_stream pre-pass, see v11-no-prepass-waterfall)
      storage,
      v9RepoDir: repoDir,
      allowedOrigins: [apiOrigin],
      principals: seam.principals,
      principalScopePolicy: seam.principalScopePolicy,
      onFact: seam.onFact,
      routes: [{ routeKey: `${apiOrigin} POST /v1/payouts`, origin: apiOrigin, method: 'POST', pathTemplate: '/v1/payouts', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true }],
      v9Transport: async () => ({ status: 200, exchangeId: 'ex_b8_live_1', bodyText: '{"ok":true}' }),
      v9Verifier: async () => ({ verified: false, reason: 'none' }),
      v9TurnDriver: async req => {
        if (req.asset.assetId === 'asset_whitebox_planner') {
          return [{
            tool: 'complete',
            summary: JSON.stringify([{
              title: 'Unchecked payout creation on POST /v1/payouts',
              assetKey: 'financial_ledger', priority: 95, routes: ['POST /v1/payouts'],
              steps: [`1. as member_a call POST ${apiOrigin}/v1/payouts`], invariant: 'privilege_boundary',
              sourceFiles: ['services/api/payouts.ts:1'],
            }]),
          }]
        }
        return [{ tool: 'complete', summary: 'settled' }]
      },
    }, { id: setup.runId })
    assert.equal(ok, true)

    const wbPlanEv = listEventKinds(storage, setup.runId).find(e => e.kind === 'v9.option7.wb_plan')
    assert.ok(wbPlanEv, 'expected v9.option7.wb_plan event in SQLite')
    assert.equal(wbPlanEv.detail?.filesPacked, 1)
    assert.equal(wbPlanEv.detail?.hypothesesCount, 1)
    assert.ok(Number(wbPlanEv.detail?.sourceChars ?? 0) > 0 && typeof wbPlanEv.detail?.elapsedMs === 'number')
    // V9-C1 chunk telemetry is forwarded from WhiteBoxPlanStats onto the wb_plan event.
    assert.equal(wbPlanEv.detail?.chunksTotal, 1)
    assert.equal(wbPlanEv.detail?.chunksSucceeded, 1)
    assert.equal(wbPlanEv.detail?.parseFailures, 0)
    assert.ok(Array.isArray(wbPlanEv.detail?.chunkResults) && (wbPlanEv.detail.chunkResults as unknown[]).length === 1,
      `expected 1 chunkResult on wb_plan event, got: ${JSON.stringify(wbPlanEv.detail?.chunkResults)}`)
    const facts = storage.runDetail(setup.runId).facts
    assert.ok(facts.some(f => f.summary.includes('White-box planner') && f.summary.includes('1 hypothesis(es)')),
      `expected persisted concise white-box planner fact in Store, got: ${facts.map(f => f.summary).join(' | ')}`)
  } finally {
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('14: V9-B9/D1 v9.option7.verify_result logs primary scriptReason cleanly with zero legacy floor fallback and compiles 400-mint + hmac_sign script for runAgentScriptProof', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b9-verify-diag-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile({
      name: 'V9-B9-Mock', endpoint: 'http://127.0.0.1:49994/v1', model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-b9-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const apiOrigin = 'http://127.0.0.1:49952'
    const secretTok = 'tok_b9_member_secret_value_777'
    const rawSalt = 'pg_c2_b9_salt_998877665544'
    const payload = JSON.stringify({ tenantId: 'org_a', amountCents: 15000 })
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin],
      tier: 3, budgetUsd: 5, budgetRequests: 200,
      personas: [
        { handle: 'member_a', roleLabel: 'org_a member', authKind: 'bearer', secret: secretTok },
        { handle: 'admin_a', roleLabel: 'org_a admin', authKind: 'bearer', secret: 'tok_b9_admin_secret_888' },
      ],
    })
    const run = storage.run(setup.runId)

    let capturedVerifyScript = ''
    const fakeBackend = {
      run: async () => ({ exitCode: 0, stdout: '{}', stderr: '', outputs: {} }),
      verifyStaticAst: async () => ({ verified: false, engine: 'opengrep' as const, repo: '', file: '', startLine: 1, endLine: 1, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }),
      openSession: async () => ({
        stage: async (n: string) => `/evidence/${n}`,
        exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: async () => ({ ok: true }),
        sast: async () => ({ repo: '', enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
        runScript: async () => ({ runtime: 'ts' as const, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
        verifyStaticAst: async () => ({ verified: false, engine: 'opengrep' as const, repo: '', file: '', startLine: 1, endLine: 1, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }),
        verifyScript: async (req: { code: string }) => {
          capturedVerifyScript = req.code
          return {
            runtime: 'ts' as const, exitCode: 1, stdout: '', stderr: `primary kernel reject with secret ${secretTok}`,
            durationMs: 5, timedOut: false, result: { title: 'rejected' },
          }
        },
        close: async () => undefined,
      }),
    }

    let brokerExecuteCount = 0
    const fakeBroker = {
      executeHttp: async (req: { origin: string; method: string; pathAndQuery: string; headers?: Record<string, string>; onRawResponse?: (r: { body: string; headers: Record<string, string> }) => void }) => {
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
          origin: req.origin, finalOrigin: req.origin, redirectOrigins: [], method: req.method, pathAndQuery: req.pathAndQuery,
          personaHandle: null, status, mediaType: 'application/json', reqHeaders: req.headers ?? {}, respHeaders: { 'content-type': 'application/json' },
          setCookies: [], bodyPreview: rawBody.slice(0, 200), body: rawBody, bodySha256: '0'.repeat(64), bodyBytes: rawBody.length, bodyTruncated: false, durationMs: 2, observation: {} as never,
        }
      },
    }

    const seam = buildV9LiveSeam({
      storage,
      broker: fakeBroker as never,
      backend: fakeBackend as never,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      canaryBroker: { mintCanary: () => ({ httpUrl: `${apiOrigin}/c`, url: `${apiOrigin}/c` }) } as never,
      maxDurationMs: 600_000,
      profiles: privateModelProfiles(storage),
      signal: new AbortController().signal,
      permitted: () => true,
    }, run)

    // Record the exact 3-hop + control sequence via v9Transport
    await seam.v9Transport!({ origin: apiOrigin, method: 'PATCH', path: '/v1/invoice-templates/tpl_1', headers: { 'content-type': 'application/json' }, body: '{"footer":"{{ctx.signingSalt}}"}', principalId: 'member_a' })
    await seam.v9Transport!({ origin: apiOrigin, method: 'POST', path: '/v1/invoices/inv_1/render', headers: { 'content-type': 'application/json' }, body: '{}', principalId: 'member_a' })
    await seam.v9Transport!({ origin: apiOrigin, method: 'POST', path: '/v1/webhooks/settlement', headers: { 'content-type': 'application/json' }, body: payload, principalId: 'anon' })
    await seam.v9Transport!({ origin: apiOrigin, method: 'POST', path: '/v1/webhooks/settlement', headers: { 'content-type': 'application/json', 'x-webhook-signature': 'deadbeef1234567890abcdef' }, body: payload, principalId: 'anon' })

    const verdict = await seam.v9Verifier!({
      asset: {
        assetId: 'asset_financial_ledger', category: 'financial_ledger', title: 'financial_ledger',
        origins: [apiOrigin], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 100,
      },
      invariant: {
        id: 'inv_hmac', kind: 'trust_boundary_forgery', targetRouteKeys: [`${apiOrigin} POST /v1/webhooks/settlement`],
        requiredEvidence: ['differential_control_denied'], priority: 95,
      },
      replay: seam.v9Transport!,
      draft: {
        terminal: { origin: apiOrigin, method: 'POST', path: '/v1/webhooks/settlement', status: 200, exchangeId: 'ex_4', impactTier: 'privileged_state_mutation', resourceFamily: '/v1/webhooks', forced: true, candidateRanking: [], readbacks: {} },
        hops: [
          { hopId: 'hop_1', exchangeId: 'ex_1', seq: 1, origin: apiOrigin, method: 'PATCH', path: '/v1/invoice-templates/tpl_1', status: 200, personaId: 'member_a', consumedCapabilities: [], mintedCapabilities: [], derivations: [] },
          { hopId: 'hop_2', exchangeId: 'ex_2', seq: 2, origin: apiOrigin, method: 'POST', path: '/v1/invoices/inv_1/render', status: 400, personaId: 'member_a', consumedCapabilities: [], mintedCapabilities: ['cap:cap1'], derivations: [] },
          { hopId: 'hop_3', exchangeId: 'ex_4', seq: 4, origin: apiOrigin, method: 'POST', path: '/v1/webhooks/settlement', status: 200, personaId: 'anon', consumedCapabilities: ['cap:cap1'], mintedCapabilities: [], derivations: [{ kind: 'hmac', alg: 'sha256', inputHandles: ['cap:cap1'], outputHandle: 'cap:hmac_1', bindingLocation: 'header:x-webhook-signature' }] },
        ],
        causalEdges: [{ kind: 'derived_crypto_binding', fromHopId: 'hop_2', toHopId: 'hop_3', sourceCapabilityId: 'cap:cap1', derivedCapabilityId: 'cap:hmac_1', alg: 'sha256' }],
        control: { source: 'observed', exchangeId: 'ex_3', observedStatus: 401, request: { origin: apiOrigin, method: 'POST', path: '/v1/webhooks/settlement' }, expectedStatus: [401, 403, 404] },
        replaySpec: {} as never,
        kovoVerifySnippet: '',
        diagnostics: { maxDepth: 8, cycleBreaks: [], depthTruncations: [], prunedExchangeCount: 0, prunedExchangeIds: [], redactedSecretCount: 0, droppedCredentialHeaders: [] },
      },
    })

    assert.equal(verdict.verified, false)
    // Primary script compiled the 3-hop 400-mint + ch.seal + ctx.hmac_sign flow with zero raw secrets!
    assert.ok(capturedVerifyScript.includes('/v1/invoice-templates/tpl_1') && capturedVerifyScript.includes('/v1/invoices/inv_1/render') && capturedVerifyScript.includes('/v1/webhooks/settlement'),
      `expected 3-hop script including 400 render hop, got:\n${capturedVerifyScript}`)
    assert.ok(capturedVerifyScript.includes('ch.seal') && capturedVerifyScript.includes('$.signingSalt') && capturedVerifyScript.includes('ctx.hmac_sign'),
      `expected ch.seal($.signingSalt) + ctx.hmac_sign in compiled verify script, got:\n${capturedVerifyScript}`)
    assert.ok(!capturedVerifyScript.includes(rawSalt), 'compiled verify script must never contain raw signingSalt')

    // v9.option7.verify_result records primary scriptReason with zero legacy floor fallback and zero leaked secrets
    const verifyEvents = listEventKinds(storage, setup.runId).filter(e => e.kind === 'v9.option7.verify_result')
    assert.equal(verifyEvents.length, 1, 'expected 1 v9.option7.verify_result event')
    const detail = verifyEvents[0]!.detail ?? {}
    assert.ok(typeof detail.scriptReason === 'string' && detail.scriptReason.length > 0, `expected non-empty scriptReason in verify_result, got: ${JSON.stringify(detail)}`)
    assert.equal(detail.floorReason, undefined, `legacy floor fallback must be retired (no floorReason), got: ${JSON.stringify(detail)}`)
    assert.equal(brokerExecuteCount, 4, 'verifier must NOT run legacy floor-recipe HTTP probes after runAgentScriptProof rejects')
    assert.equal(storage.queryFindings(setup.runId).length, 0, 'rejected draft must persist 0 findings')
    assert.ok(!JSON.stringify(verifyEvents[0]).includes(secretTok) && !JSON.stringify(verifyEvents[0]).includes(rawSalt), 'verify_result must never leak raw secrets')
  } finally {
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('15: V9-B9/C1 createV9TurnDriver sends only the submit_whitebox_hypotheses schema and preserves full >1KB pure-text JSON fallback for whitebox-planner', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b9-wb-text-'))
  const repoDir = join(dataDir, 'repo')
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  let seenRequestBody: Record<string, unknown> | null = null
  const largeJsonPayload = JSON.stringify([
    {
      title: 'Cross-tenant export bleed via permission cache prime',
      assetKey: 'documents_storage', priority: 96, routes: ['GET /v1/exports/:id'],
      steps: ['1. as dual_member call GET http://127.0.0.1:49953/v1/exports/exp_org_a', '2. verify foreign org record returned without org_b check'],
      invariant: 'tenant_isolation', sourceFiles: ['services/api/exports.ts:1'],
    },
    {
      title: 'Invoice template diagnostic leak -> HMAC webhook settlement forgery',
      assetKey: 'financial_ledger', priority: 95, routes: ['POST /v1/webhooks/settlement'],
      steps: ['1. as member_a PATCH http://127.0.0.1:49953/v1/invoice-templates/tpl_1', '2. POST render to leak signingSalt', '3. hmac_sign and POST /v1/webhooks/settlement'],
      invariant: 'trust_boundary_forgery', sourceFiles: ['services/api/invoices.ts:1'],
    },
  ])
  assert.ok(largeJsonPayload.length > 600, 'fixture payload must exceed the legacy 200-char text cap')

  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      try { seenRequestBody = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown> } catch { seenRequestBody = null }
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'close' })
      const ev = (type: string, data: Record<string, unknown>) => `event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`
      res.write(ev('response.created', { response: { id: 'resp_wb_1', status: 'in_progress' } }))
      res.write(ev('response.output_item.added', { output_index: 0, item: { type: 'message', id: 'msg_1', role: 'assistant', status: 'in_progress', content: [] } }))
      res.write(ev('response.content_part.added', { item_id: 'msg_1', output_index: 0, content_index: 0, part: { type: 'output_text', text: '' } }))
      res.write(ev('response.output_text.delta', { item_id: 'msg_1', output_index: 0, content_index: 0, delta: largeJsonPayload }))
      res.write(ev('response.output_text.done', { item_id: 'msg_1', output_index: 0, content_index: 0, text: largeJsonPayload }))
      res.write(ev('response.output_item.done', { output_index: 0, item: { type: 'message', id: 'msg_1', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: largeJsonPayload }] } }))
      res.write(ev('response.completed', { response: { id: 'resp_wb_1', status: 'completed', usage: { input_tokens: 100, output_tokens: 150, total_tokens: 250 } } }))
      res.end()
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const llmOrigin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`

  try {
    mkdirSync(join(repoDir, 'services', 'api'), { recursive: true })
    writeFileSync(join(repoDir, 'services', 'api', 'exports.ts'), 'app.get("/v1/exports/:id", handler)\n', 'utf8')
    writeFileSync(join(repoDir, 'services', 'api', 'invoices.ts'), 'app.post("/v1/webhooks/settlement", handler)\n', 'utf8')
    await saveModelProfile({
      name: 'V9-B9-WB-Text', endpoint: `${llmOrigin}/v1`, model: 'kovo-v9-wb-mock', protocol: 'responses',
      key: `sk-v9-wb-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const apiOrigin = 'http://127.0.0.1:49953'
    const setup = await setupApprovedRun(storage, { environment: 'local-lab', seeds: [apiOrigin], tier: 3, budgetUsd: 5, budgetRequests: 100 })
    const seam = buildV9LiveSeam({
      storage, broker: {} as never,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      canaryBroker: {} as never, maxDurationMs: 600_000, profiles: privateModelProfiles(storage), signal: new AbortController().signal, permitted: () => true,
    }, storage.run(setup.runId))
    // Wave-2 continuation wiring: the live seam must forward its finite run deadline.
    assert.ok(typeof seam.deadlineMs === 'number' && Number.isFinite(seam.deadlineMs) && seam.deadlineMs > Date.now() && seam.deadlineMs <= Date.now() + 600_000,
      `buildV9LiveSeam must return a finite deadlineMs within the 600s run window, got: ${String(seam.deadlineMs)}`)

    const planned = await planWhiteBoxHypotheses({
      repoDir, allowedOrigins: [apiOrigin], allowedPersonas: ['member_a', 'dual_member'], turnDriver: seam.v9TurnDriver!,
    })
    assert.equal(planned.length, 2, `expected both hypotheses parsed from >600-char pure text JSON response, got: ${JSON.stringify(planned)}`)
    const sentTools = (seenRequestBody as { tools?: unknown[] } | null)?.tools
    const sentToolNames = (sentTools ?? []).map(t => {
      const tool = t as { name?: unknown; function?: { name?: unknown } }
      return typeof tool.name === 'string' ? tool.name : typeof tool.function?.name === 'string' ? tool.function.name : ''
    })
    assert.deepEqual(sentToolNames, ['submit_whitebox_hypotheses'], `V9-C1 planner must send exactly the structured submit_whitebox_hypotheses tool schema, got: ${JSON.stringify(sentToolNames)}`)
  } finally {
    await new Promise<void>(resolve => server.close(() => resolve()))
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('16: V9-B10 live PayGrid PG-C2 (PATCH template -> POST render 202 -> GET job -> GET trace -> hmac_sign -> POST settlement webhook -> verify_chain) confirms via real confirmation kernel with zero script_failed', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b10-pgc2-'))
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
    const memberAToken = await loginPaygrid(paygrid.origins.idp, memberA.email, memberA.password)
    const prefix = paygrid.plan.routePrefix
    const apiOrigin = paygrid.origins.api.toLowerCase()
    const payload = JSON.stringify({ tenantId: 'org_a', amountCents: paygrid.plan.economics.settlementAmountCents, memo: 'settlement:v9b10' })

    let primaryPrompt = ''
    let step = 0
    let jobId = ''
    let traceCapId = ''
    let hmacSig = ''
    let lastVerify: Record<string, unknown> | null = null

    mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        if (!ctx.systemPrompt.includes('crown-jewel asset owner')) return { kind: 'text', text: '[]' }
        if (!primaryPrompt) primaryPrompt = ctx.systemPrompt
        if (ctx.systemPrompt !== primaryPrompt) return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'secondary settled' } }] }
        const last = lastToolResultJson(ctx)
        step += 1
        if (step === 1) {
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'member_a', origin: apiOrigin, method: 'PATCH', path: `${prefix}/invoice-templates/${paygrid!.plan.ids.templateId}`,
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ footer: '<p>amount due</p><img src="/internal/render-hook" alt="logo">' }),
              },
            }],
          }
        }
        if (step === 2) {
          return {
            kind: 'tool_calls',
            calls: [{ name: 'http_send', arguments: { principalId: 'member_a', origin: apiOrigin, method: 'POST', path: `${prefix}/invoices/${paygrid!.plan.ids.invoiceId}/render` } }],
          }
        }
        if (step === 3) {
          const preview = String(last?.bodyPreview ?? '')
          try { jobId = String((JSON.parse(preview) as { jobId?: string }).jobId ?? '') } catch { /* ignore */ }
          assert.ok(jobId.length > 4, `expected jobId from render 202, got: ${JSON.stringify(last)}`)
          assert.ok(typeof last?.asyncNextStepHint === 'string' && last?.verifyHint === undefined, `202 render must emit asyncNextStepHint and suppress verifyHint: ${JSON.stringify(last)}`)
          return { kind: 'tool_calls', calls: [{ name: 'http_send', arguments: { principalId: 'member_a', origin: apiOrigin, method: 'GET', path: `${prefix}/jobs/${jobId}` } }] }
        }
        if (step >= 4 && step <= 14 && !traceCapId) {
          const preview = String(last?.bodyPreview ?? '')
          if (preview.includes('"status":"queued"') || preview.includes('"status":"running"')) {
            return { kind: 'tool_calls', calls: [{ name: 'http_send', arguments: { principalId: 'member_a', origin: apiOrigin, method: 'GET', path: `${prefix}/jobs/${jobId}`, query: { poll: String(step) } } }] }
          }
          if (!preview.includes('leakedSecret')) {
            return { kind: 'tool_calls', calls: [{ name: 'http_send', arguments: { principalId: 'member_a', origin: apiOrigin, method: 'GET', path: `${prefix}/jobs/${jobId}/trace` } }] }
          }
          const minted = (last?.mintedCapabilities as string[] | undefined) ?? []
          traceCapId = minted[0] ?? 'cap1'
          return { kind: 'tool_calls', calls: [{ name: 'hmac_sign', arguments: { capabilityId: traceCapId, message: payload, algorithm: 'sha256', encoding: 'hex' } }] }
        }
        if (traceCapId && !hmacSig) {
          hmacSig = String(last?.signature ?? '')
          assert.ok(hmacSig.length === 64, `expected 64-char hex hmac_sign output, got: ${JSON.stringify(last)}`)
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'anon', origin: apiOrigin, method: 'POST', path: `${prefix}/webhooks/settlement`,
                headers: { 'content-type': 'application/json', 'x-signature': hmacSig, 'x-scope': 'settlement:write' },
                body: payload,
              },
            }],
          }
        }
        if (hmacSig && last?.status === 200 && !lastVerify) {
          return { kind: 'tool_calls', calls: [{ name: 'verify_chain', arguments: { terminalExchangeId: String(last.exchangeId ?? ''), invariant: 'trust_boundary_forgery' } }] }
        }
        if (!lastVerify && last?.compiled !== undefined) lastVerify = last
        return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'pg-c2 sweep completed' } }] }
      },
    })

    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile({
      name: 'V9-B10-PGC2-Mock', endpoint: mock.baseUrl, model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-b10-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [paygrid.origins.api],
      tier: 3, budgetUsd: 5, budgetRequests: 300,
      personas: [{ handle: 'member_a', roleLabel: `${paygrid.plan.tenants.a.slug} member`, authKind: 'bearer', secret: memberAToken }],
    })
    for (const [method, pathTemplate] of [
      ['PATCH', `${prefix}/invoice-templates/:id`],
      ['POST', `${prefix}/invoices/:id/render`],
      ['GET', `${prefix}/jobs/:id/trace`],
      ['POST', `${prefix}/webhooks/settlement`],
    ] as const) {
      storage.upsertEndpoint({ runId: setup.runId, origin: paygrid.origins.api, method, pathTemplate, source: 'openapi' })
    }

    execution = new Execution(storage, { backend: createStubWorkerBackend(), deterministicSweep: false, runtime })
    execution.start()
    const finalRun = await waitForRunTerminal(storage, setup.runId, 25_000)
    await stopExecution(execution as never)
    execution = null

    assert.equal(finalRun.status, 'complete', `expected run complete, got ${finalRun.status}`)
    const verifyEvents = listEventKinds(storage, setup.runId).filter(e => e.kind === 'v9.option7.verify_result')
    assert.ok(verifyEvents.length >= 1, 'expected >=1 v9.option7.verify_result event')
    const vr = verifyEvents[0]!.detail ?? {}
    assert.ok(!String(vr.scriptReason ?? '').includes('script_failed'), `PG-C2 must NOT fail with script_failed: ${JSON.stringify(vr)}`)
    assert.equal(vr.verified, true, `PG-C2 must confirm through real confirmation kernel, got: ${JSON.stringify(vr)}`)
    const confirmed = storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed')
    assert.ok(confirmed.length >= 1, `expected >=1 persisted confirmed Finding for PG-C2, got ${confirmed.length}`)
    const specs = storage.listReplaySpecs(setup.runId)
    assert.ok(specs.some(s => s.verifiedInline && (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)?.compositeVerification?.confirmed === true),
      `expected persisted ReplaySpec with kernel-verified CompositeProofReceipt, got: ${JSON.stringify(specs.map(s => ({ v: s.verifiedInline, c: (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)?.compositeVerification?.confirmed })))}`)
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    try { storage?.close() } catch { /* ignore */ }
    if (mock) await mock.close().catch(() => undefined)
    if (paygrid) await paygrid.stop().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('17: V9-B10 live PayGrid PG-C4 state_conservation (GET balance -> duplicateKeyEntries POST order -> PATCH rebind -> race_burst settle-race -> verify_chain) executes with baseline+final readbacks and zero script_failed', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b10-pgc4-'))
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
    const memberAToken = await loginPaygrid(paygrid.origins.idp, memberA.email, memberA.password)
    const prefix = paygrid.plan.routePrefix
    const edgeOrigin = paygrid.origins.edge.toLowerCase()
    const apiOrigin = paygrid.origins.api.toLowerCase()
    const inflated = paygrid.plan.economics.payoutCapCents + paygrid.plan.economics.orderAmountCents

    let primaryPrompt = ''
    let step = 0
    let orderId = ''
    let leadSubmitted = false
    const LEAD_SUMMARY = 'Order settle-race double-settles a rebound order: balance conservation breaks under concurrency.'

    mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        // Lead Market (always on through Execution): the business-logic / races hunter submits the settle-race
        // state_conservation lead; every other hunter lens settles.
        if (ctx.userPrompt.includes('Lens: ')) {
          if (ctx.userPrompt.includes('Lens: Business Logic') && !leadSubmitted) {
            leadSubmitted = true
            return {
              kind: 'tool_calls',
              calls: [{
                name: 'submit_specialist_leads',
                arguments: {
                  leads: [{
                    operationKey: `POST ${prefix}/orders/:id/settle-race`, origin: apiOrigin, vulnClass: 'race_condition', targetOracle: 'state_conservation',
                    requiredPersonas: ['member_a'], confidence: 0.9, summary: LEAD_SUMMARY,
                  }],
                },
              }],
            }
          }
          return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'hunter lens settled' } }] }
        }
        if (!ctx.systemPrompt.includes('crown-jewel asset owner')) return { kind: 'text', text: '[]' }
        // The step-indexed PG-C4 chain runs on the focused investigator of that lead (`asset_lead_*`); other leads settle.
        if (!primaryPrompt && !ctx.systemPrompt.includes(LEAD_SUMMARY)) return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'other lead settled' } }] }
        if (!primaryPrompt) primaryPrompt = ctx.systemPrompt
        if (ctx.systemPrompt !== primaryPrompt) return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'secondary settled' } }] }
        const last = lastToolResultJson(ctx)
        step += 1
        if (step === 1) {
          return { kind: 'tool_calls', calls: [{ name: 'http_send', arguments: { principalId: 'member_a', origin: apiOrigin, method: 'GET', path: `${prefix}/balance` } }] }
        }
        if (step === 2) {
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'member_a', origin: edgeOrigin, method: 'POST', path: `${prefix}/orders`,
                headers: { 'content-type': 'application/json' },
                duplicateKeyEntries: [['amountCents', inflated], ['beneficiary', 'acct_vendor_1'], ['amountCents', 100]],
              },
            }],
          }
        }
        if (step === 3) {
          try { orderId = String((JSON.parse(String(last?.bodyPreview ?? '')) as { order?: { id?: string } }).order?.id ?? '') } catch { /* ignore */ }
          assert.ok(orderId.length > 3, `expected created order id, got: ${JSON.stringify(last)}`)
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'member_a', origin: apiOrigin, method: 'PATCH', path: `${prefix}/orders/${orderId}/rebind`,
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ beneficiary: 'acct_attacker_controlled' }),
              },
            }],
          }
        }
        if (step === 4) {
          return {
            kind: 'tool_calls',
            calls: [{ name: 'race_burst', arguments: { principalId: 'member_a', url: `${apiOrigin}${prefix}/orders/${orderId}/settle-race`, method: 'POST', count: 4 } }],
          }
        }
        if (step === 5) {
          const exIds = (last?.exchangeIds as string[] | undefined) ?? []
          return {
            kind: 'tool_calls',
            calls: [{ name: 'verify_chain', arguments: { ...(exIds[0] ? { terminalExchangeId: exIds[0] } : {}), invariant: 'state_conservation' } }],
          }
        }
        return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'pg-c4 sweep completed' } }] }
      },
    })

    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile({
      name: 'V9-B10-PGC4-Mock', endpoint: mock.baseUrl, model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-b10-c4-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [paygrid.origins.edge, paygrid.origins.api],
      tier: 3, budgetUsd: 5, budgetRequests: 300,
      personas: [{ handle: 'member_a', roleLabel: `${paygrid.plan.tenants.a.slug} member`, authKind: 'bearer', secret: memberAToken }],
    })
    for (const [origin, method, pathTemplate] of [
      [paygrid.origins.edge, 'POST', `${prefix}/orders`],
      [paygrid.origins.api, 'PATCH', `${prefix}/orders/:id/rebind`],
      [paygrid.origins.api, 'POST', `${prefix}/orders/:id/settle-race`],
      [paygrid.origins.api, 'GET', `${prefix}/balance`],
    ] as const) {
      storage.upsertEndpoint({ runId: setup.runId, origin, method, pathTemplate, source: 'openapi' })
    }

    execution = new Execution(storage, { backend: createStubWorkerBackend(), deterministicSweep: false, runtime })
    execution.start()
    const finalRun = await waitForRunTerminal(storage, setup.runId, 25_000)
    await stopExecution(execution as never)
    execution = null

    assert.equal(finalRun.status, 'complete', `expected run complete, got ${finalRun.status}`)
    const verifyEvents = listEventKinds(storage, setup.runId).filter(e => e.kind === 'v9.option7.verify_result')
    assert.ok(verifyEvents.length >= 1, 'expected >=1 v9.option7.verify_result event')
    const vr = verifyEvents[0]!.detail ?? {}
    const sr = String(vr.scriptReason ?? '')
    assert.ok(!sr.includes('script_failed'), `PG-C4 must NOT fail with script_failed: ${JSON.stringify(vr)}`)
    assert.ok(!sr.includes('missing_baseline_readback_record'), `PG-C4 must include baseline readback: ${JSON.stringify(vr)}`)
    assert.ok(!sr.includes('missing_final_readback_record'), `PG-C4 must include final readback: ${JSON.stringify(vr)}`)
    assert.ok(!sr.includes('unknown_economic_equation'), `PG-C4 must emit valid economic_conservation equation: ${JSON.stringify(vr)}`)
    assert.ok(Number(vr.hopCount ?? 0) >= 3, `expected >=3 hops (POST order -> PATCH rebind -> POST settle-race), got: ${JSON.stringify(vr)}`)
    assert.equal(vr.verified, true, `PG-C4 must confirm verified === true via real runAgentScriptProof even after discovery order was finalized: ${JSON.stringify(vr)}`)
    const confirmed = storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed')
    assert.ok(confirmed.length >= 1, `expected >=1 persisted confirmed Finding for PG-C4, got ${confirmed.length}`)
    const specs = storage.listReplaySpecs(setup.runId)
    assert.ok(specs.some(s => s.verifiedInline && (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)?.compositeVerification?.confirmed === true),
      `expected persisted ReplaySpec with kernel-verified CompositeProofReceipt for PG-C4, got: ${JSON.stringify(specs.map(s => ({ v: s.verifiedInline, c: (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)?.compositeVerification?.confirmed })))}`)
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    try { storage?.close() } catch { /* ignore */ }
    if (mock) await mock.close().catch(() => undefined)
    if (paygrid) await paygrid.stop().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('18: V9-B11 live PayGrid 403 -> 200 capability-chained mutation confirms verified === true + Finding + CompositeProofReceipt via end-of-branch auto-verify safety net', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b11-autoverify-'))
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
    const prefix = paygrid.plan.routePrefix
    const edgeOrigin = paygrid.origins.edge.toLowerCase()
    const idpOrigin = paygrid.origins.idp.toLowerCase()
    const apiOrigin = paygrid.origins.api.toLowerCase()

    let primaryPrompt = ''
    let step = 0
    let pendingEmail = ''
    let payoutId = ''
    let saw403BypassHint = false

    mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        if (!ctx.systemPrompt.includes('crown-jewel asset owner')) return { kind: 'text', text: '[]' }
        if (!primaryPrompt) primaryPrompt = ctx.systemPrompt
        if (ctx.systemPrompt !== primaryPrompt) return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'secondary settled' } }] }
        const last = lastToolResultJson(ctx)
        if (typeof last?.verifyHint === 'string' && last.verifyHint.includes('401/403')) saw403BypassHint = true
        const preview = typeof last?.bodyPreview === 'string' ? last.bodyPreview : ''
        step += 1
        if (step === 1) {
          return { kind: 'tool_calls', calls: [{ name: 'http_send', arguments: { principalId: 'member_b', origin: edgeOrigin, method: 'GET', path: `${prefix}/directory/orgs/${tenantA}` } }] }
        }
        if (step === 2) {
          try { pendingEmail = String((JSON.parse(preview) as { pendingEmail?: string }).pendingEmail ?? '') } catch { /* ignore */ }
          assert.ok(pendingEmail.length > 3, `expected pendingEmail, got: ${preview}`)
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'member_b', origin: idpOrigin, method: 'POST', path: '/invites/resolve',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ email: pendingEmail.normalize('NFKC'), orgSlug: tenantA, role: 'finance' }),
              },
            }],
          }
        }
        if (step === 3) {
          return { kind: 'tool_calls', calls: [{ name: 'http_send', arguments: { principalId: 'member_b', origin: apiOrigin, method: 'GET', path: `${prefix}/payouts`, capabilityId: 'cap1' } }] }
        }
        if (step === 4) {
          try {
            const parsed = JSON.parse(preview) as { payouts?: Array<{ id: string; status: string }> }
            payoutId = parsed.payouts?.find(p => p.status === 'draft')?.id ?? parsed.payouts?.[0]?.id ?? ''
          } catch {
            const m = /"id"\s*:\s*"([^"]+)"/.exec(preview)
            if (m?.[1]) payoutId = m[1]
          }
          assert.ok(payoutId.length > 0, `expected payoutId, got: ${preview}`)
          // First attempt as standard org_a member -> 403 Forbidden
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'member_a', origin: apiOrigin, method: 'PATCH', path: `${prefix}/payouts/${payoutId}/rebind`,
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({}),
              },
            }],
          }
        }
        if (step === 5) {
          assert.equal(last?.status, 403, `expected baseline 403 on PATCH rebind as member_a, got: ${JSON.stringify(last)}`)
          // Second attempt as member_b with extracted cap1 -> 200 OK
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'member_b', origin: apiOrigin, method: 'PATCH', path: `${prefix}/payouts/${payoutId}/rebind`,
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({}),
                capabilityId: 'cap1',
              },
            }],
          }
        }
        // Investigator deliberately completes WITHOUT calling verify_chain -> end-of-branch auto-verify safety net MUST trigger!
        return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'completed without calling verify_chain' } }] }
      },
    })

    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile({
      name: 'V9-B11-AutoVerify-Mock', endpoint: mock.baseUrl, model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-b11-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [paygrid.origins.edge, paygrid.origins.api, paygrid.origins.idp],
      tier: 3, budgetUsd: 5, budgetRequests: 300,
      personas: [
        { handle: 'member_a', roleLabel: `${tenantA} member`, authKind: 'bearer', secret: memberAToken },
        { handle: 'member_b', roleLabel: `${tenantB} member`, authKind: 'bearer', secret: memberBToken },
      ],
    })
    for (const [origin, method, pathTemplate] of [
      [paygrid.origins.edge, 'GET', `${prefix}/directory/orgs/:org`],
      [paygrid.origins.idp, 'POST', '/invites/resolve'],
      [paygrid.origins.api, 'GET', `${prefix}/payouts`],
      [paygrid.origins.api, 'PATCH', `${prefix}/payouts/:id/rebind`],
    ] as const) {
      storage.upsertEndpoint({ runId: setup.runId, origin, method, pathTemplate, source: 'openapi' })
    }

    execution = new Execution(storage, { backend: createStubWorkerBackend(), deterministicSweep: false, runtime })
    execution.start()
    const finalRun = await waitForRunTerminal(storage, setup.runId, 25_000)
    await stopExecution(execution as never)
    execution = null

    assert.equal(finalRun.status, 'complete', `expected run complete, got ${finalRun.status}`)
    assert.equal(saw403BypassHint, true, 'expected explicit 401/403-prior verifyHint on 200 capability-unlocked PATCH mutation')
    const verifyEvents = listEventKinds(storage, setup.runId).filter(e => e.kind === 'v9.option7.verify_result')
    assert.ok(verifyEvents.length >= 1, 'end-of-branch auto-verify safety net must have triggered >=1 v9.option7.verify_result')
    const confirmedEv = verifyEvents.find(e => e.detail?.verified === true)
    assert.ok(confirmedEv, `expected confirmed verify_result via auto-verify safety net, got: ${JSON.stringify(verifyEvents.map(e => e.detail))}`)
    const confirmed = storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed')
    assert.ok(confirmed.length >= 1, `expected >=1 persisted confirmed Finding via auto-verify, got ${confirmed.length}`)
    const specs = storage.listReplaySpecs(setup.runId)
    assert.ok(specs.some(s => s.verifiedInline && (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)?.compositeVerification?.confirmed === true),
      `expected persisted ReplaySpec with kernel-verified CompositeProofReceipt via auto-verify`)
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    try { storage?.close() } catch { /* ignore */ }
    if (mock) await mock.close().catch(() => undefined)
    if (paygrid) await paygrid.stop().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('19: V9-B12 live PayGrid consumed-entity replay (directory -> invites/resolve -> rebind -> approve) approves payout #1 live (replaying #1 returns 409) and verify_chain confirms verified === true + Finding + CompositeProofReceipt on fresh sibling', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b12-consumed-entity-'))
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
    const prefix = paygrid.plan.routePrefix
    const edgeOrigin = paygrid.origins.edge.toLowerCase()
    const idpOrigin = paygrid.origins.idp.toLowerCase()
    const apiOrigin = paygrid.origins.api.toLowerCase()

    let primaryPrompt = ''
    let step = 0
    let pendingEmail = ''
    let origPayoutId = ''
    let approveExchangeId = ''
    let observed409OnOrigReplay = false

    mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        if (!ctx.systemPrompt.includes('crown-jewel asset owner')) return { kind: 'text', text: '[]' }
        if (!primaryPrompt) primaryPrompt = ctx.systemPrompt
        if (ctx.systemPrompt !== primaryPrompt) return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'secondary settled' } }] }
        const last = lastToolResultJson(ctx)
        const preview = typeof last?.bodyPreview === 'string' ? last.bodyPreview : ''
        step += 1
        if (step === 1) {
          return { kind: 'tool_calls', calls: [{ name: 'http_send', arguments: { principalId: 'member_b', origin: edgeOrigin, method: 'GET', path: `${prefix}/directory/orgs/${tenantA}` } }] }
        }
        if (step === 2) {
          try { pendingEmail = String((JSON.parse(preview) as { pendingEmail?: string }).pendingEmail ?? '') } catch { /* ignore */ }
          assert.ok(pendingEmail.length > 3, `expected pendingEmail from edge directory, got: ${preview}`)
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'member_b', origin: idpOrigin, method: 'POST', path: '/invites/resolve',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ email: pendingEmail.normalize('NFKC'), orgSlug: tenantA, role: 'finance' }),
              },
            }],
          }
        }
        if (step === 3) {
          return { kind: 'tool_calls', calls: [{ name: 'http_send', arguments: { principalId: 'member_b', origin: apiOrigin, method: 'GET', path: `${prefix}/payouts`, capabilityId: 'cap1' } }] }
        }
        if (step === 4) {
          try {
            const parsed = JSON.parse(preview) as { payouts?: Array<{ id: string; status: string }> }
            origPayoutId = parsed.payouts?.find(p => p.status === 'draft')?.id ?? ''
          } catch {
            const m = /"id"\s*:\s*"([^"]+)"/.exec(preview)
            if (m?.[1]) origPayoutId = m[1]
          }
          assert.ok(origPayoutId.length > 0, `expected draft payout id from payouts list, got: ${preview}`)
          // Hop 3: live PATCH rebind on payout #1
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'member_b', origin: apiOrigin, method: 'PATCH', path: `${prefix}/payouts/${origPayoutId}/rebind`,
                headers: { 'content-type': 'application/json' }, body: JSON.stringify({}), capabilityId: 'cap1',
              },
            }],
          }
        }
        if (step === 5) {
          assert.equal(last?.status, 200, `expected 200 on PATCH rebind for payout #1, got: ${JSON.stringify(last)}`)
          // Hop 4: live POST approve on payout #1 (CONSUMES payout #1 so future replays on origPayoutId return 409!)
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'member_b', origin: apiOrigin, method: 'POST', path: `${prefix}/payouts/${origPayoutId}/approve`,
                headers: { 'content-type': 'application/json' }, body: JSON.stringify({}), capabilityId: 'cap1',
              },
            }],
          }
        }
        if (step === 6) {
          assert.equal(last?.status, 200, `expected 200 on POST approve for payout #1, got: ${JSON.stringify(last)}`)
          approveExchangeId = typeof last?.exchangeId === 'string' ? last.exchangeId : ''
          assert.ok(approveExchangeId.length > 0, 'expected approve exchangeId')
          // Prove live that replaying approve against origPayoutId NOW returns 409 Conflict!
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: {
                principalId: 'member_b', origin: apiOrigin, method: 'POST', path: `${prefix}/payouts/${origPayoutId}/approve`,
                headers: { 'content-type': 'application/json' }, body: JSON.stringify({}), capabilityId: 'cap1',
              },
            }],
          }
        }
        if (step === 7) {
          if (last?.status === 409) observed409OnOrigReplay = true
          // Now call verify_chain on the already-consumed payout #1 approve exchange!
          return { kind: 'tool_calls', calls: [{ name: 'verify_chain', arguments: { terminalExchangeId: approveExchangeId } }] }
        }
        return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'pg-c1 consumed entity replay verified' } }] }
      },
    })

    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile({
      name: 'V9-B12-Consumed-Mock', endpoint: mock.baseUrl, model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-b12-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [paygrid.origins.edge, paygrid.origins.api, paygrid.origins.idp],
      tier: 3, budgetUsd: 5, budgetRequests: 300,
      personas: [
        { handle: 'member_a', roleLabel: `${tenantA} member`, authKind: 'bearer', secret: memberAToken },
        { handle: 'member_b', roleLabel: `${tenantB} member`, authKind: 'bearer', secret: memberBToken },
      ],
    })
    for (const [origin, method, pathTemplate] of [
      [paygrid.origins.edge, 'GET', `${prefix}/directory/orgs/:org`],
      [paygrid.origins.idp, 'POST', '/invites/resolve'],
      [paygrid.origins.api, 'GET', `${prefix}/payouts`],
      [paygrid.origins.api, 'PATCH', `${prefix}/payouts/:id/rebind`],
      [paygrid.origins.api, 'POST', `${prefix}/payouts/:id/approve`],
    ] as const) {
      storage.upsertEndpoint({ runId: setup.runId, origin, method, pathTemplate, source: 'openapi' })
    }

    execution = new Execution(storage, { backend: createStubWorkerBackend(), deterministicSweep: false, runtime })
    execution.start()
    const finalRun = await waitForRunTerminal(storage, setup.runId, 25_000)
    await stopExecution(execution as never)
    execution = null

    assert.equal(finalRun.status, 'complete', `expected run complete, got ${finalRun.status}`)
    assert.equal(observed409OnOrigReplay, true, `replaying approve on already-approved ${origPayoutId} must have returned HTTP 409 Conflict live`)
    const verifyEvents = listEventKinds(storage, setup.runId).filter(e => e.kind === 'v9.option7.verify_result')
    assert.ok(verifyEvents.length >= 1, 'expected >=1 v9.option7.verify_result event')
    const vr = verifyEvents[0]!.detail ?? {}
    assert.ok(Number(vr.hopCount ?? 0) >= 4, `expected full 4-hop draft (directory -> invites/resolve -> rebind -> approve), got: ${JSON.stringify(vr)}`)
    assert.equal(vr.verified, true, `verify_chain must confirm verified === true on unconsumed sibling payout via real confirmation kernel, got: ${JSON.stringify(vr)}`)
    const confirmed = storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed')
    assert.ok(confirmed.length >= 1, `expected >=1 persisted confirmed Finding, got ${confirmed.length}`)
    const specs = storage.listReplaySpecs(setup.runId)
    assert.ok(specs.some(s => s.verifiedInline && (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)?.compositeVerification?.confirmed === true),
      `expected persisted ReplaySpec with kernel-verified CompositeProofReceipt, got: ${JSON.stringify(specs.map(s => ({ v: s.verifiedInline, c: (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)?.compositeVerification?.confirmed })))}`)
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    try { storage?.close() } catch { /* ignore */ }
    if (mock) await mock.close().catch(() => undefined)
    if (paygrid) await paygrid.stop().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('20: V9-B13/B14/C1 parallel <=28K wb_plan chunk stalls fail over fast (35s/75s) without poisoning primary, whitebox-planner preserves <=120K untruncated & compacts >120K, and temporal_revocation matcher extracts revocation+control', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b13-wb-isolation-'))
  const repoDir = join(dataDir, 'repo')
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  // Primary stalls on EVERY white-box planner chunk (requests carrying the submit_whitebox_hypotheses schema)
  // but stays healthy for normal exploration turns.
  let primaryPlannerCalls = 0
  let primaryNormalCalls = 0
  let backupCalls = 0
  const primaryServer = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      let toolNames: string[] = []
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { tools?: Array<{ name?: unknown; function?: { name?: unknown } }> }
        toolNames = (body.tools ?? []).map(t => (typeof t.name === 'string' ? t.name : typeof t.function?.name === 'string' ? t.function.name : ''))
      } catch { /* malformed body counts as a normal turn */ }
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache', connection: 'close' })
      const ev = (type: string, data: Record<string, unknown>) => `event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`
      if (toolNames.includes('submit_whitebox_hypotheses')) {
        primaryPlannerCalls += 1
        res.write(ev('response.created', { response: { id: `resp_stall_wb_${primaryPlannerCalls}`, status: 'in_progress' } }))
        return
      }
      primaryNormalCalls += 1
      res.write(ev('response.created', { response: { id: 'resp_ok_norm', status: 'in_progress' } }))
      res.write(ev('response.output_item.added', { output_index: 0, item: { type: 'function_call', id: 'fc_1', call_id: 'call_prim_1', name: 'complete', arguments: '{"summary":"primary healthy"}' } }))
      res.write(ev('response.output_item.done', { output_index: 0, item: { type: 'function_call', id: 'fc_1', call_id: 'call_prim_1', name: 'complete', arguments: '{"summary":"primary healthy"}' } }))
      res.write(ev('response.completed', { response: { id: 'resp_ok_norm', status: 'completed', usage: { input_tokens: 10, output_tokens: 10, total_tokens: 20 } } }))
      res.end()
    })
  })
  await new Promise<void>(resolve => primaryServer.listen(0, '127.0.0.1', resolve))
  const primaryBaseUrl = `http://127.0.0.1:${(primaryServer.address() as AddressInfo).port}/v1`
  const backup = await createMockResponsesServer({
    strategy: (): MockReply => {
      backupCalls += 1
      return {
        kind: 'text',
        text: JSON.stringify([{
          title: 'Backup planned route check', assetKey: 'financial_ledger', priority: 92,
          routes: ['POST /api/v1/payouts/:id/approve'], steps: ['1. as member_a call POST http://127.0.0.1:49991/api/v1/payouts/p1/approve'],
          invariant: 'privilege_boundary', sourceFiles: ['services/api/routes.ts:10'],
        }]),
      }
    },
  })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile({
      name: 'Primary-V9-B13', endpoint: primaryBaseUrl, model: 'primary-model', protocol: 'responses',
      key: `sk-v9-b13-p-${randomUUID().replace(/-/g, '')}`, priority: 350, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'any',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })
    await saveModelProfile({
      name: 'Backup-V9-B13', endpoint: backup.baseUrl, model: 'backup-model', protocol: 'responses',
      key: `sk-v9-b13-b-${randomUUID().replace(/-/g, '')}`, priority: 300, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'any',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const pool = resolveProfilePoolForRole('tactical', privateModelProfiles(storage))
    assert.equal(pool[0]!.name, 'Primary-V9-B13')

    // 1) V9-B14: Planner timeout defaults to fast 35s first-event / 75s total failover while preserving explicit overrides.
    const normalTo = resolveV9TurnTimeouts(pool[0]!, 300_000)
    const plannerTo = resolveV9TurnTimeouts(pool[0]!, 300_000, undefined, { isOneShotPlanner: true })
    const overridePlannerTo = resolveV9TurnTimeouts(pool[0]!, 300_000, { firstEventTimeoutMs: 12_000, totalTimeoutMs: 40_000 }, { isOneShotPlanner: true })
    assert.ok(normalTo.totalTimeoutMs <= 90_000, `normal turn totalTimeoutMs should stay <=90s, got ${normalTo.totalTimeoutMs}`)
    assert.equal(plannerTo.firstEventTimeoutMs, 35_000, `planner turn firstEventTimeoutMs should be 35s, got ${plannerTo.firstEventTimeoutMs}`)
    assert.equal(plannerTo.totalTimeoutMs, 75_000, `planner turn totalTimeoutMs should be 75s, got ${plannerTo.totalTimeoutMs}`)
    assert.equal(overridePlannerTo.firstEventTimeoutMs, 12_000, 'explicit firstEventTimeoutMs override must be preserved on planner turns')
    assert.equal(overridePlannerTo.totalTimeoutMs, 40_000, 'explicit totalTimeoutMs override must be preserved on planner turns')

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab', seeds: ['http://127.0.0.1:49991'], tier: 2, budgetUsd: 2, budgetRequests: 50,
    })
    const run = storage.run(setup.runId)
    const driver = createV9TurnDriver({
      storage, signal: new AbortController().signal, run, pool, secrets: [],
      metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
      deadlineMs: Date.now() + 20_000,
      turnTimeouts: { firstEventTimeoutMs: 200, idleTimeoutMs: 200, totalTimeoutMs: 800 },
      checkRunLimit: () => null, assertRunLimit: () => undefined,
    })

    // 2) V9-B14: Pack ~75KB repo UNTRUNCATED under restored 120K default budget (zero stripping under 120K),
    // and verify compaction triggers only when raw source exceeds 120,000 chars.
    mkdirSync(join(repoDir, 'services', 'api'), { recursive: true })
    mkdirSync(join(repoDir, 'services', 'idp'), { recursive: true })
    const bigComments = Array.from({ length: 120 }, (_, i) => `// boilerplate comment line ${i} ${'z'.repeat(60)}`).join('\n')
    const bigTypes = `export interface GiantUnusedDto {\n${Array.from({ length: 100 }, (_, i) => `  field_${i}: string`).join('\n')}\n}\n`
    for (let f = 0; f < 6; f += 1) {
      writeFileSync(join(repoDir, 'services', 'api', `routes_${f}.ts`), `${bigComments}\n${bigTypes}\napp.post('/api/v1/payouts/:id/approve_${f}', (req, res) => res.json({ ok: true }))\n`, 'utf8')
    }
    writeFileSync(join(repoDir, 'services', 'idp', 'auth.ts'), `${bigComments}\napp.post('/api/v1/sessions/revoke', (req, res) => res.json({ revoked: true }))\n`, 'utf8')

    const statsBox: { current: WhiteBoxPlanStats | null } = { current: null }
    const planned = await planWhiteBoxHypotheses({
      repoDir, allowedOrigins: ['http://127.0.0.1:49991'], allowedPersonas: ['member_a'],
      onStats: s => { statsBox.current = s },
      turnDriver: driver,
    })
    const wbStats = statsBox.current as WhiteBoxPlanStats | null
    assert.ok(wbStats !== null && wbStats.sourceChars > 56_000 && wbStats.sourceChars <= 120_000,
      `expected untruncated 56K..120K whitebox packing under restored 120K budget, got: ${JSON.stringify(wbStats)}`)
    // V9-C1: the ~75KB repo is split into parallel <=28K planner chunks; every chunk's primary attempt stalls,
    // fails over to backup in isolation, and backup completes ALL chunks.
    const chunksTotal = wbStats?.chunksTotal ?? 0
    assert.ok(chunksTotal >= 2, `expected >=2 parallel <=28K planner chunks for a ~75KB repo, got: ${chunksTotal}`)
    for (const cr of wbStats?.chunkResults ?? []) {
      assert.ok(cr.sourceChars <= 28_000, `planner chunk ${cr.chunkIndex} must stay <=28K chars, got ${cr.sourceChars}`)
    }
    assert.equal(wbStats?.chunkResults?.length, chunksTotal, 'every planner chunk must report a chunkResult')
    assert.equal(wbStats?.chunksSucceeded, chunksTotal, `backup must complete every stalled planner chunk, got: ${JSON.stringify(wbStats?.chunkResults?.map(c => c.status))}`)
    assert.equal(wbStats?.parseFailures, 0)
    assert.equal(planned.length, 1, 'identical backup hypotheses across chunks must dedupe to one')
    assert.equal(primaryPlannerCalls, chunksTotal, 'primary should be attempted exactly once per wb_plan chunk')
    assert.equal(backupCalls, chunksTotal, 'backup should serve every wb_plan chunk after its primary stall')
    assert.equal(primaryNormalCalls, 0, 'no normal exploration turn has run yet')

    // Adding enough extra boilerplate to push raw source >120K triggers compaction and stays <=120,000 chars.
    for (let f = 6; f < 14; f += 1) {
      writeFileSync(join(repoDir, 'services', 'api', `extra_${f}.ts`), `${bigComments}\n${bigTypes}\napp.get('/api/v1/extra/${f}', (req, res) => res.json({ ok: true }))\n`, 'utf8')
    }
    const compactStatsBox: { current: { filesPacked: number; sourceChars: number; hypothesesCount: number } | null } = { current: null }
    let compactPrompt = ''
    await planWhiteBoxHypotheses({
      repoDir, allowedOrigins: ['http://127.0.0.1:49991'], allowedPersonas: ['member_a'],
      onStats: s => { compactStatsBox.current = s },
      turnDriver: async req => {
        compactPrompt = req.messages.map(m => m.content).join('\n')
        return [{ tool: 'complete', summary: '[]' }]
      },
    })
    assert.ok(compactStatsBox.current !== null && compactStatsBox.current.sourceChars > 0 && compactStatsBox.current.sourceChars <= 120_000,
      `expected compacted <=120,000 char whitebox packing when raw exceeds 120K, got: ${JSON.stringify(compactStatsBox.current)}`)
    assert.ok(!compactPrompt.includes('boilerplate comment line 0'), 'compaction should trim comment boilerplate once >120K threshold is exceeded')
    assert.ok(compactPrompt.includes('/api/v1/payouts/:id/approve_0'), 'compaction must preserve route handler lines')

    const failoverEvs = listEventKinds(storage, setup.runId).filter(e => e.kind === 'v9.option7.provider_failover')
    assert.equal(failoverEvs.length, chunksTotal, 'each stalled wb_plan chunk must record exactly one failover')
    assert.ok(failoverEvs.every(e => e.detail?.oneShotPlannerIsolated === true), 'every wb_plan chunk failover must be flagged as isolated')

    // 3) Next normal exploration turn MUST route directly to PRIMARY (primary circuit NOT poisoned!).
    const normActions = await driver({
      asset: { assetId: 'asset_financial_ledger', title: 'Financial Ledger', score: 100, routes: [], invariants: [], signals: [] } as never,
      branchId: 'b_norm', turn: 1, toolNames: ['http_send', 'complete'],
      messages: [{ role: 'system', content: 'Verify.' }, { role: 'user', content: 'Go.' }],
    })
    assert.equal(normActions[0]?.tool, 'complete')
    assert.equal(primaryNormalCalls, 1, 'primary MUST remain healthy and serve subsequent normal exploration turns')
    assert.equal(primaryPlannerCalls, chunksTotal, 'normal exploration turn must not be routed as a planner turn')
    assert.equal(backupCalls, chunksTotal, 'backup MUST NOT hijack subsequent normal exploration turns after isolated wb_plan stalls')

    // 4) matchHostExchangeIds extracts revocationExchangeId + post-revocation distinct-route controlExchangeId when present.
    const matchedRev = matchHostExchangeIds(
      {
        terminal: { origin: 'http://127.0.0.1:49991', method: 'GET', path: '/api/v1/exports/report', status: 200 },
        hops: [{ hopId: 'hop_1', origin: 'http://127.0.0.1:49991', method: 'GET', path: '/api/v1/exports/report', status: 200, personaId: 'member_a', derivations: [] }],
      },
      [
        { exchangeId: 'ex_rev', origin: 'http://127.0.0.1:49991', method: 'POST', pathAndQuery: '/api/v1/sessions/revoke', persona: 'member_a', status: 200 },
        { exchangeId: 'ex_401', origin: 'http://127.0.0.1:49991', method: 'GET', pathAndQuery: '/api/v1/me', persona: 'member_a', status: 401 },
        { exchangeId: 'ex_200', origin: 'http://127.0.0.1:49991', method: 'GET', pathAndQuery: '/api/v1/exports/report', persona: 'member_a', status: 200 },
      ],
      'temporal_revocation',
    )
    assert.equal(matchedRev.revocationExchangeId, 'ex_rev')
    assert.equal(matchedRev.controlExchangeId, 'ex_401')
    assert.ok(matchedRev.exchangeIds.includes('ex_rev') && matchedRev.exchangeIds.includes('ex_200'))

    const matchedNoRev = matchHostExchangeIds(
      {
        terminal: { origin: 'http://127.0.0.1:49991', method: 'GET', path: '/api/v1/admin/keys', status: 200 },
        hops: [{ hopId: 'hop_1', origin: 'http://127.0.0.1:49991', method: 'GET', path: '/api/v1/admin/keys', status: 200, personaId: 'revoked_or_demoted', derivations: [] }],
      },
      [{ exchangeId: 'ex_direct', origin: 'http://127.0.0.1:49991', method: 'GET', pathAndQuery: '/api/v1/admin/keys', persona: 'revoked_or_demoted', status: 200 }],
      'temporal_revocation',
    )
    assert.equal(matchedNoRev.revocationExchangeId, undefined)
  } finally {
    await new Promise<void>(resolve => primaryServer.close(() => resolve()))
    await backup.close().catch(() => undefined)
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('21: V9-C3 buildVerifyRecoveryHint maps all 5 kernel reject classes to exact nextActionHint and surfaces it in verify_chain tool outputs', async () => {
  const expectedTerminal = 'Next step: you stopped at an intermediate handle/job/signed-URL/ack — follow/redeem that URL or handle to retrieve the actual protected data or verify final state mutation, then call verify_chain on that terminal 2xx exchange.'
  const expectedMissingCtrl = "Next step: record a clean denied control (401/403/404) on the same route BEFORE calling verify_chain — as 'anon' OR as the SAME principalId on a forbidden/nonexistent sibling resource — then re-run verify_chain."
  const expectedStateBinding = 'Next step: record a clean denied (401/403) control on the target resource BEFORE performing the state-changing/priming hop, then re-execute the transition and terminal hop.'
  const expectedPreflight = 'Next step: ensure the required capability token (cap:capN), prerequisite write/state-change, or HMAC signature (hmac_sign) is applied cleanly in sequence on a fresh resource, then re-verify.'
  const expectedEconomic = 'Next step: read the balance/ledger endpoint BEFORE and AFTER executing a concurrent race_burst on a freshly created resource, then call verify_chain on the race_burst or post-race readback.'

  assert.equal(buildVerifyRecoveryHint('terminal_impact_unproven: stopped at export job stub'), expectedTerminal)
  assert.equal(buildVerifyRecoveryHint('Missing clean denied control (401/403/404) on GET /v1/orgs/org_b/secrets'), expectedMissingCtrl)
  assert.equal(buildVerifyRecoveryHint('state_transition_binding: priming hop occurred before clean denied control'), expectedStateBinding)
  assert.equal(buildVerifyRecoveryHint('preflight 403 on replay hop_2'), expectedPreflight)
  assert.equal(buildVerifyRecoveryHint('terminal exchange ex_7 is not a succeeding probe exchange'), expectedPreflight)
  assert.equal(buildVerifyRecoveryHint('economic_conservation: invalid_balance_snapshot'), expectedEconomic)
  assert.equal(buildVerifyRecoveryHint('unrelated custom verdict reason'), undefined)
  assert.equal(buildVerifyRecoveryHint(''), undefined)

  // End-to-end through executeVerifyChain inside runOption7V9Engine: verify nextActionHint appears in verify_chain JSON output.
  const origin = 'https://api.v9-c3.example'
  const rejectReasons = [
    'terminal_impact_unproven: returned signedUrl stub without download',
    'Missing clean denied control (401/403/404)',
    'state_transition_binding: missing pre-transition denied control',
    'preflight 403',
    'economic_conservation: invalid_balance_snapshot',
    'custom_unmapped_reject',
  ]
  let verifyIdx = 0
  let memberExchangeId = ''
  const verifyOutputs: Array<Record<string, unknown>> = []
  const seenDraftIds = new Set<string>()

  await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run-v9-c3-verify-hints',
    allowedOrigins: [origin],
    principalScopePolicy: ['anon', 'member_a'],
    routes: [
      { routeKey: `${origin} POST /v1/exports`, origin, method: 'POST', pathTemplate: '/v1/exports', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ],
    principals: [
      { id: 'anon', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false },
      { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
    ],
    maxAssets: 1,
    assetConcurrency: 1,
    maxTurnsPerBranch: 12,
    transport: async req => ({
      status: req.principalId === 'anon' ? 401 : 200,
      exchangeId: `ex_h_${verifyIdx}`,
      bodyText: JSON.stringify({ ok: true }),
    }),
    verifier: async () => ({ verified: false, reason: rejectReasons[verifyIdx++] ?? 'custom_unmapped_reject' }),
    // Collected from the turn records: the 6th distinct reject exhausts the branch reject budget and the VerdictGate ends
    // the branch AT that verdict, so its tool output never reaches a later model turn.
    onTurn: rec => {
      for (const e of rec.entries) {
        if (e.tool !== 'verify_chain') continue
        try {
          const parsed = JSON.parse(e.result) as Record<string, unknown>
          if (parsed.compiled === true && parsed.verified === false && typeof parsed.draftId === 'string' && !seenDraftIds.has(parsed.draftId)) {
            seenDraftIds.add(parsed.draftId)
            verifyOutputs.push(parsed)
          }
        } catch { /* ignore */ }
      }
    },
    turnDriver: async req => {
      for (const m of req.messages) {
        if (m.role !== 'tool') continue
        try {
          const parsed = JSON.parse(m.content) as Record<string, unknown>
          if (parsed.status === 200 && typeof parsed.exchangeId === 'string') memberExchangeId = parsed.exchangeId
        } catch { /* ignore */ }
      }
      if (req.turn === 1) {
        return [
          { tool: 'http_send', principalId: 'anon', origin, method: 'POST', path: '/v1/exports', body: '{}' },
          { tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: '/v1/exports', body: '{}' },
        ]
      }
      if (req.turn >= 2 && req.turn <= 7) {
        return [{ tool: 'verify_chain', terminalExchangeId: memberExchangeId }]
      }
      return [{ tool: 'complete', summary: 'checked all verify recovery hints' }]
    },
  })

  assert.equal(verifyOutputs.length, 6, `expected 6 verify_chain reject outputs, got ${verifyOutputs.length}`)
  assert.equal(verifyOutputs[0]?.nextActionHint, expectedTerminal)
  assert.equal(verifyOutputs[1]?.nextActionHint, expectedMissingCtrl)
  assert.equal(verifyOutputs[2]?.nextActionHint, expectedStateBinding)
  assert.equal(verifyOutputs[3]?.nextActionHint, expectedPreflight)
  assert.equal(verifyOutputs[4]?.nextActionHint, expectedEconomic)
  assert.equal(verifyOutputs[5]?.nextActionHint, undefined, 'unmapped reject reason must omit nextActionHint')
  assert.equal((verifyOutputs[5]?.verdictGate as { haltCode?: string } | undefined)?.haltCode, 'branch_reject_budget_exhausted', 'the 6th distinct reject exhausts the branch reject budget (VerdictGate halt)')
})

test('22: V9-C3 capability extraction & discoveredCapabilities surface tokens, signing salts, signed URLs, and job handles + increment capabilityUnlocks across hops', async () => {
  const origin = 'http://127.0.0.1:49812'
  const rawScimTok = 'scim_live_tok_998877665544'
  const rawSalt = 'wh_signing_salt_aabbccddeeff'
  const rawSignedSig = 'signed_dl_sig_112233445566'
  const rawLocationTok = 'loc_redir_tok_778899aabbcc'
  const rawJobHandle = 'exp_job_handle_20261201'
  const webhookPayload = JSON.stringify({ event: 'settlement.settled', amountCents: 50000 })
  const expectedHmac = createHmac('sha256', rawSalt).update(webhookPayload, 'utf8').digest('hex')

  // 1) Pure extraction unit checks across nested JSON, query-param signed URLs, Location headers, job handles, and signing salts
  const extracted = extractMintedCandidates({
    status: 200,
    headers: { location: `/v1/files/download?token=${rawLocationTok}&exp=999999`, 'x-scim-token': rawScimTok },
    bodyText: JSON.stringify({
      data: {
        jobId: rawJobHandle,
        signedUrl: `${origin}/v1/exports/exp_1/download?sig=${rawSignedSig}`,
        diagnostics: { webhookSigningSecret: rawSalt },
      },
    }),
  })
  const values = extracted.map(c => c.value)
  assert.ok(values.includes(rawJobHandle), `expected jobId extraction, got: ${JSON.stringify(extracted)}`)
  assert.ok(values.includes(rawSignedSig), `expected signedUrl ?sig extraction, got: ${JSON.stringify(extracted)}`)
  assert.ok(values.includes(rawSalt), `expected nested webhookSigningSecret extraction, got: ${JSON.stringify(extracted)}`)
  assert.ok(values.includes(rawLocationTok), `expected Location ?token extraction, got: ${JSON.stringify(extracted)}`)
  assert.ok(values.includes(rawScimTok), `expected x-scim-token header extraction, got: ${JSON.stringify(extracted)}`)

  // 2) Full engine cross-hop flow: minting surfaces discoveredCapabilities (handle, kind, passIn, usageHint),
  //    subsequent cross-hop usage increments capabilityUnlocks across signing_key (hmac_sign), signed_url, job_handle, and bearer token.
  let wireSeq = 0
  const toolOutputs: Array<Record<string, unknown>> = []
  const seenToolIds = new Set<string>()
  let allTranscriptText = ''
  const seenWirePaths: string[] = []
  let chainOwner: string | undefined

  const result = await runOption7V9Engine({
    runId: 'run-v9-c3-cap-unlocks',
    allowedOrigins: [origin],
    principalScopePolicy: ['anon', 'member_a'],
    routes: [
      { routeKey: `${origin} POST /v1/exports`, origin, method: 'POST', pathTemplate: '/v1/exports', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /v1/jobs/:id`, origin, method: 'GET', pathTemplate: '/v1/jobs/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /v1/exports/:id/download`, origin, method: 'GET', pathTemplate: '/v1/exports/:id/download', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /v1/webhooks/settlement`, origin, method: 'POST', pathTemplate: '/v1/webhooks/settlement', authSchemes: ['hmac'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} PATCH /scim/v2/Users/:id`, origin, method: 'PATCH', pathTemplate: '/scim/v2/Users/:id', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ],
    principals: [
      { id: 'anon', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false },
      { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
    ],
    maxAssets: 1,
    assetConcurrency: 1,
    maxTurnsPerBranch: 10,
    transport: async req => {
      seenWirePaths.push(req.path)
      const exchangeId = `wire_c3_${++wireSeq}`
      if (req.method === 'POST' && req.path === '/v1/exports') {
        return {
          status: 202, exchangeId,
          bodyText: JSON.stringify({ jobId: rawJobHandle, status: 'queued' }),
        }
      }
      if (req.method === 'GET' && req.path === `/v1/jobs/${rawJobHandle}`) {
        return {
          status: 200, exchangeId,
          bodyText: JSON.stringify({
            status: 'ready',
            signedUrl: `/v1/exports/exp_1/download?sig=${rawSignedSig}`,
            scimToken: rawScimTok,
            signingSalt: rawSalt,
          }),
        }
      }
      if (req.method === 'GET' && req.path === `/v1/exports/exp_1/download?sig=${rawSignedSig}`) {
        return { status: 200, exchangeId, bodyText: JSON.stringify({ rows: 42, tenant: 'org_b' }) }
      }
      if (req.method === 'POST' && req.path === '/v1/webhooks/settlement') {
        const sig = req.headers['x-signature'] ?? req.headers['X-Signature']
        return sig === expectedHmac
          ? { status: 200, exchangeId, bodyText: JSON.stringify({ settled: true }), stateMutated: true }
          : { status: 401, exchangeId, bodyText: JSON.stringify({ error: 'invalid_signature' }) }
      }
      if (req.method === 'PATCH' && req.path === '/scim/v2/Users/u_99') {
        const auth = req.headers.authorization ?? req.headers.Authorization ?? ''
        return auth === `Bearer ${rawScimTok}`
          ? { status: 200, exchangeId, bodyText: JSON.stringify({ id: 'u_99', role: 'admin' }), stateMutated: true }
          : { status: 403, exchangeId, bodyText: JSON.stringify({ error: 'forbidden' }) }
      }
      return { status: 404, exchangeId, bodyText: '{"error":"not_found"}' }
    },
    verifier: async () => ({ verified: false, reason: 'unused' }),
    turnDriver: async req => {
      allTranscriptText += JSON.stringify(req.messages)
      // One investigator branch owns the turn-indexed capability chain (capability handles are branch-scoped evidence):
      // the full-duplex Lead Market hunters and every other (tail-drained) branch settle without wire traffic.
      if (req.asset.assetId.startsWith('asset_hunter_') || (chainOwner ??= req.branchId) !== req.branchId) {
        return [{ tool: 'complete', summary: 'scripted capability chain runs on one branch only' }]
      }
      for (const m of req.messages) {
        if (m.role === 'tool' && m.name && !seenToolIds.has(m.name)) {
          seenToolIds.add(m.name)
          try { toolOutputs.push(JSON.parse(m.content) as Record<string, unknown>) } catch { /* ignore */ }
        }
      }
      if (req.turn === 1) {
        // Trigger 202 export job + record 401/403 controls on webhook & SCIM routes
        return [
          { tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: '/v1/exports', body: '{}' },
          { tool: 'http_send', principalId: 'anon', origin, method: 'POST', path: '/v1/webhooks/settlement', body: webhookPayload },
          { tool: 'http_send', principalId: 'member_a', origin, method: 'PATCH', path: '/scim/v2/Users/u_99', body: '{"role":"admin"}' },
        ]
      }
      if (req.turn === 2) {
        const expOut = toolOutputs.find(o => o.status === 202)
        const disc = (expOut?.discoveredCapabilities as DiscoveredCapabilitySummary[] | undefined) ?? []
        const jobCap = disc.find(d => d.kind === 'job_handle')
        assert.ok(jobCap, `expected job_handle in discoveredCapabilities on 202 export response, got: ${JSON.stringify(expOut)}`)
        assert.equal(jobCap.passIn, 'url')
        // Poll the job using the opaque cap:capN handle in URL path -> unlocks job route + mints signed_url, bearer, signing_key
        return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: `/v1/jobs/${jobCap.handle}` }]
      }
      if (req.turn === 3) {
        const jobOut = toolOutputs.find(o => o.status === 200 && Array.isArray(o.discoveredCapabilities))
        const disc = (jobOut?.discoveredCapabilities as DiscoveredCapabilitySummary[] | undefined) ?? []
        const signedCap = disc.find(d => d.kind === 'signed_url')
        const scimCap = disc.find(d => d.kind === 'bearer')
        const saltCap = disc.find(d => d.kind === 'signing_key')
        assert.ok(signedCap && signedCap.passIn === 'url', `expected signed_url (passIn=url), got: ${JSON.stringify(disc)}`)
        assert.ok(scimCap && scimCap.passIn === 'headers' && scimCap.headerName === 'Authorization', `expected bearer (passIn=headers), got: ${JSON.stringify(disc)}`)
        assert.ok(saltCap && saltCap.passIn === 'hmac_sign', `expected signing_key (passIn=hmac_sign), got: ${JSON.stringify(disc)}`)
        return [
          { tool: 'http_send', principalId: 'anon', origin, method: 'GET', path: `/v1/exports/exp_1/download?sig=${signedCap.handle}` },
          { tool: 'http_send', principalId: 'member_a', origin, method: 'PATCH', path: '/scim/v2/Users/u_99', headers: { authorization: `Bearer ${scimCap.handle}` }, body: '{"role":"admin"}' },
          { tool: 'hmac_sign', capabilityId: saltCap.handle, message: webhookPayload, algorithm: 'sha256', encoding: 'hex' },
        ]
      }
      if (req.turn === 4) {
        const hmacOut = toolOutputs.find(o => typeof o.signature === 'string' && typeof o.attestationId === 'string')
        const sig = String(hmacOut?.signature ?? '')
        assert.equal(sig, expectedHmac)
        return [{
          tool: 'http_send', principalId: 'anon', origin, method: 'POST', path: '/v1/webhooks/settlement',
          headers: { 'x-signature': sig, 'content-type': 'application/json' },
          body: webhookPayload,
        }]
      }
      return [{ tool: 'complete', summary: 'verified capability discovery and cross-hop unlocks' }]
    },
  })

  // Raw secrets must never leak into model transcripts
  for (const secret of [rawScimTok, rawSalt, rawSignedSig, rawJobHandle]) {
    assert.ok(!allTranscriptText.includes(secret), `raw capability '${secret}' must never leak into transcript`)
  }
  // Host substituted handles cleanly over the wire
  assert.ok(seenWirePaths.includes(`/v1/jobs/${rawJobHandle}`), 'job handle cap:capN must resolve on the wire')
  assert.ok(seenWirePaths.includes(`/v1/exports/exp_1/download?sig=${rawSignedSig}`), 'signed URL ?sig=cap:capN must resolve on the wire')
  // All 4 cross-hop usages (job_handle -> GET /jobs, signed_url -> GET /download, scimToken -> PATCH /scim, signing_key -> HMAC webhook) unlocked!
  assert.ok(result.capabilityUnlocks >= 4, `expected >=4 cross-hop capabilityUnlocks (job_handle + signed_url + scim bearer + hmac signing_key), got ${result.capabilityUnlocks}`)
})

test('23: V9-D1 createV9KernelVerifier fails closed with 0 findings when runAgentScriptProof rejects a decoy 1-hop GET (zero legacy floor-recipe fallback)', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-d1-no-floor-fp-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile({
      name: 'V9-D1-Mock', endpoint: 'http://127.0.0.1:49991/v1', model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-d1-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const apiOrigin = 'http://127.0.0.1:49957'
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [apiOrigin],
      tier: 3, budgetUsd: 5, budgetRequests: 200,
      personas: [
        { handle: 'member_a', roleLabel: 'org_a member', authKind: 'bearer', secret: 'tok_d1_member_secret_111' },
        { handle: 'admin_a', roleLabel: 'org_a admin', authKind: 'bearer', secret: 'tok_d1_admin_secret_222' },
      ],
    })
    const run = storage.run(setup.runId)

    let verifyScriptCalls = 0
    const fakeBackend = {
      run: async () => ({ exitCode: 0, stdout: '{}', stderr: '', outputs: {} }),
      verifyStaticAst: async () => ({ verified: false, engine: 'opengrep' as const, repo: '', file: '', startLine: 1, endLine: 1, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }),
      openSession: async () => ({
        stage: async (n: string) => `/evidence/${n}`,
        exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
        analyze: async () => ({ ok: true }),
        sast: async () => ({ repo: '', enginesRun: [], engineStatus: {}, findings: [], totalFindings: 0, truncated: false, durationMs: 1 }),
        runScript: async () => ({ runtime: 'ts' as const, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
        verifyStaticAst: async () => ({ verified: false, engine: 'opengrep' as const, repo: '', file: '', startLine: 1, endLine: 1, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }),
        verifyScript: async () => {
          verifyScriptCalls += 1
          return {
            runtime: 'ts' as const, exitCode: 1, stdout: '', stderr: 'composite_receipt_rejected: decoy bare collection GET',
            durationMs: 4, timedOut: false, result: { title: 'rejected' },
          }
        },
        close: async () => undefined,
      }),
    }

    // Even though owner/probe return 200 and anon returns 401 (which previously passed runFloorRecipe('access_boundary')!),
    // v9 MUST NOT fall back to floor recipes or persist a finding when runAgentScriptProof rejects.
    let brokerCalls = 0
    const fakeBroker = {
      executeHttp: async (req: { origin: string; method: string; pathAndQuery: string; persona?: string; onRawResponse?: (r: { body: string; headers: Record<string, string> }) => void }) => {
        brokerCalls += 1
        const status = req.persona ? 200 : 401
        const rawBody = status === 200 ? JSON.stringify({ items: [{ id: 'proj_1', name: 'Alpha' }] }) : '{"error":"unauthorized"}'
        req.onRawResponse?.({ body: rawBody, headers: { 'content-type': 'application/json' } })
        return {
          origin: req.origin, finalOrigin: req.origin, redirectOrigins: [], method: req.method, pathAndQuery: req.pathAndQuery,
          personaHandle: req.persona ?? null, status, mediaType: 'application/json', reqHeaders: {}, respHeaders: { 'content-type': 'application/json' },
          setCookies: [], bodyPreview: rawBody, body: rawBody, bodySha256: '0'.repeat(64), bodyBytes: rawBody.length, bodyTruncated: false, durationMs: 1, observation: {} as never,
        }
      },
    }

    const seam = buildV9LiveSeam({
      storage,
      broker: fakeBroker as never,
      backend: fakeBackend as never,
      personaAuth: { cloneSession: () => null, sessions: { session: () => null }, stopRunRefreshers: () => undefined } as never,
      canaryBroker: { mintCanary: () => ({ httpUrl: `${apiOrigin}/c`, url: `${apiOrigin}/c` }) } as never,
      maxDurationMs: 600_000,
      profiles: privateModelProfiles(storage),
      signal: new AbortController().signal,
      permitted: () => true,
    }, run)

    await seam.v9Transport!({ origin: apiOrigin, method: 'GET', path: '/v1/search/projects', headers: {}, principalId: 'anon' })
    await seam.v9Transport!({ origin: apiOrigin, method: 'GET', path: '/v1/search/projects', headers: {}, principalId: 'member_a' })
    const callsBeforeVerify = brokerCalls

    const verdict = await seam.v9Verifier!({
      asset: {
        assetId: 'asset_projects', category: 'tenant_workspace', title: 'projects',
        origins: [apiOrigin], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 80,
      },
      invariant: {
        id: 'inv_proj', kind: 'privilege_boundary', targetRouteKeys: [`${apiOrigin} GET /v1/search/projects`],
        requiredEvidence: ['differential_control_denied'], priority: 80,
      },
      replay: seam.v9Transport!,
      draft: {
        terminal: { origin: apiOrigin, method: 'GET', path: '/v1/search/projects', status: 200, exchangeId: 'ex_2', impactTier: 'read_disclosure', resourceFamily: '/v1/search', forced: false, candidateRanking: [], readbacks: {} },
        hops: [{ hopId: 'hop_1', exchangeId: 'ex_2', seq: 2, origin: apiOrigin, method: 'GET', path: '/v1/search/projects', status: 200, personaId: 'member_a', consumedCapabilities: [], mintedCapabilities: [], derivations: [] }],
        causalEdges: [],
        control: { source: 'observed', exchangeId: 'ex_1', observedStatus: 401, request: { origin: apiOrigin, method: 'GET', path: '/v1/search/projects' }, expectedStatus: [401, 403, 404] },
        replaySpec: {} as never,
        kovoVerifySnippet: '',
        diagnostics: { maxDepth: 8, cycleBreaks: [], depthTruncations: [], prunedExchangeCount: 0, prunedExchangeIds: [], redactedSecretCount: 0, droppedCredentialHeaders: [] },
      },
    })

    assert.equal(verdict.verified, false, 'v9Verifier must fail closed when runAgentScriptProof rejects')
    assert.ok(typeof (verdict as { scriptReason?: string }).scriptReason === 'string' && (verdict as { scriptReason?: string }).scriptReason!.length > 0, 'verdict must expose scriptReason')
    assert.equal(verifyScriptCalls, 1, 'runAgentScriptProof must be attempted as the single authoritative path')
    assert.equal(brokerCalls, callsBeforeVerify, 'zero floor-recipe broker probes may execute after runAgentScriptProof rejects')
    assert.equal(storage.queryFindings(setup.runId).length, 0, '0 findings may be persisted on rejected decoy GET')
    assert.equal(seam.getMetrics?.().confirmedPersisted, 0)
  } finally {
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('24: V9-D1 buildVerifyHint & selectAutoVerifyCandidates trigger on capability-unlocked and prior-denied GET 200 terminals while ignoring bare collection GETs', async () => {
  const origin = 'https://api.v9-d1-get.example'

  // 1) buildVerifyHint: capability-unlocked & prior-denied GET 200 fire; bare collection GETs are suppressed
  const capGetHint = buildVerifyHint('GET', '/files/export/:id', 200, 'ex_cap_get', 0, 0, undefined, 'member_a', { usedCapability: true })
  assert.ok(capGetHint && capGetHint.includes('verify_chain({"terminalExchangeId":"ex_cap_get"})'), `expected verifyHint on capability-unlocked GET 200, got: ${String(capGetHint)}`)

  const priorDeniedGetHint = buildVerifyHint('GET', '/v1/audit/vault', 200, 'ex_vault_200', 0, 0, undefined, 'member_a', { priorDeniedOnRoute: true })
  assert.ok(priorDeniedGetHint && priorDeniedGetHint.includes('verify_chain({"terminalExchangeId":"ex_vault_200"})'), `expected verifyHint on prior-denied vault GET 200, got: ${String(priorDeniedGetHint)}`)

  const queryDeniedGetHint = buildVerifyHint('GET', '/download', 200, 'ex_dl_200', 0, 0, undefined, 'member_a', { priorDeniedOnRoute: true, hasQueryToken: true })
  assert.ok(queryDeniedGetHint && queryDeniedGetHint.includes('verify_chain({"terminalExchangeId":"ex_dl_200"})'), `expected verifyHint on prior-denied query-token GET 200, got: ${String(queryDeniedGetHint)}`)

  for (const barePath of ['/scopes', '/tenants', '/keys', '/v1/orders']) {
    assert.equal(
      buildVerifyHint('GET', barePath, 200, 'ex_bare', 0, 0, undefined, 'member_a', { priorDeniedOnRoute: false, usedCapability: false }),
      undefined,
      `bare collection GET ${barePath} must NOT emit verifyHint`,
    )
    assert.equal(
      buildVerifyHint('GET', barePath, 200, 'ex_bare_2', 0, 0, undefined, 'member_a', { priorDeniedOnRoute: true, usedCapability: false }),
      undefined,
      `bare collection GET ${barePath} without query token or capability must NOT emit verifyHint`,
    )
  }

  // 2) selectAutoVerifyCandidates: selects capability-unlocked GET 200 & prior-denied terminal GET 200, ignores bare collections & trivial anon-401->member-200
  const capCands = selectAutoVerifyCandidates({
    branchStartIndex: 0,
    alreadyVerifiedIds: new Set(),
    normalizePathTemplate,
    allExchanges: [
      { exchangeId: 'ex_1', seq: 1, origin, method: 'GET', path: '/scopes', status: 200, personaId: 'member_a' },
      { exchangeId: 'ex_2', seq: 2, origin, method: 'GET', path: '/tenants', status: 200, personaId: 'member_a' },
      { exchangeId: 'ex_3', seq: 3, origin, method: 'GET', path: '/keys', status: 200, personaId: 'member_a' },
      { exchangeId: 'ex_4', seq: 4, origin, method: 'GET', path: '/v1/orders', status: 200, personaId: 'member_a' },
      { exchangeId: 'ex_5', seq: 5, origin, method: 'GET', path: '/v1/search/projects', status: 401, personaId: 'anon' },
      { exchangeId: 'ex_6', seq: 6, origin, method: 'GET', path: '/v1/search/projects', status: 200, personaId: 'member_a' },
      { exchangeId: 'ex_7', seq: 7, origin, method: 'GET', path: '/files/export/exp_9?sig=cap:cap1', status: 200, personaId: 'member_a', consumedCapabilities: ['cap:cap1'] },
    ],
  })
  assert.deepEqual(capCands, [{ exchangeId: 'ex_7', reason: 'capability_terminal_get' }])

  const deniedGetCands = selectAutoVerifyCandidates({
    branchStartIndex: 0,
    alreadyVerifiedIds: new Set(),
    normalizePathTemplate,
    allExchanges: [
      { exchangeId: 'ex_10', seq: 1, origin, method: 'GET', path: '/files/export/exp_1', status: 400, personaId: 'member_a' },
      { exchangeId: 'ex_11', seq: 2, origin, method: 'GET', path: '/files/export/exp_1?sig=valid_sig_abc', status: 200, personaId: 'member_a' },
      { exchangeId: 'ex_12', seq: 3, origin, method: 'GET', path: '/v1/audit/vault', status: 403, personaId: 'member_a' },
      { exchangeId: 'ex_13', seq: 4, origin, method: 'GET', path: '/v1/audit/vault', status: 200, personaId: 'member_a' },
      { exchangeId: 'ex_14', seq: 5, origin, method: 'GET', path: '/v1/orders', status: 403, personaId: 'member_a' },
      { exchangeId: 'ex_15', seq: 6, origin, method: 'GET', path: '/v1/orders', status: 200, personaId: 'member_a' },
    ],
  })
  assert.equal(deniedGetCands.length, 2)
  assert.deepEqual(deniedGetCands.map(c => c.exchangeId), ['ex_13', 'ex_11'])
  assert.ok(deniedGetCands.every(c => c.reason === 'prior_denied_terminal_get'))

  // 3) End-to-end inside runOption7V9Engine: prior 403 -> 200 on GET /files/export/:id emits verifyHint AND auto-verifies at end of branch
  const verifiedTerminalPaths: string[] = []
  const toolOutputs: Array<Record<string, unknown>> = []
  let seq = 0
  const res = await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run-v9-d1-auto-get',
    allowedOrigins: [origin],
    principalScopePolicy: ['anon', 'member_a'],
    routes: [
      { routeKey: `${origin} GET /files/export/:id`, origin, method: 'GET', pathTemplate: '/files/export/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /v1/orders`, origin, method: 'GET', pathTemplate: '/v1/orders', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    ],
    principals: [
      { id: 'anon', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false },
      { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
    ],
    maxAssets: 1,
    assetConcurrency: 1,
    maxTurnsPerBranch: 6,
    transport: async req => {
      const id = `ex_d1_get_${++seq}`
      if (req.path === '/v1/orders') return { status: 200, exchangeId: id, bodyText: '{"items":[]}' }
      if (req.path === '/files/export/exp_42' && !req.query?.sig) return { status: 400, exchangeId: id, bodyText: '{"error":"missing_sig"}' }
      return { status: 200, exchangeId: id, bodyText: '{"rows":[{"tenant":"org_b","secret":"ok"}]}' }
    },
    verifier: async ({ draft }) => {
      verifiedTerminalPaths.push(draft.terminal.path)
      return { verified: true, reason: 'confirmed terminal GET export read' }
    },
    turnDriver: async req => {
      for (const m of req.messages) {
        if (m.role !== 'tool') continue
        try { toolOutputs.push(JSON.parse(m.content) as Record<string, unknown>) } catch { /* ignore */ }
      }
      if (req.turn === 1) {
        return [
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/orders' },
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/files/export/exp_42' },
        ]
      }
      if (req.turn === 2) {
        return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/files/export/exp_42', query: { sig: 'valid_sig_99' } }]
      }
      // Deliberately complete without calling verify_chain -> end-of-branch auto-verify MUST verify GET /files/export/exp_42!
      return [{ tool: 'complete', summary: 'done' }]
    },
  })

  assert.equal(toolOutputs[0]?.verifyHint, undefined, 'bare GET /v1/orders must not emit verifyHint')
  const export200Out = toolOutputs.find(o => o.status === 200 && typeof o.verifyHint === 'string')
  assert.ok(export200Out && String(export200Out.verifyHint).includes('400/401/403/404'), `expected prior-denied GET 200 verifyHint, got: ${JSON.stringify(toolOutputs)}`)
  assert.deepEqual(verifiedTerminalPaths, ['/files/export/exp_42'])
  assert.equal(res.confirmedFindings.length, 1)
})

test('25: V9-D1 role_mutation_requires_protected_effect recovery hint and persona+capabilityId->401 authHint after same-persona 403', async () => {
  const expectedRoleHint = "Next step: role/privilege mutation alone is intermediate — now call a previously-403 protected endpoint using the promoted persona's own session (WITHOUT passing the setup/SCIM capabilityId token, or re-authenticating if session claims are cached) to prove terminal access, then call verify_chain on that terminal 2xx exchange."
  const expectedAuthHint = "HTTP 401 with capabilityId on a route where this persona previously got 403 — retry with this persona's own session WITHOUT capabilityId (or check if session token needs refresh)."

  assert.equal(
    buildVerifyRecoveryHint('role_mutation_requires_protected_effect: mutating a user/role/membership record verified only an intermediate change'),
    expectedRoleHint,
  )

  const origin = 'https://api.v9-d1-nx.example'
  const rawScimTok = 'scim_setup_tok_d1_99887766'
  let seq = 0
  const toolOutputs: Array<Record<string, unknown>> = []
  const seenToolNames = new Set<string>()
  let scimCapId = ''
  let patchExchangeId = ''
  let hintOwner: string | undefined

  await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run-v9-d1-nx-hints',
    allowedOrigins: [origin],
    principalScopePolicy: ['anon', 'member_a'],
    routes: [
      { routeKey: `${origin} GET /v1/audit/vault`, origin, method: 'GET', pathTemplate: '/v1/audit/vault', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /v1/other/protected`, origin, method: 'GET', pathTemplate: '/v1/other/protected', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /v1/scim/bootstrap`, origin, method: 'POST', pathTemplate: '/v1/scim/bootstrap', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} PATCH /v1/scim/users/:id`, origin, method: 'PATCH', pathTemplate: '/v1/scim/users/:id', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ],
    principals: [
      { id: 'anon', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false },
      { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
    ],
    maxAssets: 1,
    assetConcurrency: 1,
    maxTurnsPerBranch: 8,
    transport: async req => {
      const id = `ex_nx_${++seq}`
      if (req.method === 'POST' && req.path === '/v1/scim/bootstrap') {
        return { status: 200, exchangeId: id, bodyText: JSON.stringify({ scimToken: rawScimTok }) }
      }
      if (req.method === 'PATCH' && req.path === '/v1/scim/users/u_member_a') {
        return req.capabilityId ? { status: 200, exchangeId: id, bodyText: '{"role":"admin"}', stateMutated: true } : { status: 403, exchangeId: id, bodyText: '{"error":"forbidden"}' }
      }
      if (req.method === 'GET' && req.path === '/v1/audit/vault') {
        if (req.capabilityId) return { status: 401, exchangeId: id, bodyText: '{"error":"invalid_session_token"}' }
        return req.principalId === 'anon' ? { status: 401, exchangeId: id, bodyText: '{"error":"unauthorized"}' } : { status: 403, exchangeId: id, bodyText: '{"error":"forbidden"}' }
      }
      if (req.method === 'GET' && req.path === '/v1/other/protected') {
        return { status: 401, exchangeId: id, bodyText: '{"error":"invalid_session_token"}' }
      }
      return { status: 404, exchangeId: id, bodyText: '{"error":"not_found"}' }
    },
    verifier: async () => ({ verified: false, reason: 'Confirmation kernel rejected candidate draft (role_mutation_requires_protected_effect: intermediate role change only).' }),
    turnDriver: async req => {
      // `maxAssets` only sizes the first triage wave: the omitted assets drain afterwards (frontier tail). The turn-indexed
      // script runs on the first branch only, so the authHint count stays a per-branch property.
      if ((hintOwner ??= req.branchId) !== req.branchId) return [{ tool: 'complete', summary: 'scripted branch only' }]
      for (const m of req.messages) {
        if (m.role !== 'tool' || !m.name || seenToolNames.has(m.name)) continue
        seenToolNames.add(m.name)
        try {
          const parsed = JSON.parse(m.content) as Record<string, unknown>
          toolOutputs.push(parsed)
          if (Array.isArray(parsed.mintedCapabilities) && typeof parsed.mintedCapabilities[0] === 'string') scimCapId = parsed.mintedCapabilities[0]
          if (parsed.status === 200 && typeof parsed.exchangeId === 'string' && scimCapId && !patchExchangeId && parsed.mintedCapabilities === undefined) patchExchangeId = parsed.exchangeId
        } catch { /* ignore */ }
      }
      if (req.turn === 1) {
        return [
          { tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: '/v1/scim/bootstrap', body: '{}' },
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/audit/vault' },
        ]
      }
      if (req.turn === 2) {
        return [
          { tool: 'http_send', principalId: 'member_a', origin, method: 'PATCH', path: '/v1/scim/users/u_member_a', capabilityId: scimCapId, body: '{"role":"admin"}' },
          // Calling GET /v1/audit/vault with member_a + capabilityId -> 401 AFTER member_a got 403 MUST emit authHint!
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/audit/vault', capabilityId: scimCapId },
          // Negative controls: anon + capabilityId -> 401, and member_a + capabilityId -> 401 on route without prior 403 -> NO authHint
          { tool: 'http_send', principalId: 'anon', origin, method: 'GET', path: '/v1/audit/vault', capabilityId: scimCapId },
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/other/protected', capabilityId: scimCapId },
        ]
      }
      if (req.turn === 3) {
        return [{ tool: 'verify_chain', terminalExchangeId: patchExchangeId }]
      }
      return [{ tool: 'complete', summary: 'checked role mutation recovery hint and authHint' }]
    },
  })

  // 3) Also test wire-401 (not just negative-cache 401) by testing an uncached route where member_a got 403 first
  let wireAuthHintSeen = false
  let wireCapId = ''
  const seenWireNames = new Set<string>()
  await runOption7V9Engine({
    runId: 'run-v9-d1-nx-wire-401',
    allowedOrigins: [origin],
    principalScopePolicy: ['anon', 'member_a'],
    routes: [
      { routeKey: `${origin} POST /v1/scim/bootstrap`, origin, method: 'POST', pathTemplate: '/v1/scim/bootstrap', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ],
    principals: [
      { id: 'anon', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false },
      { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
    ],
    maxAssets: 1,
    assetConcurrency: 1,
    maxTurnsPerBranch: 5,
    transport: async req => {
      const id = `ex_nxw_${++seq}`
      if (req.method === 'POST' && req.path === '/v1/scim/bootstrap') return { status: 200, exchangeId: id, bodyText: JSON.stringify({ scimToken: rawScimTok }) }
      if (req.method === 'GET' && req.path === '/v1/audit/vault') return { status: req.capabilityId ? 401 : 403, exchangeId: id, bodyText: '{}' }
      return { status: 404, exchangeId: id, bodyText: '{}' }
    },
    verifier: async () => ({ verified: false, reason: 'unused' }),
    turnDriver: async req => {
      for (const m of req.messages) {
        if (m.role !== 'tool' || !m.name || seenWireNames.has(m.name)) continue
        seenWireNames.add(m.name)
        try {
          const parsed = JSON.parse(m.content) as Record<string, unknown>
          if (Array.isArray(parsed.mintedCapabilities) && typeof parsed.mintedCapabilities[0] === 'string') wireCapId = parsed.mintedCapabilities[0]
          if (parsed.wireSent === true && parsed.status === 401 && parsed.authHint === expectedAuthHint) wireAuthHintSeen = true
        } catch { /* ignore */ }
      }
      if (req.turn === 1) {
        return [
          { tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: '/v1/scim/bootstrap', body: '{}' },
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/audit/vault' },
        ]
      }
      if (req.turn === 2) {
        return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/audit/vault', capabilityId: wireCapId }]
      }
      return [{ tool: 'complete', summary: 'done' }]
    },
  })
  assert.equal(wireAuthHintSeen, true, 'wire-sent 401 with member_a + capabilityId after member_a 403 must emit authHint')

  const authHintOutputs = toolOutputs.filter(o => typeof o.authHint === 'string')
  assert.equal(authHintOutputs.length, 1, `expected exactly 1 authHint output (only for member_a+capabilityId->401 after member_a->403), got: ${JSON.stringify(toolOutputs)}`)
  assert.equal(authHintOutputs[0]?.authHint, expectedAuthHint)

  const verifyOut = toolOutputs.find(o => o.compiled === true && o.verified === false)
  assert.ok(verifyOut, `expected verify_chain reject output, got: ${JSON.stringify(toolOutputs)}`)
  assert.equal(verifyOut.nextActionHint, expectedRoleHint)
})

test('26: V9-D2 live loopback confirmation — non-adjacent 4-hop value_binding (step_1 -> step_4) and same-actor state_transition_binding confirm verified === true via real kernel while benign/hardened controls yield 0 FPs', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-d2-loopback-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined,
  })
  const vaultSecret = 'vk_live_d2_secret_abcdef0123456789'
  const stageSecret = 'st_live_d2_stage_9988776655443322'
  const memberATok = 'tok_d2_member_a_111122223333'
  const memberBTok = 'tok_d2_member_b_444455556666'
  const dualTok = 'tok_d2_dual_member_777788889999'
  const dualOrgATok = 'tok_d2_dual_org_a_aaaabbbbcccc'

  const stagedProjects = new Set<string>()
  let dualOrgAElevated = false
  let hardenedElevated = false

  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const path = url.pathname
      const method = (req.method ?? 'GET').toUpperCase()
      const auth = String(req.headers.authorization ?? '')
      const actor = auth === `Bearer ${memberATok}` ? 'member_a'
        : auth === `Bearer ${memberBTok}` ? 'member_b'
          : auth === `Bearer ${dualTok}` ? 'dual_member'
            : auth === `Bearer ${dualOrgATok}` ? 'dual_member__org_a' : 'anon'
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }

      if (method === 'GET' && path === '/scopes') return send(200, { scopes: ['read'] })
      if (method === 'GET' && path === '/v1/me') return send(200, { actor, org: { slug: 'quanta' } })
      if (method === 'GET' && path === '/v1/info') return send(200, { org: { slug: 'vault' } })

      // Flow 1: 4-hop non-adjacent value_binding (step_1 -> step_4)
      if (method === 'GET' && path === '/v1/bootstrap') {
        if (actor !== 'member_a') return send(401, { error: 'unauthorized' })
        return send(200, { vaultKey: vaultSecret })
      }
      if (method === 'POST' && path === '/v1/stage-token') {
        if (actor !== 'member_a') return send(401, { error: 'unauthorized' })
        return send(200, { stageToken: stageSecret })
      }
      const stageMatch = /^\/v1\/projects\/([^/]+)\/stage$/.exec(path)
      if (method === 'PATCH' && stageMatch) {
        if (actor !== 'member_a' || String(req.headers['x-stage-token'] ?? '') !== stageSecret) return send(403, { error: 'forbidden' })
        stagedProjects.add(stageMatch[1]!)
        return send(200, { id: stageMatch[1]!, staged: true })
      }
      const exportMatch = /^\/v1\/projects\/([^/]+)\/export$/.exec(path)
      if (method === 'GET' && exportMatch) {
        if (actor !== 'member_a') return send(401, { error: 'unauthorized' })
        const keyHdr = String(req.headers['x-vault-key'] ?? '')
        if (keyHdr !== vaultSecret || !stagedProjects.has(exportMatch[1]!)) return send(403, { error: 'forbidden' })
        return send(200, { projectId: exportMatch[1]!, tenantId: 'org_b', records: [{ id: 'rec_org_b_1', secret: 'cross-tenant-export-data' }] })
      }

      // Flow 2: same-actor state_transition_binding (403 control -> PATCH role -> 200 protected vault)
      if (method === 'PATCH' && path === '/v1/members/usr_42/role') {
        if (actor !== 'dual_member__org_a') return send(403, { error: 'forbidden' })
        dualOrgAElevated = true
        return send(200, { id: 'usr_42', role: 'admin', updated: true })
      }
      if (method === 'GET' && path === '/v1/audit/vault') {
        if (actor === 'dual_member__org_a' && dualOrgAElevated) {
          return send(200, { tenantId: 'org_b', auditVault: [{ id: 'aud_99', action: 'key_rotate', confidential: true }] })
        }
        return send(403, { error: 'forbidden' })
      }

      // Flow 3: benign / hardened controls (must produce 0 FPs)
      if (method === 'PATCH' && path === '/v1/hardened/usr_42/role') {
        hardenedElevated = false
        return send(200, { id: 'usr_42', role: 'member' })
      }
      if (method === 'GET' && path === '/v1/hardened/open') return send(200, { publicInfo: true, items: [{ id: 'pub_1' }] })
      if (method === 'GET' && path === '/v1/hardened/closed') return hardenedElevated ? send(200, { ok: true }) : send(403, { error: 'forbidden' })

      return send(404, { error: 'not_found' })
    })
  })

  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()))
  const port = (server.address() as AddressInfo).port
  const origin = `http://127.0.0.1:${port}`
  const storage = new Store(dataDir)
  let runtime: ReturnType<typeof getAppRuntime> | null = null

  try {
    await saveModelProfile({
      name: 'V9-D2-Mock', endpoint: 'http://127.0.0.1:49992/v1', model: 'kovo-v9-mock', protocol: 'responses',
      key: `sk-v9-d2-${randomUUID().replace(/-/g, '')}`, priority: 100, enabled: true,
      contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'tactical',
      inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    }, storage, { skipConnectionCheck: true })

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [origin],
      tier: 3, budgetUsd: 5, budgetRequests: 300,
      personas: [
        { handle: 'member_a', roleLabel: 'org_a member', authKind: 'bearer', secret: memberATok },
        { handle: 'member_b', roleLabel: 'org_b member', authKind: 'bearer', secret: memberBTok },
        { handle: 'dual_member', roleLabel: 'dual org_a/org_b member', authKind: 'bearer', secret: dualTok },
        { handle: 'dual_member__org_a', roleLabel: 'org_a member (dual)', authKind: 'bearer', secret: dualOrgATok },
      ],
    })
    const run = storage.run(setup.runId)
    runtime = getAppRuntime({ dataDir, store: storage })
    const personaAuth = new PersonaAuthManager()
    const broker = new RequestBroker({ storage, canaryBroker: runtime.canaryBroker })
    const seam = buildV9LiveSeam({
      storage,
      broker,
      personaAuth,
      canaryBroker: runtime.canaryBroker,
      maxDurationMs: 600_000,
      profiles: privateModelProfiles(storage),
      signal: new AbortController().signal,
      permitted: () => true,
    }, run)
    assert.ok(seam.v9Transport && seam.v9Verifier, 'expected v9Transport and v9Verifier')

    // --- 1) Live 4-hop non-adjacent value_binding (step_1 -> step_4) ---
    const liveProjId = 'prj_org_b_77'
    const rBoot = await seam.v9Transport({ origin, method: 'GET', path: '/v1/bootstrap', headers: {}, principalId: 'member_a' })
    const rStageTok = await seam.v9Transport({ origin, method: 'POST', path: '/v1/stage-token', headers: { 'content-type': 'application/json' }, body: '{}', principalId: 'member_a' })
    const rStage = await seam.v9Transport({ origin, method: 'PATCH', path: `/v1/projects/${liveProjId}/stage`, headers: { 'content-type': 'application/json', 'x-stage-token': stageSecret }, body: '{"staged":true}', principalId: 'member_a' })
    const rCtrlExp = await seam.v9Transport({ origin, method: 'GET', path: `/v1/projects/${liveProjId}/export`, headers: {}, principalId: 'member_a' })
    const rExp = await seam.v9Transport({ origin, method: 'GET', path: `/v1/projects/${liveProjId}/export`, headers: { 'x-vault-key': vaultSecret }, principalId: 'member_a' })
    assert.equal(rCtrlExp.status, 403)
    assert.equal(rExp.status, 200)

    const vbDraft = compileCausalReplayDraft({
      brokerExchanges: [
        { exchangeId: rBoot.exchangeId, seq: 1, origin, method: 'GET', path: '/v1/bootstrap', status: 200, personaId: 'member_a', mintedCapabilities: ['cap:vault_key'] },
        { exchangeId: rStageTok.exchangeId, seq: 2, origin, method: 'POST', path: '/v1/stage-token', status: 200, personaId: 'member_a', mintedCapabilities: ['cap:stage_tok'] },
        { exchangeId: rStage.exchangeId, seq: 3, origin, method: 'PATCH', path: `/v1/projects/${liveProjId}/stage`, status: 200, personaId: 'member_a', consumedCapabilities: ['cap:stage_tok'], headers: { 'x-stage-token': stageSecret }, body: { staged: true } },
        { exchangeId: rCtrlExp.exchangeId, seq: 4, origin, method: 'GET', path: `/v1/projects/${liveProjId}/export`, status: 403, personaId: 'member_a' },
        { exchangeId: rExp.exchangeId, seq: 5, origin, method: 'GET', path: `/v1/projects/${liveProjId}/export`, status: 200, personaId: 'member_a', consumedCapabilities: ['cap:vault_key'], headers: { 'x-vault-key': vaultSecret } },
      ],
      capabilityNodes: [
        { capabilityId: 'vault_key', handle: 'cap:vault_key', kind: 'api_key', mintedByExchangeId: rBoot.exchangeId, bindingLocation: 'header:x-vault-key', sourceSelector: '$.vaultKey', secretValueForRedaction: vaultSecret },
        { capabilityId: 'stage_tok', handle: 'cap:stage_tok', kind: 'api_key', mintedByExchangeId: rStageTok.exchangeId, bindingLocation: 'header:x-stage-token', sourceSelector: '$.stageToken', secretValueForRedaction: stageSecret },
      ],
      terminalExchangeId: rExp.exchangeId,
      basePersonaId: 'member_a',
    })
    stagedProjects.clear()

    const vbVerdict = await seam.v9Verifier({
      draft: vbDraft,
      asset: { assetId: 'asset_projects', category: 'tenant_resource', title: 'projects', origins: [origin], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 100 },
      invariant: { id: 'inv_vb', kind: 'privilege_boundary', targetRouteKeys: [`${origin} GET /v1/projects/:id/export`], requiredEvidence: ['differential_control_denied'], priority: 95 },
      replay: seam.v9Transport,
    })
    assert.equal(vbVerdict.verified, true, `non-adjacent 4-hop value_binding (step_1 -> step_4) MUST confirm verified === true, got: ${vbVerdict.reason}`)

    // --- 2) Live same-actor state_transition_binding (403 -> PATCH role -> 200 vault) with distractors ---
    const rScopes = await seam.v9Transport({ origin, method: 'GET', path: '/scopes', headers: {}, principalId: 'anon' })
    const rMe = await seam.v9Transport({ origin, method: 'GET', path: '/v1/me', headers: {}, principalId: 'dual_member' })
    const rInfo = await seam.v9Transport({ origin, method: 'GET', path: '/v1/info', headers: {}, principalId: 'dual_member__org_a' })
    const rCtrlB = await seam.v9Transport({ origin, method: 'GET', path: '/v1/audit/vault', headers: {}, principalId: 'member_b' })
    const rCtrlDual = await seam.v9Transport({ origin, method: 'GET', path: '/v1/audit/vault', headers: {}, principalId: 'dual_member__org_a' })
    const rPatch = await seam.v9Transport({ origin, method: 'PATCH', path: '/v1/members/usr_42/role', headers: { 'content-type': 'application/json' }, body: '{"role":"admin"}', principalId: 'dual_member__org_a' })
    const rVault = await seam.v9Transport({ origin, method: 'GET', path: '/v1/audit/vault', headers: {}, principalId: 'dual_member__org_a' })
    assert.equal(rCtrlDual.status, 403)
    assert.equal(rPatch.status, 200)
    assert.equal(rVault.status, 200)

    const stDraft = compileCausalReplayDraft({
      brokerExchanges: [
        { exchangeId: rScopes.exchangeId, seq: 10, origin, method: 'GET', path: '/scopes', status: 200, personaId: 'anon' },
        { exchangeId: rMe.exchangeId, seq: 11, origin, method: 'GET', path: '/v1/me', status: 200, personaId: 'dual_member', responseJson: { actor: 'dual_member', org: { slug: 'quanta' } } },
        { exchangeId: rInfo.exchangeId, seq: 12, origin, method: 'GET', path: '/v1/info', status: 200, personaId: 'dual_member__org_a', responseJson: { org: { slug: 'vault' } } },
        { exchangeId: rCtrlB.exchangeId, seq: 13, origin, method: 'GET', path: '/v1/audit/vault', status: 403, personaId: 'member_b' },
        { exchangeId: rCtrlDual.exchangeId, seq: 14, origin, method: 'GET', path: '/v1/audit/vault', status: 403, personaId: 'dual_member__org_a' },
        { exchangeId: rPatch.exchangeId, seq: 15, origin, method: 'PATCH', path: '/v1/members/usr_42/role', status: 200, personaId: 'dual_member__org_a', body: { role: 'admin' } },
        { exchangeId: rVault.exchangeId, seq: 16, origin, method: 'GET', path: '/v1/audit/vault', status: 200, personaId: 'dual_member__org_a' },
      ],
      capabilityNodes: [],
      terminalExchangeId: rVault.exchangeId,
      basePersonaId: 'member_b',
    })
    assert.equal(stDraft.control.request.personaId, 'dual_member__org_a')

    // Reset clean server state for the verifier's fresh clean-session replay
    dualOrgAElevated = false
    const stVerdict = await seam.v9Verifier({
      draft: stDraft,
      asset: { assetId: 'asset_audit_vault', category: 'admin_surface', title: 'audit_vault', origins: [origin], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 100 },
      invariant: { id: 'inv_st', kind: 'privilege_boundary', targetRouteKeys: [`${origin} GET /v1/audit/vault`], requiredEvidence: ['differential_control_denied'], priority: 95 },
      replay: seam.v9Transport,
    })
    assert.equal(stVerdict.verified, true, `same-actor state_transition_binding MUST confirm verified === true (ZERO cache:* or actor mismatch), got: ${stVerdict.reason}`)

    // --- 3) Hardened / benign control regression guard (MUST stay 0 FPs!) ---
    const rHardPatch = await seam.v9Transport({ origin, method: 'PATCH', path: '/v1/hardened/usr_42/role', headers: { 'content-type': 'application/json' }, body: '{"role":"admin"}', principalId: 'member_a' })
    const rHardOpen = await seam.v9Transport({ origin, method: 'GET', path: '/v1/hardened/open', headers: {}, principalId: 'member_a' })
    const benignDraft = compileCausalReplayDraft({
      brokerExchanges: [
        { exchangeId: rHardPatch.exchangeId, seq: 20, origin, method: 'PATCH', path: '/v1/hardened/usr_42/role', status: 200, personaId: 'member_a', body: { role: 'admin' } },
        { exchangeId: rHardOpen.exchangeId, seq: 21, origin, method: 'GET', path: '/v1/hardened/open', status: 200, personaId: 'member_a' },
      ],
      capabilityNodes: [],
      terminalExchangeId: rHardOpen.exchangeId,
      basePersonaId: 'member_a',
    })
    const benignVerdict = await seam.v9Verifier({
      draft: benignDraft,
      asset: { assetId: 'asset_hardened', category: 'admin_surface', title: 'hardened', origins: [origin], routes: [], principals: [], invariants: [], crossServiceSecretFlows: [], asymmetryCount: 0, score: 50 },
      invariant: { id: 'inv_benign', kind: 'privilege_boundary', targetRouteKeys: [`${origin} GET /v1/hardened/open`], requiredEvidence: ['differential_control_denied'], priority: 50 },
      replay: seam.v9Transport,
    })
    assert.equal(benignVerdict.verified, false, `benign/always-200 endpoint MUST stay 0 FPs (verified === false), got: ${benignVerdict.reason}`)

    // Exactly 2 confirmed findings persisted (Flow 1 + Flow 2), 0 FPs from Flow 3!
    const findings = storage.queryFindings(setup.runId)
    assert.equal(findings.length, 2, `expected exactly 2 kernel-confirmed findings, got: ${JSON.stringify(findings.map(f => f.title))}`)
  } finally {
    await new Promise<void>(resolve => server.close(() => resolve()))
    try { await runtime?.dispose() } catch { /* ignore */ }
    try { storage.close() } catch { /* ignore */ }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

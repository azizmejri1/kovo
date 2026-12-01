/**
 * V9-B2 Zero-LLM End-to-End Flight-Sim Suite — proves live Option 7 wiring through REAL
 * `Execution` + REAL SQLite `Store` + `createMockResponsesServer` + `RequestBroker` + REAL
 * confirmation kernel against live loopback `paygrid` and `fortress-clean`:
 *
 *   1. `KOVO_V9_ENGINE=1` + `deterministicOnly: true` (`--no-llm`): skips Option 7 cleanly.
 *   2. `KOVO_V9_ENGINE=1` on live `paygrid`: NEVER emits `v9.option7.deferred`, executes
 *      Option 7 through real `v9TurnDriver` + `v9Transport` + `v9Verifier` (plus white-box
 *      `v9RepoDir`), confirms >=1 finding through Kovo's real confirmation kernel, persists it
 *      in SQLite `Store` (`queryFindings` + `runDetail` + `listReplaySpecs`), emits
 *      `v9.option7.completed`, and transitions the run cleanly to terminal status `'complete'`.
 *   3. `KOVO_V9_ENGINE=1` on live `fortress-clean`: runs end-to-end, emits `v9.option7.completed`,
 *      transitions cleanly to `'complete'`, and persists EXACTLY `0` confirmed findings.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { startPaygrid } from '../benchmarks/multihop-saas/apps/paygrid/index.ts'
import { startFortressClean } from '../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { Execution } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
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

test('1: KOVO_V9_ENGINE=1 with deterministicOnly: true (--no-llm) skips Option 7 cleanly', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-det-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_V9_ENGINE: '1',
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

test('2: KOVO_V9_ENGINE=1 on live paygrid runs Option 7 through real adapters, confirms via kernel, persists to Store, and completes cleanly', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-paygrid-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_V9_ENGINE: '1',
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
    let chainTriggered = false
    let authXRaySeen = false
    let lastVerifyOutcome: Record<string, unknown> | null = null

    mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        if (ctx.systemPrompt.includes('Auth X-Ray')) authXRaySeen = true
        const isPrimaryAsset = !chainTriggered || ctx.systemPrompt.includes('asset_financial_ledger') || ctx.systemPrompt.includes('asset_identity_access')
        if (!isPrimaryAsset) {
          return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'secondary asset settled' } }] }
        }
        chainTriggered = true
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
    assert.equal(completedEv.detail?.terminationReason, 'completed')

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
    assert.equal(events.filter(e => e.kind.startsWith('threat_model.')).length, 0, 'MUST NOT fall through to v8 threat_model')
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

test('3: KOVO_V9_ENGINE=1 on live fortress-clean runs end-to-end and persists EXACTLY 0 confirmed findings', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-fortress-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_V9_ENGINE: '1',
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

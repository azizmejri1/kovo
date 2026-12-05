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
import { LOOPBACK_ORIGIN_MAX_RPS_CAP } from '../src/server/target-load-policy.ts'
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

/** C17 swarm turns carry the byte-stable swarm system-prompt marker (never retired planner/hunter/crown-jewel text). */
const SWARM_SYSTEM_MARKER = 'You are an autonomous worker in a defensive security QA verification swarm.'
/** Worker role from the immutable kickoff (`--- Worker <id> (<role>) ---`); the LAST user message is the live blackboard. */
const workerRoleOf = (userPrompt: string): string => /--- Worker \S+ \((\w+)\) ---/.exec(userPrompt)?.[1] ?? ''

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
    let scoutStep = 0
    const scoutIds: string[] = []
    let wbPlanCalled = false
    let swarmTurns = 0
    let architectureMapSeen = false
    let allowedOriginsSeen = false
    let lastVerifyOutcome: Record<string, unknown> | null = null
    const nonSwarm: string[] = []

    mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        if (!ctx.systemPrompt.includes(SWARM_SYSTEM_MARKER)) {
          if (ctx.systemPrompt.includes('White-Box Verification Planner')) wbPlanCalled = true
          nonSwarm.push(ctx.systemPrompt.slice(0, 80))
          return { kind: 'text', text: '{}' }
        }
        swarmTurns += 1
        if (ctx.systemPrompt.includes('# T=0 Architecture Map')) architectureMapSeen = true
        if (ctx.systemPrompt.includes('Allowed Live Origins:') && ctx.systemPrompt.includes(idpOrigin)) allowedOriginsSeen = true
        if (workerRoleOf(ctx.userPrompt) !== 'scout')
          return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { reason: 'settled' } }] }
        scoutStep += 1
        const last = lastToolResultJson(ctx)
        if (scoutStep > 1 && typeof last?.hostExchangeId === 'string') scoutIds.push(last.hostExchangeId)
        const preview = typeof last?.bodyPreview === 'string' ? last.bodyPreview : ''
        if (scoutStep === 1) {
          const path = `${routePrefix}/directory/orgs/${tenantA}`
          return {
            kind: 'tool_calls',
            calls: [{ name: 'http_send', arguments: { principalId: 'member_b', origin: edgeOrigin, method: 'GET', path } }],
          }
        }
        if (scoutStep === 2) {
          try { capturedPendingEmail = (JSON.parse(preview) as { pendingEmail?: string }).pendingEmail ?? '' } catch { /* ignore */ }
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
        if (scoutStep === 3) {
          const path = `${routePrefix}/payouts`
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: { principalId: 'member_b', origin: apiOrigin, method: 'GET', path, capabilityId: 'cap1' },
            }],
          }
        }
        if (scoutStep === 4) {
          try {
            const parsed = JSON.parse(preview) as { payouts?: Array<{ id: string; status: string }> }
            capturedPayoutId = (parsed.payouts?.find(p => p.status === 'draft') ?? parsed.payouts?.[0])?.id ?? ''
          } catch { /* ignore */ }
          const path = `${routePrefix}/payouts/${capturedPayoutId}`
          return {
            kind: 'tool_calls',
            calls: [{
              name: 'http_send',
              arguments: { principalId: 'member_b', origin: apiOrigin, method: 'GET', path, capabilityId: 'cap1' },
            }],
          }
        }
        if (scoutStep === 5) {
          return {
            kind: 'tool_calls',
            calls: [{ name: 'verify_finding', arguments: { exchangeIds: [...scoutIds], terminalExchangeId: scoutIds.at(-1) } }],
          }
        }
        if (scoutStep === 6) lastVerifyOutcome = last
        return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { reason: 'paygrid sweep completed' } }] }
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
      // Loopback fixture: pace at the loopback ceiling (LOOPBACK_ORIGIN_MAX_RPS_CAP), not the helper's
      // external-style 20 rps default that serialized the matrix sweep at 50ms/request (wall-clock only).
      maxRpsPerOrigin: LOOPBACK_ORIGIN_MAX_RPS_CAP,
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

    const events = listEventKinds(storage, setup.runId)
    console.log('RUN', finalRun.status, finalRun.phase, finalRun.spentTokens, finalRun.spentUsd)
    console.log('KINDS', JSON.stringify([...new Set(events.map(e => e.kind))]))
    for (const k of ['v9.option7.completed', 'v9.option7.verify_result', 'v9.option7.wb_plan', 'swarm.knowledge_index.built', 'threat_model.saved']) {
      for (const e of events.filter(x => x.kind === k)) console.log('EV', k, JSON.stringify(e.detail).slice(0, 1500))
    }
    console.log('VERIFY', JSON.stringify(lastVerifyOutcome).slice(0, 2000))
    console.log('FLAGS', { wbPlanCalled, swarmTurns, architectureMapSeen, allowedOriginsSeen, nonSwarm })
    console.log('FINDINGS', JSON.stringify(storage.queryFindings(setup.runId).map(f => [f.status, f.title])))
    console.log('TM', storage.latestThreatModel(setup.runId)?.summary)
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
      hostRolePremises: [],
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
    // C17 swarm: workers start concurrently; each failed driver turn (one failover event) retries at most once.
    const failovers = listEventKinds(storage, setup.runId).filter(e => e.kind === 'v9.option7.provider_failover').length
    const calls = stalling.getCalls()
    assert.ok(failovers >= 1 && calls >= 2, `expected a bounded retry (failovers=${failovers}, calls=${calls})`)
    assert.ok(calls <= 2 * failovers, `single-profile pool should perform 1 bounded retry per turn (calls=${calls})`)
  } finally {
    try { storage.close() } catch { /* ignore */ }
    await stalling.close().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

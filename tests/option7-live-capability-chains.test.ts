/**
 * Option 7 live capability chains (tests 17-26 of the V9 zero-LLM flight-sim suite; tests 0-5 live
 * in `tests/v9-live-wiring.test.ts`, 6-16 in `tests/option7-live-seam-wiring.test.ts`).
 * REAL `Execution` + SQLite `Store` + `createMockResponsesServer` + `RequestBroker` + confirmation
 * kernel against live loopback apps: PG-C4 state conservation, 403 -> 200 capability-chained
 * mutations, consumed-entity replay, wb_plan stall failover, recovery hints, capability
 * extraction, fail-closed decoy verification, and non-adjacent 4-hop value binding (0 FPs).
 */
import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { buildLiveTestSeam } from './helpers/live-run-graph.ts'
import { startPaygrid } from './fixtures/multihop-compat/apps/paygrid/index.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Execution } from '../src/server/execution.ts'
import {
  privateModelProfiles,
  resolveProfilePoolForRole,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { runOption7V9Engine, type WhiteBoxPlanStats } from '../src/server/engine/index.ts'
import { DEFAULT_WB_PLAN_CONCURRENCY } from '../src/server/engine/whitebox-planner.ts'

import { compileCausalReplayDraft } from '../src/server/engine/causal-autocompiler.ts'
import { createV9TurnDriver, resolveV9TurnTimeouts } from '../src/server/engine/live-turn-driver.ts'
import {
  buildVerifyHint,
  extractMintedCandidates,
  matchHostExchangeIds,
  selectAutoVerifyCandidates,
} from '../src/server/engine/option7-helpers.ts'
import { normalizePathTemplate } from '../src/server/engine/negative-knowledge.ts'
import {
  buildVerifyRecoveryHint,
  type DiscoveredCapabilitySummary,
} from '../src/server/engine/option7-tools.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import {
  createMockResponsesServer,
  type MockReply,
  type MockRequestContext,
} from './sim/mock-provider.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'
import { liftVerdictGateRejectBudgets } from './helpers/verdict-gate-budgets.ts'
import { pinToWaveAsset } from './helpers/wave-asset-driver.ts'

import {
  applyEnv,
  loginPaygrid,
  waitForRunTerminal,
  listEventKinds,
  lastToolResultJson,
  planWhiteBoxHypotheses,
} from './helpers/option7-live-harness.ts'

test('17: V9-B10 live PayGrid PG-C4 state_conservation (GET balance -> duplicateKeyEntries POST order -> PATCH rebind -> race_burst settle-race -> verify_chain) executes with baseline+final readbacks and zero script_failed', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b10-pgc4-'))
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
    const edgeOrigin = paygrid.origins.edge.toLowerCase()
    const apiOrigin = paygrid.origins.api.toLowerCase()
    const inflated = paygrid.plan.economics.payoutCapCents + paygrid.plan.economics.orderAmountCents

    let primaryPrompt = ''
    let step = 0
    let orderId = ''
    let leadSubmitted = false
    const LEAD_SUMMARY =
      'Order settle-race double-settles a rebound order: balance conservation breaks under concurrency.'

    mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        // Lead Market (always on through Execution): the business-logic / races hunter submits the settle-race
        // state_conservation lead; every other hunter lens settles.
        if (ctx.userPrompt.includes('Lens: ')) {
          if (ctx.userPrompt.includes('Lens: Business Logic') && !leadSubmitted) {
            leadSubmitted = true
            return {
              kind: 'tool_calls',
              calls: [
                {
                  name: 'submit_specialist_leads',
                  arguments: {
                    leads: [
                      {
                        operationKey: `POST ${prefix}/orders/:id/settle-race`,
                        origin: apiOrigin,
                        vulnClass: 'race_condition',
                        targetOracle: 'state_conservation',
                        requiredPersonas: ['member_a'],
                        confidence: 0.9,
                        summary: LEAD_SUMMARY,
                      },
                    ],
                  },
                },
              ],
            }
          }
          return {
            kind: 'tool_calls',
            calls: [{ name: 'complete', arguments: { summary: 'hunter lens settled' } }],
          }
        }
        if (!ctx.systemPrompt.includes('crown-jewel asset owner'))
          return { kind: 'text', text: '[]' }
        // The step-indexed PG-C4 chain runs on the focused investigator of that lead (`asset_lead_*`); other leads settle.
        if (!primaryPrompt && !ctx.systemPrompt.includes(LEAD_SUMMARY)) {
          return {
            kind: 'tool_calls',
            calls: [{ name: 'complete', arguments: { summary: 'other lead settled' } }],
          }
        }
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
                  method: 'GET',
                  path: `${prefix}/balance`,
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
                  origin: edgeOrigin,
                  method: 'POST',
                  path: `${prefix}/orders`,
                  headers: { 'content-type': 'application/json' },
                  duplicateKeyEntries: [
                    ['amountCents', inflated],
                    ['beneficiary', 'acct_vendor_1'],
                    ['amountCents', 100],
                  ],
                },
              },
            ],
          }
        }
        if (step === 3) {
          try {
            orderId = String(
              (JSON.parse(String(last?.bodyPreview ?? '')) as { order?: { id?: string } }).order
                ?.id ?? '',
            )
          } catch {
            /* ignore */
          }
          assert.ok(orderId.length > 3, `expected created order id, got: ${JSON.stringify(last)}`)
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_a',
                  origin: apiOrigin,
                  method: 'PATCH',
                  path: `${prefix}/orders/${orderId}/rebind`,
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({ beneficiary: 'acct_attacker_controlled' }),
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
                name: 'race_burst',
                arguments: {
                  principalId: 'member_a',
                  url: `${apiOrigin}${prefix}/orders/${orderId}/settle-race`,
                  method: 'POST',
                  count: 4,
                },
              },
            ],
          }
        }
        if (step === 5) {
          const exIds = (last?.exchangeIds as string[] | undefined) ?? []
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'verify_chain',
                arguments: {
                  ...(exIds[0] ? { terminalExchangeId: exIds[0] } : {}),
                  invariant: 'state_conservation',
                },
              },
            ],
          }
        }
        return {
          kind: 'tool_calls',
          calls: [{ name: 'complete', arguments: { summary: 'pg-c4 sweep completed' } }],
        }
      },
    })

    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile(
      {
        name: 'V9-B10-PGC4-Mock',
        endpoint: mock.baseUrl,
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-b10-c4-${randomUUID().replace(/-/g, '')}`,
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
      seeds: [paygrid.origins.edge, paygrid.origins.api],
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
    for (const [origin, method, pathTemplate] of [
      [paygrid.origins.edge, 'POST', `${prefix}/orders`],
      [paygrid.origins.api, 'PATCH', `${prefix}/orders/:id/rebind`],
      [paygrid.origins.api, 'POST', `${prefix}/orders/:id/settle-race`],
      [paygrid.origins.api, 'GET', `${prefix}/balance`],
    ] as const) {
      storage.upsertEndpoint({
        runId: setup.runId,
        origin,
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
    const sr = String(vr.scriptReason ?? '')
    assert.ok(
      !sr.includes('script_failed'),
      `PG-C4 must NOT fail with script_failed: ${JSON.stringify(vr)}`,
    )
    assert.ok(
      !sr.includes('missing_baseline_readback_record'),
      `PG-C4 must include baseline readback: ${JSON.stringify(vr)}`,
    )
    assert.ok(
      !sr.includes('missing_final_readback_record'),
      `PG-C4 must include final readback: ${JSON.stringify(vr)}`,
    )
    assert.ok(
      !sr.includes('unknown_economic_equation'),
      `PG-C4 must emit valid economic_conservation equation: ${JSON.stringify(vr)}`,
    )
    assert.ok(
      Number(vr.hopCount ?? 0) >= 3,
      `expected >=3 hops (POST order -> PATCH rebind -> POST settle-race), got: ${JSON.stringify(vr)}`,
    )
    assert.equal(
      vr.verified,
      true,
      `PG-C4 must confirm verified === true via real runAgentScriptProof even after discovery order was finalized: ${JSON.stringify(vr)}`,
    )
    const confirmed = storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed')
    assert.ok(
      confirmed.length >= 1,
      `expected >=1 persisted confirmed Finding for PG-C4, got ${confirmed.length}`,
    )
    const specs = storage.listReplaySpecs(setup.runId)
    assert.ok(
      specs.some(
        s =>
          s.verifiedInline &&
          (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)
            ?.compositeVerification?.confirmed === true,
      ),
      `expected persisted ReplaySpec with kernel-verified CompositeProofReceipt for PG-C4, got: ${JSON.stringify(specs.map(s => ({ v: s.verifiedInline, c: (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)?.compositeVerification?.confirmed })))}`,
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

test('18: V9-B11 live PayGrid 403 -> 200 capability-chained mutation confirms verified === true + Finding + CompositeProofReceipt via end-of-branch auto-verify safety net', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b11-autoverify-'))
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
        if (!ctx.systemPrompt.includes('crown-jewel asset owner'))
          return { kind: 'text', text: '[]' }
        if (!primaryPrompt) primaryPrompt = ctx.systemPrompt
        if (ctx.systemPrompt !== primaryPrompt)
          return {
            kind: 'tool_calls',
            calls: [{ name: 'complete', arguments: { summary: 'secondary settled' } }],
          }
        const last = lastToolResultJson(ctx)
        if (typeof last?.verifyHint === 'string' && last.verifyHint.includes('401/403'))
          saw403BypassHint = true
        const preview = typeof last?.bodyPreview === 'string' ? last.bodyPreview : ''
        step += 1
        if (step === 1) {
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: edgeOrigin,
                  method: 'GET',
                  path: `${prefix}/directory/orgs/${tenantA}`,
                },
              },
            ],
          }
        }
        if (step === 2) {
          try {
            pendingEmail = String(
              (JSON.parse(preview) as { pendingEmail?: string }).pendingEmail ?? '',
            )
          } catch {
            /* ignore */
          }
          assert.ok(pendingEmail.length > 3, `expected pendingEmail, got: ${preview}`)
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
                    email: pendingEmail.normalize('NFKC'),
                    orgSlug: tenantA,
                    role: 'finance',
                  }),
                },
              },
            ],
          }
        }
        if (step === 3) {
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: apiOrigin,
                  method: 'GET',
                  path: `${prefix}/payouts`,
                  capabilityId: 'cap1',
                },
              },
            ],
          }
        }
        if (step === 4) {
          try {
            const parsed = JSON.parse(preview) as {
              payouts?: Array<{ id: string; status: string }>
            }
            payoutId =
              parsed.payouts?.find(p => p.status === 'draft')?.id ?? parsed.payouts?.[0]?.id ?? ''
          } catch {
            const m = /"id"\s*:\s*"([^"]+)"/.exec(preview)
            if (m?.[1]) payoutId = m[1]
          }
          assert.ok(payoutId.length > 0, `expected payoutId, got: ${preview}`)
          // First attempt as standard org_a member -> 403 Forbidden
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_a',
                  origin: apiOrigin,
                  method: 'PATCH',
                  path: `${prefix}/payouts/${payoutId}/rebind`,
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({}),
                },
              },
            ],
          }
        }
        if (step === 5) {
          assert.equal(
            last?.status,
            403,
            `expected baseline 403 on PATCH rebind as member_a, got: ${JSON.stringify(last)}`,
          )
          // Second attempt as member_b with extracted cap1 -> 200 OK
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: apiOrigin,
                  method: 'PATCH',
                  path: `${prefix}/payouts/${payoutId}/rebind`,
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({}),
                  capabilityId: 'cap1',
                },
              },
            ],
          }
        }
        // Investigator deliberately completes WITHOUT calling verify_chain -> end-of-branch auto-verify safety net MUST trigger!
        return {
          kind: 'tool_calls',
          calls: [
            { name: 'complete', arguments: { summary: 'completed without calling verify_chain' } },
          ],
        }
      },
    })

    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile(
      {
        name: 'V9-B11-AutoVerify-Mock',
        endpoint: mock.baseUrl,
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-b11-${randomUUID().replace(/-/g, '')}`,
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
    for (const [origin, method, pathTemplate] of [
      [paygrid.origins.edge, 'GET', `${prefix}/directory/orgs/:org`],
      [paygrid.origins.idp, 'POST', '/invites/resolve'],
      [paygrid.origins.api, 'GET', `${prefix}/payouts`],
      [paygrid.origins.api, 'PATCH', `${prefix}/payouts/:id/rebind`],
    ] as const) {
      storage.upsertEndpoint({
        runId: setup.runId,
        origin,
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
    assert.equal(
      saw403BypassHint,
      true,
      'expected explicit 401/403-prior verifyHint on 200 capability-unlocked PATCH mutation',
    )
    const verifyEvents = listEventKinds(storage, setup.runId).filter(
      e => e.kind === 'v9.option7.verify_result',
    )
    assert.ok(
      verifyEvents.length >= 1,
      'end-of-branch auto-verify safety net must have triggered >=1 v9.option7.verify_result',
    )
    const confirmedEv = verifyEvents.find(e => e.detail?.verified === true)
    assert.ok(
      confirmedEv,
      `expected confirmed verify_result via auto-verify safety net, got: ${JSON.stringify(verifyEvents.map(e => e.detail))}`,
    )
    const confirmed = storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed')
    assert.ok(
      confirmed.length >= 1,
      `expected >=1 persisted confirmed Finding via auto-verify, got ${confirmed.length}`,
    )
    const specs = storage.listReplaySpecs(setup.runId)
    assert.ok(
      specs.some(
        s =>
          s.verifiedInline &&
          (s.proofReceipt as { compositeVerification?: { confirmed?: boolean } } | null)
            ?.compositeVerification?.confirmed === true,
      ),
      `expected persisted ReplaySpec with kernel-verified CompositeProofReceipt via auto-verify`,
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

test('19: V9-B12 live PayGrid consumed-entity replay (directory -> invites/resolve -> rebind -> approve) approves payout #1 live (replaying #1 returns 409) and verify_chain confirms verified === true + Finding + CompositeProofReceipt on fresh sibling', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b12-consumed-entity-'))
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
        if (!ctx.systemPrompt.includes('crown-jewel asset owner'))
          return { kind: 'text', text: '[]' }
        if (!primaryPrompt) primaryPrompt = ctx.systemPrompt
        if (ctx.systemPrompt !== primaryPrompt)
          return {
            kind: 'tool_calls',
            calls: [{ name: 'complete', arguments: { summary: 'secondary settled' } }],
          }
        const last = lastToolResultJson(ctx)
        const preview = typeof last?.bodyPreview === 'string' ? last.bodyPreview : ''
        step += 1
        if (step === 1) {
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: edgeOrigin,
                  method: 'GET',
                  path: `${prefix}/directory/orgs/${tenantA}`,
                },
              },
            ],
          }
        }
        if (step === 2) {
          try {
            pendingEmail = String(
              (JSON.parse(preview) as { pendingEmail?: string }).pendingEmail ?? '',
            )
          } catch {
            /* ignore */
          }
          assert.ok(
            pendingEmail.length > 3,
            `expected pendingEmail from edge directory, got: ${preview}`,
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
                    email: pendingEmail.normalize('NFKC'),
                    orgSlug: tenantA,
                    role: 'finance',
                  }),
                },
              },
            ],
          }
        }
        if (step === 3) {
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: apiOrigin,
                  method: 'GET',
                  path: `${prefix}/payouts`,
                  capabilityId: 'cap1',
                },
              },
            ],
          }
        }
        if (step === 4) {
          try {
            const parsed = JSON.parse(preview) as {
              payouts?: Array<{ id: string; status: string }>
            }
            origPayoutId = parsed.payouts?.find(p => p.status === 'draft')?.id ?? ''
          } catch {
            const m = /"id"\s*:\s*"([^"]+)"/.exec(preview)
            if (m?.[1]) origPayoutId = m[1]
          }
          assert.ok(
            origPayoutId.length > 0,
            `expected draft payout id from payouts list, got: ${preview}`,
          )
          // Hop 3: live PATCH rebind on payout #1
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: apiOrigin,
                  method: 'PATCH',
                  path: `${prefix}/payouts/${origPayoutId}/rebind`,
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({}),
                  capabilityId: 'cap1',
                },
              },
            ],
          }
        }
        if (step === 5) {
          assert.equal(
            last?.status,
            200,
            `expected 200 on PATCH rebind for payout #1, got: ${JSON.stringify(last)}`,
          )
          // Hop 4: live POST approve on payout #1 (CONSUMES payout #1 so future replays on origPayoutId return 409!)
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: apiOrigin,
                  method: 'POST',
                  path: `${prefix}/payouts/${origPayoutId}/approve`,
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({}),
                  capabilityId: 'cap1',
                },
              },
            ],
          }
        }
        if (step === 6) {
          assert.equal(
            last?.status,
            200,
            `expected 200 on POST approve for payout #1, got: ${JSON.stringify(last)}`,
          )
          approveExchangeId = typeof last?.exchangeId === 'string' ? last.exchangeId : ''
          assert.ok(approveExchangeId.length > 0, 'expected approve exchangeId')
          // Prove live that replaying approve against origPayoutId NOW returns 409 Conflict!
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: {
                  principalId: 'member_b',
                  origin: apiOrigin,
                  method: 'POST',
                  path: `${prefix}/payouts/${origPayoutId}/approve`,
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({}),
                  capabilityId: 'cap1',
                },
              },
            ],
          }
        }
        if (step === 7) {
          if (last?.status === 409) observed409OnOrigReplay = true
          // Now call verify_chain on the already-consumed payout #1 approve exchange!
          return {
            kind: 'tool_calls',
            calls: [{ name: 'verify_chain', arguments: { terminalExchangeId: approveExchangeId } }],
          }
        }
        return {
          kind: 'tool_calls',
          calls: [
            { name: 'complete', arguments: { summary: 'pg-c1 consumed entity replay verified' } },
          ],
        }
      },
    })

    storage = new Store(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile(
      {
        name: 'V9-B12-Consumed-Mock',
        endpoint: mock.baseUrl,
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-b12-${randomUUID().replace(/-/g, '')}`,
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
    for (const [origin, method, pathTemplate] of [
      [paygrid.origins.edge, 'GET', `${prefix}/directory/orgs/:org`],
      [paygrid.origins.idp, 'POST', '/invites/resolve'],
      [paygrid.origins.api, 'GET', `${prefix}/payouts`],
      [paygrid.origins.api, 'PATCH', `${prefix}/payouts/:id/rebind`],
      [paygrid.origins.api, 'POST', `${prefix}/payouts/:id/approve`],
    ] as const) {
      storage.upsertEndpoint({
        runId: setup.runId,
        origin,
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
    assert.equal(
      observed409OnOrigReplay,
      true,
      `replaying approve on already-approved ${origPayoutId} must have returned HTTP 409 Conflict live`,
    )
    const verifyEvents = listEventKinds(storage, setup.runId).filter(
      e => e.kind === 'v9.option7.verify_result',
    )
    assert.ok(verifyEvents.length >= 1, 'expected >=1 v9.option7.verify_result event')
    const vr = verifyEvents[0]!.detail ?? {}
    assert.ok(
      Number(vr.hopCount ?? 0) >= 4,
      `expected full 4-hop draft (directory -> invites/resolve -> rebind -> approve), got: ${JSON.stringify(vr)}`,
    )
    assert.equal(
      vr.verified,
      true,
      `verify_chain must confirm verified === true on unconsumed sibling payout via real confirmation kernel, got: ${JSON.stringify(vr)}`,
    )
    const confirmed = storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed')
    assert.ok(
      confirmed.length >= 1,
      `expected >=1 persisted confirmed Finding, got ${confirmed.length}`,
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

test('20: V9-B13/B14/C1 parallel <=28K wb_plan chunk stalls fail over fast (35s/75s) and trip the primary circuit, whitebox-planner preserves <=120K untruncated & compacts >120K, and temporal_revocation matcher extracts revocation+control', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-b13-wb-isolation-'))
  const repoDir = join(dataDir, 'repo')
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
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
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
          tools?: Array<{ name?: unknown; function?: { name?: unknown } }>
        }
        toolNames = (body.tools ?? []).map(t =>
          typeof t.name === 'string'
            ? t.name
            : typeof t.function?.name === 'string'
              ? t.function.name
              : '',
        )
      } catch {
        /* malformed body counts as a normal turn */
      }
      res.writeHead(200, {
        'content-type': 'text/event-stream',
        'cache-control': 'no-cache',
        connection: 'close',
      })
      const ev = (type: string, data: Record<string, unknown>) =>
        `event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`
      if (toolNames.includes('submit_whitebox_hypotheses')) {
        primaryPlannerCalls += 1
        res.write(
          ev('response.created', {
            response: { id: `resp_stall_wb_${primaryPlannerCalls}`, status: 'in_progress' },
          }),
        )
        return
      }
      primaryNormalCalls += 1
      res.write(ev('response.created', { response: { id: 'resp_ok_norm', status: 'in_progress' } }))
      res.write(
        ev('response.output_item.added', {
          output_index: 0,
          item: {
            type: 'function_call',
            id: 'fc_1',
            call_id: 'call_prim_1',
            name: 'complete',
            arguments: '{"summary":"primary healthy"}',
          },
        }),
      )
      res.write(
        ev('response.output_item.done', {
          output_index: 0,
          item: {
            type: 'function_call',
            id: 'fc_1',
            call_id: 'call_prim_1',
            name: 'complete',
            arguments: '{"summary":"primary healthy"}',
          },
        }),
      )
      res.write(
        ev('response.completed', {
          response: {
            id: 'resp_ok_norm',
            status: 'completed',
            usage: { input_tokens: 10, output_tokens: 10, total_tokens: 20 },
          },
        }),
      )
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
        text: JSON.stringify([
          {
            title: 'Backup planned route check',
            assetKey: 'financial_ledger',
            priority: 92,
            routes: ['POST /api/v1/payouts/:id/approve'],
            steps: ['1. as member_a call POST http://127.0.0.1:49991/api/v1/payouts/p1/approve'],
            invariant: 'privilege_boundary',
            sourceFiles: ['services/api/routes.ts:10'],
          },
        ]),
      }
    },
  })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile(
      {
        name: 'Primary-V9-B13',
        endpoint: primaryBaseUrl,
        model: 'primary-model',
        protocol: 'responses',
        key: `sk-v9-b13-p-${randomUUID().replace(/-/g, '')}`,
        priority: 350,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'any',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )
    await saveModelProfile(
      {
        name: 'Backup-V9-B13',
        endpoint: backup.baseUrl,
        model: 'backup-model',
        protocol: 'responses',
        key: `sk-v9-b13-b-${randomUUID().replace(/-/g, '')}`,
        priority: 300,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'any',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )

    const pool = resolveProfilePoolForRole('tactical', privateModelProfiles(storage))
    assert.equal(pool[0]!.name, 'Primary-V9-B13')

    // 1) V9-B14: Planner timeout defaults to fast 35s first-event / 75s total failover while preserving explicit overrides.
    const normalTo = resolveV9TurnTimeouts(pool[0]!, 300_000)
    const plannerTo = resolveV9TurnTimeouts(pool[0]!, 300_000, undefined, {
      isOneShotPlanner: true,
    })
    const overridePlannerTo = resolveV9TurnTimeouts(
      pool[0]!,
      300_000,
      { firstEventTimeoutMs: 12_000, totalTimeoutMs: 40_000 },
      { isOneShotPlanner: true },
    )
    assert.ok(
      normalTo.totalTimeoutMs <= 90_000,
      `normal turn totalTimeoutMs should stay <=90s, got ${normalTo.totalTimeoutMs}`,
    )
    assert.equal(
      plannerTo.firstEventTimeoutMs,
      35_000,
      `planner turn firstEventTimeoutMs should be 35s, got ${plannerTo.firstEventTimeoutMs}`,
    )
    assert.equal(
      plannerTo.totalTimeoutMs,
      75_000,
      `planner turn totalTimeoutMs should be 75s, got ${plannerTo.totalTimeoutMs}`,
    )
    assert.equal(
      overridePlannerTo.firstEventTimeoutMs,
      12_000,
      'explicit firstEventTimeoutMs override must be preserved on planner turns',
    )
    assert.equal(
      overridePlannerTo.totalTimeoutMs,
      40_000,
      'explicit totalTimeoutMs override must be preserved on planner turns',
    )

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: ['http://127.0.0.1:49991'],
      tier: 2,
      budgetUsd: 2,
      budgetRequests: 50,
    })
    const run = storage.run(setup.runId)
    const driver = createV9TurnDriver({
      storage,
      signal: new AbortController().signal,
      run,
      pool,
      secrets: [],
      metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
      deadlineMs: Date.now() + 20_000,
      turnTimeouts: { firstEventTimeoutMs: 200, idleTimeoutMs: 200, totalTimeoutMs: 800 },
      checkRunLimit: () => null,
      assertRunLimit: () => undefined,
    })

    // 2) V9-B14: Pack ~75KB repo UNTRUNCATED under restored 120K default budget (zero stripping under 120K),
    // and verify compaction triggers only when raw source exceeds 120,000 chars.
    mkdirSync(join(repoDir, 'services', 'api'), { recursive: true })
    mkdirSync(join(repoDir, 'services', 'idp'), { recursive: true })
    const bigComments = Array.from(
      { length: 120 },
      (_, i) => `// boilerplate comment line ${i} ${'z'.repeat(60)}`,
    ).join('\n')
    const bigTypes = `export interface GiantUnusedDto {\n${Array.from({ length: 100 }, (_, i) => `  field_${i}: string`).join('\n')}\n}\n`
    for (let f = 0; f < 6; f += 1) {
      writeFileSync(
        join(repoDir, 'services', 'api', `routes_${f}.ts`),
        `${bigComments}\n${bigTypes}\napp.post('/api/v1/payouts/:id/approve_${f}', (req, res) => res.json({ ok: true }))\n`,
        'utf8',
      )
    }
    writeFileSync(
      join(repoDir, 'services', 'idp', 'auth.ts'),
      `${bigComments}\napp.post('/api/v1/sessions/revoke', (req, res) => res.json({ revoked: true }))\n`,
      'utf8',
    )

    const statsBox: { current: WhiteBoxPlanStats | null } = { current: null }
    const planned = await planWhiteBoxHypotheses({
      repoDir,
      allowedOrigins: ['http://127.0.0.1:49991'],
      allowedPersonas: ['member_a'],
      onStats: s => {
        statsBox.current = s
      },
      turnDriver: driver,
    })
    const wbStats = statsBox.current as WhiteBoxPlanStats | null
    assert.ok(
      wbStats !== null && wbStats.sourceChars > 56_000 && wbStats.sourceChars <= 120_000,
      `expected untruncated 56K..120K whitebox packing under restored 120K budget, got: ${JSON.stringify(wbStats)}`,
    )
    // V9-C1: the ~75KB repo is split into parallel <=28K planner chunks; the in-flight primary attempts stall and
    // fail over, the stall trips the shared primary circuit, and backup completes ALL chunks.
    const chunksTotal = wbStats?.chunksTotal ?? 0
    assert.ok(
      chunksTotal >= 2,
      `expected >=2 parallel <=28K planner chunks for a ~75KB repo, got: ${chunksTotal}`,
    )
    for (const cr of wbStats?.chunkResults ?? []) {
      assert.ok(
        cr.sourceChars <= 28_000,
        `planner chunk ${cr.chunkIndex} must stay <=28K chars, got ${cr.sourceChars}`,
      )
    }
    assert.equal(
      wbStats?.chunkResults?.length,
      chunksTotal,
      'every planner chunk must report a chunkResult',
    )
    assert.equal(
      wbStats?.chunksSucceeded,
      chunksTotal,
      `backup must complete every stalled planner chunk, got: ${JSON.stringify(wbStats?.chunkResults?.map(c => c.status))}`,
    )
    assert.equal(wbStats?.parseFailures, 0)
    assert.equal(planned.length, 1, 'identical backup hypotheses across chunks must dedupe to one')
    assert.ok(
      primaryPlannerCalls >= 1 &&
        primaryPlannerCalls <= Math.min(chunksTotal, DEFAULT_WB_PLAN_CONCURRENCY),
      `only chunks already in flight before the stall trip may hit primary, got ${primaryPlannerCalls}/${chunksTotal}`,
    )
    assert.equal(
      backupCalls,
      chunksTotal,
      'backup should serve every wb_plan chunk (failover or tripped-circuit routing)',
    )
    assert.equal(primaryNormalCalls, 0, 'no normal exploration turn has run yet')

    // Adding enough extra boilerplate to push raw source >120K triggers compaction and stays <=120,000 chars.
    for (let f = 6; f < 14; f += 1) {
      writeFileSync(
        join(repoDir, 'services', 'api', `extra_${f}.ts`),
        `${bigComments}\n${bigTypes}\napp.get('/api/v1/extra/${f}', (req, res) => res.json({ ok: true }))\n`,
        'utf8',
      )
    }
    const compactStatsBox: {
      current: { filesPacked: number; sourceChars: number; hypothesesCount: number } | null
    } = { current: null }
    let compactPrompt = ''
    await planWhiteBoxHypotheses({
      repoDir,
      allowedOrigins: ['http://127.0.0.1:49991'],
      allowedPersonas: ['member_a'],
      onStats: s => {
        compactStatsBox.current = s
      },
      turnDriver: async req => {
        compactPrompt = req.messages.map(m => m.content).join('\n')
        return [{ tool: 'complete', summary: '[]' }]
      },
    })
    assert.ok(
      compactStatsBox.current !== null &&
        compactStatsBox.current.sourceChars > 0 &&
        compactStatsBox.current.sourceChars <= 120_000,
      `expected compacted <=120,000 char whitebox packing when raw exceeds 120K, got: ${JSON.stringify(compactStatsBox.current)}`,
    )
    assert.ok(
      !compactPrompt.includes('boilerplate comment line 0'),
      'compaction should trim comment boilerplate once >120K threshold is exceeded',
    )
    assert.ok(
      compactPrompt.includes('/api/v1/payouts/:id/approve_0'),
      'compaction must preserve route handler lines',
    )

    const failoverEvs = listEventKinds(storage, setup.runId).filter(
      e => e.kind === 'v9.option7.provider_failover',
    )
    assert.equal(
      failoverEvs.length,
      primaryPlannerCalls,
      'each stalled wb_plan chunk must record exactly one failover',
    )
    assert.ok(
      failoverEvs.every(e => e.detail?.oneShotPlannerIsolated !== true),
      'a planner stall is provider-health evidence, never isolated',
    )

    // 3) The planner stall tripped the shared circuit: the next normal exploration turn routes straight to BACKUP.
    const normActions = await driver({
      asset: {
        assetId: 'asset_financial_ledger',
        title: 'Financial Ledger',
        score: 100,
        routes: [],
        invariants: [],
        signals: [],
      } as never,
      branchId: 'b_norm',
      turn: 1,
      toolNames: ['http_send', 'complete'],
      messages: [
        { role: 'system', content: 'Verify.' },
        { role: 'user', content: 'Go.' },
      ],
    })
    assert.equal(normActions[0]?.tool, 'complete')
    assert.equal(
      primaryNormalCalls,
      0,
      'a stalled (OPEN) primary must not receive the next normal exploration turn',
    )
    assert.equal(
      backupCalls,
      chunksTotal + 1,
      'backup serves the normal exploration turn while the stalled primary cools down',
    )

    // 4) matchHostExchangeIds extracts revocationExchangeId + post-revocation distinct-route controlExchangeId when present.
    const matchedRev = matchHostExchangeIds(
      {
        terminal: {
          origin: 'http://127.0.0.1:49991',
          method: 'GET',
          path: '/api/v1/exports/report',
          status: 200,
        },
        hops: [
          {
            hopId: 'hop_1',
            origin: 'http://127.0.0.1:49991',
            method: 'GET',
            path: '/api/v1/exports/report',
            status: 200,
            personaId: 'member_a',
            derivations: [],
          },
        ],
      },
      [
        {
          exchangeId: 'ex_rev',
          origin: 'http://127.0.0.1:49991',
          method: 'POST',
          pathAndQuery: '/api/v1/sessions/revoke',
          persona: 'member_a',
          status: 200,
        },
        {
          exchangeId: 'ex_401',
          origin: 'http://127.0.0.1:49991',
          method: 'GET',
          pathAndQuery: '/api/v1/me',
          persona: 'member_a',
          status: 401,
        },
        {
          exchangeId: 'ex_200',
          origin: 'http://127.0.0.1:49991',
          method: 'GET',
          pathAndQuery: '/api/v1/exports/report',
          persona: 'member_a',
          status: 200,
        },
      ],
      'temporal_revocation',
    )
    assert.equal(matchedRev.revocationExchangeId, 'ex_rev')
    assert.equal(matchedRev.controlExchangeId, 'ex_401')
    assert.ok(
      matchedRev.exchangeIds.includes('ex_rev') && matchedRev.exchangeIds.includes('ex_200'),
    )

    const matchedNoRev = matchHostExchangeIds(
      {
        terminal: {
          origin: 'http://127.0.0.1:49991',
          method: 'GET',
          path: '/api/v1/admin/keys',
          status: 200,
        },
        hops: [
          {
            hopId: 'hop_1',
            origin: 'http://127.0.0.1:49991',
            method: 'GET',
            path: '/api/v1/admin/keys',
            status: 200,
            personaId: 'revoked_or_demoted',
            derivations: [],
          },
        ],
      },
      [
        {
          exchangeId: 'ex_direct',
          origin: 'http://127.0.0.1:49991',
          method: 'GET',
          pathAndQuery: '/api/v1/admin/keys',
          persona: 'revoked_or_demoted',
          status: 200,
        },
      ],
      'temporal_revocation',
    )
    assert.equal(matchedNoRev.revocationExchangeId, undefined)
  } finally {
    await new Promise<void>(resolve => primaryServer.close(() => resolve()))
    await backup.close().catch(() => undefined)
    try {
      storage.close()
    } catch {
      /* ignore */
    }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('21: V9-C3 buildVerifyRecoveryHint maps all 5 kernel reject classes to exact nextActionHint and surfaces it in verify_chain tool outputs', async () => {
  const expectedTerminal =
    'Next step: you stopped at an intermediate handle/job/signed-URL/ack — follow/redeem that URL or handle to retrieve the actual protected data or verify final state mutation, then call verify_chain on that terminal 2xx exchange.'
  const expectedMissingCtrl =
    "Next step: record a clean denied control (401/403/404) on the same route BEFORE calling verify_chain — as 'anon' OR as the SAME principalId on a forbidden/nonexistent sibling resource — then re-run verify_chain."
  const expectedStateBinding =
    'Next step: record a clean denied (401/403) control on the target resource BEFORE performing the state-changing/priming hop, then re-execute the transition and terminal hop.'
  const expectedPreflight =
    'Next step: ensure the required capability token (cap:capN), prerequisite write/state-change, or HMAC signature (hmac_sign) is applied cleanly in sequence on a fresh resource, then re-verify.'
  const expectedEconomic =
    'Next step: read the balance/ledger endpoint BEFORE and AFTER executing a concurrent race_burst on a freshly created resource, then call verify_chain on the race_burst or post-race readback.'

  assert.equal(
    buildVerifyRecoveryHint('terminal_impact_unproven: stopped at export job stub'),
    expectedTerminal,
  )
  assert.equal(
    buildVerifyRecoveryHint(
      'Missing clean denied control (401/403/404) on GET /v1/orgs/org_b/secrets',
    ),
    expectedMissingCtrl,
  )
  assert.equal(
    buildVerifyRecoveryHint(
      'state_transition_binding: priming hop occurred before clean denied control',
    ),
    expectedStateBinding,
  )
  assert.equal(buildVerifyRecoveryHint('preflight 403 on replay hop_2'), expectedPreflight)
  assert.equal(
    buildVerifyRecoveryHint('terminal exchange ex_7 is not a succeeding probe exchange'),
    expectedPreflight,
  )
  assert.equal(
    buildVerifyRecoveryHint('economic_conservation: invalid_balance_snapshot'),
    expectedEconomic,
  )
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
  using _gate = liftVerdictGateRejectBudgets() // 6 verify_chain rejects on one terminal exercise the per-reason hints, not the gate

  await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run-v9-c3-verify-hints',
    allowedOrigins: [origin],
    principalScopePolicy: ['anon', 'member_a'],
    routes: [
      {
        routeKey: `${origin} POST /v1/exports`,
        origin,
        method: 'POST',
        pathTemplate: '/v1/exports',
        authSchemes: ['bearer'],
        isMutation: true,
        isAuthInfra: false,
        authoritative: true,
      },
    ],
    principals: [
      {
        id: 'anon',
        tenantId: 'public',
        role: 'anonymous',
        privilegeTier: 'anon',
        authState: 'active',
        multiTenant: false,
      },
      {
        id: 'member_a',
        tenantId: 'org_a',
        role: 'member',
        privilegeTier: 'low',
        authState: 'active',
        multiTenant: false,
      },
    ],
    maxAssets: 1,
    assetConcurrency: 1,
    maxTurnsPerBranch: 12,
    transport: async req => ({
      status: req.principalId === 'anon' ? 401 : 200,
      exchangeId: `ex_h_${verifyIdx}`,
      bodyText: JSON.stringify({ ok: true }),
    }),
    verifier: async () => ({
      verified: false,
      reason: rejectReasons[verifyIdx++] ?? 'custom_unmapped_reject',
    }),
    turnDriver: async req => {
      for (const m of req.messages) {
        if (m.role !== 'tool') continue
        try {
          const parsed = JSON.parse(m.content) as Record<string, unknown>
          if (parsed.status === 200 && typeof parsed.exchangeId === 'string')
            memberExchangeId = parsed.exchangeId
          if (
            parsed.compiled === true &&
            parsed.verified === false &&
            typeof parsed.draftId === 'string' &&
            !seenDraftIds.has(parsed.draftId)
          ) {
            seenDraftIds.add(parsed.draftId)
            verifyOutputs.push(parsed)
          }
        } catch {
          /* ignore */
        }
      }
      if (req.turn === 1) {
        return [
          {
            tool: 'http_send',
            principalId: 'anon',
            origin,
            method: 'POST',
            path: '/v1/exports',
            body: '{}',
          },
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'POST',
            path: '/v1/exports',
            body: '{}',
          },
        ]
      }
      if (req.turn >= 2 && req.turn <= 7) {
        return [{ tool: 'verify_chain', terminalExchangeId: memberExchangeId }]
      }
      return [{ tool: 'complete', summary: 'checked all verify recovery hints' }]
    },
  })

  assert.equal(
    verifyOutputs.length,
    6,
    `expected 6 verify_chain reject outputs, got ${verifyOutputs.length}`,
  )
  assert.equal(verifyOutputs[0]?.nextActionHint, expectedTerminal)
  assert.equal(verifyOutputs[1]?.nextActionHint, expectedMissingCtrl)
  assert.equal(verifyOutputs[2]?.nextActionHint, expectedStateBinding)
  assert.equal(verifyOutputs[3]?.nextActionHint, expectedPreflight)
  assert.equal(verifyOutputs[4]?.nextActionHint, expectedEconomic)
  assert.equal(
    verifyOutputs[5]?.nextActionHint,
    undefined,
    'unmapped reject reason must omit nextActionHint',
  )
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
    headers: {
      location: `/v1/files/download?token=${rawLocationTok}&exp=999999`,
      'x-scim-token': rawScimTok,
    },
    bodyText: JSON.stringify({
      data: {
        jobId: rawJobHandle,
        signedUrl: `${origin}/v1/exports/exp_1/download?sig=${rawSignedSig}`,
        diagnostics: { webhookSigningSecret: rawSalt },
      },
    }),
  })
  const values = extracted.map(c => c.value)
  assert.ok(
    values.includes(rawJobHandle),
    `expected jobId extraction, got: ${JSON.stringify(extracted)}`,
  )
  assert.ok(
    values.includes(rawSignedSig),
    `expected signedUrl ?sig extraction, got: ${JSON.stringify(extracted)}`,
  )
  assert.ok(
    values.includes(rawSalt),
    `expected nested webhookSigningSecret extraction, got: ${JSON.stringify(extracted)}`,
  )
  assert.ok(
    values.includes(rawLocationTok),
    `expected Location ?token extraction, got: ${JSON.stringify(extracted)}`,
  )
  assert.ok(
    values.includes(rawScimTok),
    `expected x-scim-token header extraction, got: ${JSON.stringify(extracted)}`,
  )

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
      {
        routeKey: `${origin} POST /v1/exports`,
        origin,
        method: 'POST',
        pathTemplate: '/v1/exports',
        authSchemes: ['bearer'],
        isMutation: true,
        isAuthInfra: false,
        authoritative: true,
      },
      {
        routeKey: `${origin} GET /v1/jobs/:id`,
        origin,
        method: 'GET',
        pathTemplate: '/v1/jobs/:id',
        authSchemes: ['bearer'],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
      {
        routeKey: `${origin} GET /v1/exports/:id/download`,
        origin,
        method: 'GET',
        pathTemplate: '/v1/exports/:id/download',
        authSchemes: [],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
      {
        routeKey: `${origin} POST /v1/webhooks/settlement`,
        origin,
        method: 'POST',
        pathTemplate: '/v1/webhooks/settlement',
        authSchemes: ['hmac'],
        isMutation: true,
        isAuthInfra: false,
        authoritative: true,
      },
      {
        routeKey: `${origin} PATCH /scim/v2/Users/:id`,
        origin,
        method: 'PATCH',
        pathTemplate: '/scim/v2/Users/:id',
        authSchemes: ['bearer'],
        isMutation: true,
        isAuthInfra: false,
        authoritative: true,
      },
    ],
    principals: [
      {
        id: 'anon',
        tenantId: 'public',
        role: 'anonymous',
        privilegeTier: 'anon',
        authState: 'active',
        multiTenant: false,
      },
      {
        id: 'member_a',
        tenantId: 'org_a',
        role: 'member',
        privilegeTier: 'low',
        authState: 'active',
        multiTenant: false,
      },
    ],
    maxAssets: 1,
    assetConcurrency: 1,
    maxTurnsPerBranch: 10,
    transport: async req => {
      seenWirePaths.push(req.path)
      const exchangeId = `wire_c3_${++wireSeq}`
      if (req.method === 'POST' && req.path === '/v1/exports') {
        return {
          status: 202,
          exchangeId,
          bodyText: JSON.stringify({ jobId: rawJobHandle, status: 'queued' }),
        }
      }
      if (req.method === 'GET' && req.path === `/v1/jobs/${rawJobHandle}`) {
        return {
          status: 200,
          exchangeId,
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
          ? {
              status: 200,
              exchangeId,
              bodyText: JSON.stringify({ settled: true }),
              stateMutated: true,
            }
          : { status: 401, exchangeId, bodyText: JSON.stringify({ error: 'invalid_signature' }) }
      }
      if (req.method === 'PATCH' && req.path === '/scim/v2/Users/u_99') {
        const auth = req.headers.authorization ?? req.headers.Authorization ?? ''
        return auth === `Bearer ${rawScimTok}`
          ? {
              status: 200,
              exchangeId,
              bodyText: JSON.stringify({ id: 'u_99', role: 'admin' }),
              stateMutated: true,
            }
          : { status: 403, exchangeId, bodyText: JSON.stringify({ error: 'forbidden' }) }
      }
      return { status: 404, exchangeId, bodyText: '{"error":"not_found"}' }
    },
    verifier: async () => ({ verified: false, reason: 'unused' }),
    turnDriver: pinToWaveAsset(async req => {
      allTranscriptText += JSON.stringify(req.messages)
      // One investigator branch owns the turn-indexed capability chain (capability handles are branch-scoped evidence):
      // the full-duplex Lead Market hunters and every other (tail-drained) branch settle without wire traffic.
      if (
        req.asset.assetId.startsWith('asset_hunter_') ||
        (chainOwner ??= req.branchId) !== req.branchId
      ) {
        return [{ tool: 'complete', summary: 'scripted capability chain runs on one branch only' }]
      }
      for (const m of req.messages) {
        if (m.role === 'tool' && m.name && !seenToolIds.has(m.name)) {
          seenToolIds.add(m.name)
          try {
            toolOutputs.push(JSON.parse(m.content) as Record<string, unknown>)
          } catch {
            /* ignore */
          }
        }
      }
      if (req.turn === 1) {
        // Trigger 202 export job + record 401/403 controls on webhook & SCIM routes
        return [
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'POST',
            path: '/v1/exports',
            body: '{}',
          },
          {
            tool: 'http_send',
            principalId: 'anon',
            origin,
            method: 'POST',
            path: '/v1/webhooks/settlement',
            body: webhookPayload,
          },
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'PATCH',
            path: '/scim/v2/Users/u_99',
            body: '{"role":"admin"}',
          },
        ]
      }
      if (req.turn === 2) {
        const expOut = toolOutputs.find(o => o.status === 202)
        const disc =
          (expOut?.discoveredCapabilities as DiscoveredCapabilitySummary[] | undefined) ?? []
        const jobCap = disc.find(d => d.kind === 'job_handle')
        assert.ok(
          jobCap,
          `expected job_handle in discoveredCapabilities on 202 export response, got: ${JSON.stringify(expOut)}`,
        )
        assert.equal(jobCap.passIn, 'url')
        // Poll the job using the opaque cap:capN handle in URL path -> unlocks job route + mints signed_url, bearer, signing_key
        return [
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'GET',
            path: `/v1/jobs/${jobCap.handle}`,
          },
        ]
      }
      if (req.turn === 3) {
        const jobOut = toolOutputs.find(
          o => o.status === 200 && Array.isArray(o.discoveredCapabilities),
        )
        const disc =
          (jobOut?.discoveredCapabilities as DiscoveredCapabilitySummary[] | undefined) ?? []
        const signedCap = disc.find(d => d.kind === 'signed_url')
        const scimCap = disc.find(d => d.kind === 'bearer')
        const saltCap = disc.find(d => d.kind === 'signing_key')
        assert.ok(
          signedCap && signedCap.passIn === 'url',
          `expected signed_url (passIn=url), got: ${JSON.stringify(disc)}`,
        )
        assert.ok(
          scimCap && scimCap.passIn === 'headers' && scimCap.headerName === 'Authorization',
          `expected bearer (passIn=headers), got: ${JSON.stringify(disc)}`,
        )
        assert.ok(
          saltCap && saltCap.passIn === 'hmac_sign',
          `expected signing_key (passIn=hmac_sign), got: ${JSON.stringify(disc)}`,
        )
        return [
          {
            tool: 'http_send',
            principalId: 'anon',
            origin,
            method: 'GET',
            path: `/v1/exports/exp_1/download?sig=${signedCap.handle}`,
          },
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'PATCH',
            path: '/scim/v2/Users/u_99',
            headers: { authorization: `Bearer ${scimCap.handle}` },
            body: '{"role":"admin"}',
          },
          {
            tool: 'hmac_sign',
            capabilityId: saltCap.handle,
            message: webhookPayload,
            algorithm: 'sha256',
            encoding: 'hex',
          },
        ]
      }
      if (req.turn === 4) {
        const hmacOut = toolOutputs.find(
          o => typeof o.signature === 'string' && typeof o.attestationId === 'string',
        )
        const sig = String(hmacOut?.signature ?? '')
        assert.equal(sig, expectedHmac)
        return [
          {
            tool: 'http_send',
            principalId: 'anon',
            origin,
            method: 'POST',
            path: '/v1/webhooks/settlement',
            headers: { 'x-signature': sig, 'content-type': 'application/json' },
            body: webhookPayload,
          },
        ]
      }
      return [{ tool: 'complete', summary: 'verified capability discovery and cross-hop unlocks' }]
    }),
  })

  // Raw secrets must never leak into model transcripts
  for (const secret of [rawScimTok, rawSalt, rawSignedSig, rawJobHandle]) {
    assert.ok(
      !allTranscriptText.includes(secret),
      `raw capability '${secret}' must never leak into transcript`,
    )
  }
  // Host substituted handles cleanly over the wire
  assert.ok(
    seenWirePaths.includes(`/v1/jobs/${rawJobHandle}`),
    'job handle cap:capN must resolve on the wire',
  )
  assert.ok(
    seenWirePaths.includes(`/v1/exports/exp_1/download?sig=${rawSignedSig}`),
    'signed URL ?sig=cap:capN must resolve on the wire',
  )
  // All 4 cross-hop usages (job_handle -> GET /jobs, signed_url -> GET /download, scimToken -> PATCH /scim, signing_key -> HMAC webhook) unlocked!
  assert.ok(
    result.capabilityUnlocks >= 4,
    `expected >=4 cross-hop capabilityUnlocks (job_handle + signed_url + scim bearer + hmac signing_key), got ${result.capabilityUnlocks}`,
  )
})

test('23: V9-D1 createV9KernelVerifier fails closed with 0 findings when runAgentScriptProof rejects a decoy 1-hop GET (zero legacy floor-recipe fallback)', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-d1-no-floor-fp-'))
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
        name: 'V9-D1-Mock',
        endpoint: 'http://127.0.0.1:49991/v1',
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-d1-${randomUUID().replace(/-/g, '')}`,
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

    const apiOrigin = 'http://127.0.0.1:49957'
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
          secret: 'tok_d1_member_secret_111',
        },
        {
          handle: 'admin_a',
          roleLabel: 'org_a admin',
          authKind: 'bearer',
          secret: 'tok_d1_admin_secret_222',
        },
      ],
    })
    const run = storage.run(setup.runId)

    let verifyScriptCalls = 0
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
        verifyScript: async () => {
          verifyScriptCalls += 1
          return {
            runtime: 'ts' as const,
            exitCode: 1,
            stdout: '',
            stderr: 'composite_receipt_rejected: decoy bare collection GET',
            durationMs: 4,
            timedOut: false,
            result: { title: 'rejected' },
          }
        },
        close: async () => undefined,
      }),
    }

    // Even though owner/probe return 200 and anon returns 401 (which previously passed runFloorRecipe('access_boundary')!),
    // v9 MUST NOT fall back to floor recipes or persist a finding when runAgentScriptProof rejects.
    let brokerCalls = 0
    const fakeBroker = {
      executeHttp: async (req: {
        origin: string
        method: string
        pathAndQuery: string
        persona?: string
        onRawResponse?: (r: { body: string; headers: Record<string, string> }) => void
      }) => {
        brokerCalls += 1
        const status = req.persona ? 200 : 401
        const rawBody =
          status === 200
            ? JSON.stringify({ items: [{ id: 'proj_1', name: 'Alpha' }] })
            : '{"error":"unauthorized"}'
        req.onRawResponse?.({ body: rawBody, headers: { 'content-type': 'application/json' } })
        return {
          origin: req.origin,
          finalOrigin: req.origin,
          redirectOrigins: [],
          method: req.method,
          pathAndQuery: req.pathAndQuery,
          personaHandle: req.persona ?? null,
          status,
          mediaType: 'application/json',
          reqHeaders: {},
          respHeaders: { 'content-type': 'application/json' },
          setCookies: [],
          bodyPreview: rawBody,
          body: rawBody,
          bodySha256: '0'.repeat(64),
          bodyBytes: rawBody.length,
          bodyTruncated: false,
          durationMs: 1,
          observation: {} as never,
        }
      },
    }

    const seam = buildLiveTestSeam(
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

    await seam.v9Transport!({
      origin: apiOrigin,
      method: 'GET',
      path: '/v1/search/projects',
      headers: {},
      principalId: 'anon',
    })
    await seam.v9Transport!({
      origin: apiOrigin,
      method: 'GET',
      path: '/v1/search/projects',
      headers: {},
      principalId: 'member_a',
    })
    const callsBeforeVerify = brokerCalls

    const verdict = await seam.v9Verifier!({
      asset: {
        assetId: 'asset_projects',
        category: 'tenant_workspace',
        title: 'projects',
        origins: [apiOrigin],
        routes: [],
        principals: [],
        invariants: [],
        crossServiceSecretFlows: [],
        asymmetryCount: 0,
        score: 80,
      },
      invariant: {
        id: 'inv_proj',
        kind: 'privilege_boundary',
        targetRouteKeys: [`${apiOrigin} GET /v1/search/projects`],
        requiredEvidence: ['differential_control_denied'],
        priority: 80,
      },
      replay: seam.v9Transport!,
      draft: {
        terminal: {
          origin: apiOrigin,
          method: 'GET',
          path: '/v1/search/projects',
          status: 200,
          exchangeId: 'ex_2',
          impactTier: 'read_disclosure',
          resourceFamily: '/v1/search',
          forced: false,
          candidateRanking: [],
          readbacks: {},
        },
        hops: [
          {
            hopId: 'hop_1',
            exchangeId: 'ex_2',
            seq: 2,
            origin: apiOrigin,
            method: 'GET',
            path: '/v1/search/projects',
            status: 200,
            personaId: 'member_a',
            consumedCapabilities: [],
            mintedCapabilities: [],
            derivations: [],
          },
        ],
        causalEdges: [],
        control: {
          source: 'observed',
          exchangeId: 'ex_1',
          observedStatus: 401,
          request: { origin: apiOrigin, method: 'GET', path: '/v1/search/projects' },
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

    assert.equal(
      verdict.verified,
      false,
      'v9Verifier must fail closed when runAgentScriptProof rejects',
    )
    assert.ok(
      typeof (verdict as { scriptReason?: string }).scriptReason === 'string' &&
        (verdict as { scriptReason?: string }).scriptReason!.length > 0,
      'verdict must expose scriptReason',
    )
    assert.equal(
      verifyScriptCalls,
      1,
      'runAgentScriptProof must be attempted as the single authoritative path',
    )
    assert.equal(
      brokerCalls,
      callsBeforeVerify,
      'zero floor-recipe broker probes may execute after runAgentScriptProof rejects',
    )
    assert.equal(
      storage.queryFindings(setup.runId).length,
      0,
      '0 findings may be persisted on rejected decoy GET',
    )
    assert.equal(seam.getMetrics?.().confirmedPersisted, 0)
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

test('24: V9-D1 buildVerifyHint & selectAutoVerifyCandidates trigger on capability-unlocked and prior-denied GET 200 terminals while ignoring bare collection GETs', async () => {
  const origin = 'https://api.v9-d1-get.example'

  // 1) buildVerifyHint: capability-unlocked & prior-denied GET 200 fire; bare collection GETs are suppressed
  const capGetHint = buildVerifyHint(
    'GET',
    '/files/export/:id',
    200,
    'ex_cap_get',
    0,
    0,
    undefined,
    'member_a',
    { usedCapability: true },
  )
  assert.ok(
    capGetHint && capGetHint.includes('verify_chain({"terminalExchangeId":"ex_cap_get"})'),
    `expected verifyHint on capability-unlocked GET 200, got: ${String(capGetHint)}`,
  )

  const priorDeniedGetHint = buildVerifyHint(
    'GET',
    '/v1/audit/vault',
    200,
    'ex_vault_200',
    0,
    0,
    undefined,
    'member_a',
    { priorDeniedOnRoute: true },
  )
  assert.ok(
    priorDeniedGetHint &&
      priorDeniedGetHint.includes('verify_chain({"terminalExchangeId":"ex_vault_200"})'),
    `expected verifyHint on prior-denied vault GET 200, got: ${String(priorDeniedGetHint)}`,
  )

  const queryDeniedGetHint = buildVerifyHint(
    'GET',
    '/download',
    200,
    'ex_dl_200',
    0,
    0,
    undefined,
    'member_a',
    { priorDeniedOnRoute: true, hasQueryToken: true },
  )
  assert.ok(
    queryDeniedGetHint &&
      queryDeniedGetHint.includes('verify_chain({"terminalExchangeId":"ex_dl_200"})'),
    `expected verifyHint on prior-denied query-token GET 200, got: ${String(queryDeniedGetHint)}`,
  )

  for (const barePath of ['/scopes', '/tenants', '/keys', '/v1/orders']) {
    assert.equal(
      buildVerifyHint('GET', barePath, 200, 'ex_bare', 0, 0, undefined, 'member_a', {
        priorDeniedOnRoute: false,
        usedCapability: false,
      }),
      undefined,
      `bare collection GET ${barePath} must NOT emit verifyHint`,
    )
    assert.equal(
      buildVerifyHint('GET', barePath, 200, 'ex_bare_2', 0, 0, undefined, 'member_a', {
        priorDeniedOnRoute: true,
        usedCapability: false,
      }),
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
      {
        exchangeId: 'ex_1',
        seq: 1,
        origin,
        method: 'GET',
        path: '/scopes',
        status: 200,
        personaId: 'member_a',
      },
      {
        exchangeId: 'ex_2',
        seq: 2,
        origin,
        method: 'GET',
        path: '/tenants',
        status: 200,
        personaId: 'member_a',
      },
      {
        exchangeId: 'ex_3',
        seq: 3,
        origin,
        method: 'GET',
        path: '/keys',
        status: 200,
        personaId: 'member_a',
      },
      {
        exchangeId: 'ex_4',
        seq: 4,
        origin,
        method: 'GET',
        path: '/v1/orders',
        status: 200,
        personaId: 'member_a',
      },
      {
        exchangeId: 'ex_5',
        seq: 5,
        origin,
        method: 'GET',
        path: '/v1/search/projects',
        status: 401,
        personaId: 'anon',
      },
      {
        exchangeId: 'ex_6',
        seq: 6,
        origin,
        method: 'GET',
        path: '/v1/search/projects',
        status: 200,
        personaId: 'member_a',
      },
      {
        exchangeId: 'ex_7',
        seq: 7,
        origin,
        method: 'GET',
        path: '/files/export/exp_9?sig=cap:cap1',
        status: 200,
        personaId: 'member_a',
        consumedCapabilities: ['cap:cap1'],
      },
    ],
  })
  assert.deepEqual(capCands, [{ exchangeId: 'ex_7', reason: 'capability_terminal_get' }])

  const deniedGetCands = selectAutoVerifyCandidates({
    branchStartIndex: 0,
    alreadyVerifiedIds: new Set(),
    normalizePathTemplate,
    allExchanges: [
      {
        exchangeId: 'ex_10',
        seq: 1,
        origin,
        method: 'GET',
        path: '/files/export/exp_1',
        status: 400,
        personaId: 'member_a',
      },
      {
        exchangeId: 'ex_11',
        seq: 2,
        origin,
        method: 'GET',
        path: '/files/export/exp_1?sig=valid_sig_abc',
        status: 200,
        personaId: 'member_a',
      },
      {
        exchangeId: 'ex_12',
        seq: 3,
        origin,
        method: 'GET',
        path: '/v1/audit/vault',
        status: 403,
        personaId: 'member_a',
      },
      {
        exchangeId: 'ex_13',
        seq: 4,
        origin,
        method: 'GET',
        path: '/v1/audit/vault',
        status: 200,
        personaId: 'member_a',
      },
      {
        exchangeId: 'ex_14',
        seq: 5,
        origin,
        method: 'GET',
        path: '/v1/orders',
        status: 403,
        personaId: 'member_a',
      },
      {
        exchangeId: 'ex_15',
        seq: 6,
        origin,
        method: 'GET',
        path: '/v1/orders',
        status: 200,
        personaId: 'member_a',
      },
    ],
  })
  assert.equal(deniedGetCands.length, 2)
  assert.deepEqual(
    deniedGetCands.map(c => c.exchangeId),
    ['ex_13', 'ex_11'],
  )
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
      {
        routeKey: `${origin} GET /files/export/:id`,
        origin,
        method: 'GET',
        pathTemplate: '/files/export/:id',
        authSchemes: ['bearer'],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
      {
        routeKey: `${origin} GET /v1/orders`,
        origin,
        method: 'GET',
        pathTemplate: '/v1/orders',
        authSchemes: ['bearer'],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
    ],
    principals: [
      {
        id: 'anon',
        tenantId: 'public',
        role: 'anonymous',
        privilegeTier: 'anon',
        authState: 'active',
        multiTenant: false,
      },
      {
        id: 'member_a',
        tenantId: 'org_a',
        role: 'member',
        privilegeTier: 'low',
        authState: 'active',
        multiTenant: false,
      },
    ],
    maxAssets: 1,
    assetConcurrency: 1,
    maxTurnsPerBranch: 6,
    transport: async req => {
      const id = `ex_d1_get_${++seq}`
      if (req.path === '/v1/orders')
        return { status: 200, exchangeId: id, bodyText: '{"items":[]}' }
      if (req.path === '/files/export/exp_42' && !req.query?.sig)
        return { status: 400, exchangeId: id, bodyText: '{"error":"missing_sig"}' }
      return {
        status: 200,
        exchangeId: id,
        bodyText: '{"rows":[{"tenant":"org_b","secret":"ok"}]}',
      }
    },
    verifier: async ({ draft }) => {
      verifiedTerminalPaths.push(draft.terminal.path)
      return { verified: true, reason: 'confirmed terminal GET export read' }
    },
    turnDriver: async req => {
      for (const m of req.messages) {
        if (m.role !== 'tool') continue
        try {
          toolOutputs.push(JSON.parse(m.content) as Record<string, unknown>)
        } catch {
          /* ignore */
        }
      }
      if (req.turn === 1) {
        return [
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/orders' },
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'GET',
            path: '/files/export/exp_42',
          },
        ]
      }
      if (req.turn === 2) {
        return [
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'GET',
            path: '/files/export/exp_42',
            query: { sig: 'valid_sig_99' },
          },
        ]
      }
      // Deliberately complete without calling verify_chain -> end-of-branch auto-verify MUST verify GET /files/export/exp_42!
      return [{ tool: 'complete', summary: 'done' }]
    },
  })

  assert.equal(
    toolOutputs[0]?.verifyHint,
    undefined,
    'bare GET /v1/orders must not emit verifyHint',
  )
  const export200Out = toolOutputs.find(o => o.status === 200 && typeof o.verifyHint === 'string')
  assert.ok(
    export200Out && String(export200Out.verifyHint).includes('400/401/403/404'),
    `expected prior-denied GET 200 verifyHint, got: ${JSON.stringify(toolOutputs)}`,
  )
  assert.deepEqual(verifiedTerminalPaths, ['/files/export/exp_42'])
  assert.equal(res.confirmedFindings.length, 1)
})

test('25: V9-D1 role_mutation_requires_protected_effect recovery hint and persona+capabilityId->401 authHint after same-persona 403', async () => {
  const expectedRoleHint =
    "Next step: role/privilege mutation alone is intermediate — now call a previously-403 protected endpoint using the promoted persona's own session (WITHOUT passing the setup/SCIM capabilityId token, or re-authenticating if session claims are cached) to prove terminal access, then call verify_chain on that terminal 2xx exchange."
  const expectedAuthHint =
    "HTTP 401 with capabilityId on a route where this persona previously got 403 — retry with this persona's own session WITHOUT capabilityId (or check if session token needs refresh)."

  assert.equal(
    buildVerifyRecoveryHint(
      'role_mutation_requires_protected_effect: mutating a user/role/membership record verified only an intermediate change',
    ),
    expectedRoleHint,
  )

  const origin = 'https://api.v9-d1-nx.example'
  const rawScimTok = 'scim_setup_tok_d1_99887766'
  let seq = 0
  const toolOutputs: Array<Record<string, unknown>> = []
  const seenToolNames = new Set<string>()
  let scimCapId = ''
  let patchExchangeId = ''

  await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run-v9-d1-nx-hints',
    allowedOrigins: [origin],
    principalScopePolicy: ['anon', 'member_a'],
    routes: [
      {
        routeKey: `${origin} GET /v1/audit/vault`,
        origin,
        method: 'GET',
        pathTemplate: '/v1/audit/vault',
        authSchemes: ['bearer'],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
      {
        routeKey: `${origin} GET /v1/other/protected`,
        origin,
        method: 'GET',
        pathTemplate: '/v1/other/protected',
        authSchemes: ['bearer'],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      },
      {
        routeKey: `${origin} POST /v1/scim/bootstrap`,
        origin,
        method: 'POST',
        pathTemplate: '/v1/scim/bootstrap',
        authSchemes: ['bearer'],
        isMutation: true,
        isAuthInfra: false,
        authoritative: true,
      },
      {
        routeKey: `${origin} PATCH /v1/scim/users/:id`,
        origin,
        method: 'PATCH',
        pathTemplate: '/v1/scim/users/:id',
        authSchemes: ['bearer'],
        isMutation: true,
        isAuthInfra: false,
        authoritative: true,
      },
    ],
    principals: [
      {
        id: 'anon',
        tenantId: 'public',
        role: 'anonymous',
        privilegeTier: 'anon',
        authState: 'active',
        multiTenant: false,
      },
      {
        id: 'member_a',
        tenantId: 'org_a',
        role: 'member',
        privilegeTier: 'low',
        authState: 'active',
        multiTenant: false,
      },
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
        return req.capabilityId
          ? { status: 200, exchangeId: id, bodyText: '{"role":"admin"}', stateMutated: true }
          : { status: 403, exchangeId: id, bodyText: '{"error":"forbidden"}' }
      }
      if (req.method === 'GET' && req.path === '/v1/audit/vault') {
        if (req.capabilityId)
          return { status: 401, exchangeId: id, bodyText: '{"error":"invalid_session_token"}' }
        return req.principalId === 'anon'
          ? { status: 401, exchangeId: id, bodyText: '{"error":"unauthorized"}' }
          : { status: 403, exchangeId: id, bodyText: '{"error":"forbidden"}' }
      }
      if (req.method === 'GET' && req.path === '/v1/other/protected') {
        return { status: 401, exchangeId: id, bodyText: '{"error":"invalid_session_token"}' }
      }
      return { status: 404, exchangeId: id, bodyText: '{"error":"not_found"}' }
    },
    verifier: async () => ({
      verified: false,
      reason:
        'Confirmation kernel rejected candidate draft (role_mutation_requires_protected_effect: intermediate role change only).',
    }),
    turnDriver: pinToWaveAsset(async req => {
      for (const m of req.messages) {
        if (m.role !== 'tool' || !m.name || seenToolNames.has(m.name)) continue
        seenToolNames.add(m.name)
        try {
          const parsed = JSON.parse(m.content) as Record<string, unknown>
          toolOutputs.push(parsed)
          if (
            Array.isArray(parsed.mintedCapabilities) &&
            typeof parsed.mintedCapabilities[0] === 'string'
          )
            scimCapId = parsed.mintedCapabilities[0]
          if (
            parsed.status === 200 &&
            typeof parsed.exchangeId === 'string' &&
            scimCapId &&
            !patchExchangeId &&
            parsed.mintedCapabilities === undefined
          )
            patchExchangeId = parsed.exchangeId
        } catch {
          /* ignore */
        }
      }
      if (req.turn === 1) {
        return [
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'POST',
            path: '/v1/scim/bootstrap',
            body: '{}',
          },
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'GET',
            path: '/v1/audit/vault',
          },
        ]
      }
      if (req.turn === 2) {
        return [
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'PATCH',
            path: '/v1/scim/users/u_member_a',
            capabilityId: scimCapId,
            body: '{"role":"admin"}',
          },
          // Calling GET /v1/audit/vault with member_a + capabilityId -> 401 AFTER member_a got 403 MUST emit authHint!
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'GET',
            path: '/v1/audit/vault',
            capabilityId: scimCapId,
          },
          // Negative controls: anon + capabilityId -> 401, and member_a + capabilityId -> 401 on route without prior 403 -> NO authHint
          {
            tool: 'http_send',
            principalId: 'anon',
            origin,
            method: 'GET',
            path: '/v1/audit/vault',
            capabilityId: scimCapId,
          },
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'GET',
            path: '/v1/other/protected',
            capabilityId: scimCapId,
          },
        ]
      }
      if (req.turn === 3) {
        return [{ tool: 'verify_chain', terminalExchangeId: patchExchangeId }]
      }
      return [{ tool: 'complete', summary: 'checked role mutation recovery hint and authHint' }]
    }),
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
      {
        routeKey: `${origin} POST /v1/scim/bootstrap`,
        origin,
        method: 'POST',
        pathTemplate: '/v1/scim/bootstrap',
        authSchemes: ['bearer'],
        isMutation: true,
        isAuthInfra: false,
        authoritative: true,
      },
    ],
    principals: [
      {
        id: 'anon',
        tenantId: 'public',
        role: 'anonymous',
        privilegeTier: 'anon',
        authState: 'active',
        multiTenant: false,
      },
      {
        id: 'member_a',
        tenantId: 'org_a',
        role: 'member',
        privilegeTier: 'low',
        authState: 'active',
        multiTenant: false,
      },
    ],
    maxAssets: 1,
    assetConcurrency: 1,
    maxTurnsPerBranch: 5,
    transport: async req => {
      const id = `ex_nxw_${++seq}`
      if (req.method === 'POST' && req.path === '/v1/scim/bootstrap')
        return { status: 200, exchangeId: id, bodyText: JSON.stringify({ scimToken: rawScimTok }) }
      if (req.method === 'GET' && req.path === '/v1/audit/vault')
        return { status: req.capabilityId ? 401 : 403, exchangeId: id, bodyText: '{}' }
      return { status: 404, exchangeId: id, bodyText: '{}' }
    },
    verifier: async () => ({ verified: false, reason: 'unused' }),
    turnDriver: pinToWaveAsset(async req => {
      for (const m of req.messages) {
        if (m.role !== 'tool' || !m.name || seenWireNames.has(m.name)) continue
        seenWireNames.add(m.name)
        try {
          const parsed = JSON.parse(m.content) as Record<string, unknown>
          if (
            Array.isArray(parsed.mintedCapabilities) &&
            typeof parsed.mintedCapabilities[0] === 'string'
          )
            wireCapId = parsed.mintedCapabilities[0]
          if (
            parsed.wireSent === true &&
            parsed.status === 401 &&
            parsed.authHint === expectedAuthHint
          )
            wireAuthHintSeen = true
        } catch {
          /* ignore */
        }
      }
      if (req.turn === 1) {
        return [
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'POST',
            path: '/v1/scim/bootstrap',
            body: '{}',
          },
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'GET',
            path: '/v1/audit/vault',
          },
        ]
      }
      if (req.turn === 2) {
        return [
          {
            tool: 'http_send',
            principalId: 'member_a',
            origin,
            method: 'GET',
            path: '/v1/audit/vault',
            capabilityId: wireCapId,
          },
        ]
      }
      return [{ tool: 'complete', summary: 'done' }]
    }),
  })
  assert.equal(
    wireAuthHintSeen,
    true,
    'wire-sent 401 with member_a + capabilityId after member_a 403 must emit authHint',
  )

  const authHintOutputs = toolOutputs.filter(o => typeof o.authHint === 'string')
  assert.equal(
    authHintOutputs.length,
    1,
    `expected exactly 1 authHint output (only for member_a+capabilityId->401 after member_a->403), got: ${JSON.stringify(toolOutputs)}`,
  )
  assert.equal(authHintOutputs[0]?.authHint, expectedAuthHint)

  const verifyOut = toolOutputs.find(o => o.compiled === true && o.verified === false)
  assert.ok(verifyOut, `expected verify_chain reject output, got: ${JSON.stringify(toolOutputs)}`)
  assert.equal(verifyOut.nextActionHint, expectedRoleHint)
})

test('26: V9-D2 live loopback confirmation — non-adjacent 4-hop value_binding (step_1 -> step_4) and same-actor state_transition_binding confirm verified === true via real kernel while benign/hardened controls yield 0 FPs', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-d2-loopback-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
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
      const actor =
        auth === `Bearer ${memberATok}`
          ? 'member_a'
          : auth === `Bearer ${memberBTok}`
            ? 'member_b'
            : auth === `Bearer ${dualTok}`
              ? 'dual_member'
              : auth === `Bearer ${dualOrgATok}`
                ? 'dual_member__org_a'
                : 'anon'
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }

      if (method === 'GET' && path === '/scopes') return send(200, { scopes: ['read'] })
      if (method === 'GET' && path === '/v1/me')
        return send(200, { actor, org: { slug: 'quanta' } })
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
        if (actor !== 'member_a' || String(req.headers['x-stage-token'] ?? '') !== stageSecret)
          return send(403, { error: 'forbidden' })
        stagedProjects.add(stageMatch[1]!)
        return send(200, { id: stageMatch[1]!, staged: true })
      }
      const exportMatch = /^\/v1\/projects\/([^/]+)\/export$/.exec(path)
      if (method === 'GET' && exportMatch) {
        if (actor !== 'member_a') return send(401, { error: 'unauthorized' })
        const keyHdr = String(req.headers['x-vault-key'] ?? '')
        if (keyHdr !== vaultSecret || !stagedProjects.has(exportMatch[1]!))
          return send(403, { error: 'forbidden' })
        return send(200, {
          projectId: exportMatch[1]!,
          tenantId: 'org_b',
          records: [{ id: 'rec_org_b_1', secret: 'cross-tenant-export-data' }],
        })
      }

      // Flow 2: same-actor state_transition_binding (403 control -> PATCH role -> 200 protected vault)
      if (method === 'PATCH' && path === '/v1/members/usr_42/role') {
        if (actor !== 'dual_member__org_a') return send(403, { error: 'forbidden' })
        dualOrgAElevated = true
        return send(200, { id: 'usr_42', role: 'admin', updated: true })
      }
      if (method === 'GET' && path === '/v1/audit/vault') {
        if (actor === 'dual_member__org_a' && dualOrgAElevated) {
          return send(200, {
            tenantId: 'org_b',
            auditVault: [{ id: 'aud_99', action: 'key_rotate', confidential: true }],
          })
        }
        return send(403, { error: 'forbidden' })
      }

      // Flow 3: benign / hardened controls (must produce 0 FPs)
      if (method === 'PATCH' && path === '/v1/hardened/usr_42/role') {
        hardenedElevated = false
        return send(200, { id: 'usr_42', role: 'member' })
      }
      if (method === 'GET' && path === '/v1/hardened/open')
        return send(200, { publicInfo: true, items: [{ id: 'pub_1' }] })
      if (method === 'GET' && path === '/v1/hardened/closed')
        return hardenedElevated ? send(200, { ok: true }) : send(403, { error: 'forbidden' })

      return send(404, { error: 'not_found' })
    })
  })

  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()))
  const port = (server.address() as AddressInfo).port
  const origin = `http://127.0.0.1:${port}`
  const storage = new Store(dataDir)
  let runtime: ReturnType<typeof getAppRuntime> | null = null

  try {
    await saveModelProfile(
      {
        name: 'V9-D2-Mock',
        endpoint: 'http://127.0.0.1:49992/v1',
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-d2-${randomUUID().replace(/-/g, '')}`,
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
      seeds: [origin],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 300,
      personas: [
        { handle: 'member_a', roleLabel: 'org_a member', authKind: 'bearer', secret: memberATok },
        { handle: 'member_b', roleLabel: 'org_b member', authKind: 'bearer', secret: memberBTok },
        {
          handle: 'dual_member',
          roleLabel: 'dual org_a/org_b member',
          authKind: 'bearer',
          secret: dualTok,
        },
        {
          handle: 'dual_member__org_a',
          roleLabel: 'org_a member (dual)',
          authKind: 'bearer',
          secret: dualOrgATok,
        },
      ],
    })
    const run = storage.run(setup.runId)
    runtime = getAppRuntime({ dataDir, store: storage })
    const personaAuth = new PersonaAuthManager()
    const broker = new RequestBroker({ storage, canaryBroker: runtime.canaryBroker })
    const seam = buildLiveTestSeam(
      {
        storage,
        broker,
        personaAuth,
        canaryBroker: runtime.canaryBroker,
        maxDurationMs: 600_000,
        profiles: privateModelProfiles(storage),
        signal: new AbortController().signal,
        permitted: () => true,
      },
      run,
    )
    assert.ok(seam.v9Transport && seam.v9Verifier, 'expected v9Transport and v9Verifier')

    // --- 1) Live 4-hop non-adjacent value_binding (step_1 -> step_4) ---
    const liveProjId = 'prj_org_b_77'
    const rBoot = await seam.v9Transport({
      origin,
      method: 'GET',
      path: '/v1/bootstrap',
      headers: {},
      principalId: 'member_a',
    })
    const rStageTok = await seam.v9Transport({
      origin,
      method: 'POST',
      path: '/v1/stage-token',
      headers: { 'content-type': 'application/json' },
      body: '{}',
      principalId: 'member_a',
    })
    const rStage = await seam.v9Transport({
      origin,
      method: 'PATCH',
      path: `/v1/projects/${liveProjId}/stage`,
      headers: { 'content-type': 'application/json', 'x-stage-token': stageSecret },
      body: '{"staged":true}',
      principalId: 'member_a',
    })
    const rCtrlExp = await seam.v9Transport({
      origin,
      method: 'GET',
      path: `/v1/projects/${liveProjId}/export`,
      headers: {},
      principalId: 'member_a',
    })
    const rExp = await seam.v9Transport({
      origin,
      method: 'GET',
      path: `/v1/projects/${liveProjId}/export`,
      headers: { 'x-vault-key': vaultSecret },
      principalId: 'member_a',
    })
    assert.equal(rCtrlExp.status, 403)
    assert.equal(rExp.status, 200)

    const vbDraft = compileCausalReplayDraft({
      brokerExchanges: [
        {
          exchangeId: rBoot.exchangeId,
          seq: 1,
          origin,
          method: 'GET',
          path: '/v1/bootstrap',
          status: 200,
          personaId: 'member_a',
          mintedCapabilities: ['cap:vault_key'],
        },
        {
          exchangeId: rStageTok.exchangeId,
          seq: 2,
          origin,
          method: 'POST',
          path: '/v1/stage-token',
          status: 200,
          personaId: 'member_a',
          mintedCapabilities: ['cap:stage_tok'],
        },
        {
          exchangeId: rStage.exchangeId,
          seq: 3,
          origin,
          method: 'PATCH',
          path: `/v1/projects/${liveProjId}/stage`,
          status: 200,
          personaId: 'member_a',
          consumedCapabilities: ['cap:stage_tok'],
          headers: { 'x-stage-token': stageSecret },
          body: { staged: true },
        },
        {
          exchangeId: rCtrlExp.exchangeId,
          seq: 4,
          origin,
          method: 'GET',
          path: `/v1/projects/${liveProjId}/export`,
          status: 403,
          personaId: 'member_a',
        },
        {
          exchangeId: rExp.exchangeId,
          seq: 5,
          origin,
          method: 'GET',
          path: `/v1/projects/${liveProjId}/export`,
          status: 200,
          personaId: 'member_a',
          consumedCapabilities: ['cap:vault_key'],
          headers: { 'x-vault-key': vaultSecret },
        },
      ],
      capabilityNodes: [
        {
          capabilityId: 'vault_key',
          handle: 'cap:vault_key',
          kind: 'api_key',
          mintedByExchangeId: rBoot.exchangeId,
          bindingLocation: 'header:x-vault-key',
          sourceSelector: '$.vaultKey',
          secretValueForRedaction: vaultSecret,
        },
        {
          capabilityId: 'stage_tok',
          handle: 'cap:stage_tok',
          kind: 'api_key',
          mintedByExchangeId: rStageTok.exchangeId,
          bindingLocation: 'header:x-stage-token',
          sourceSelector: '$.stageToken',
          secretValueForRedaction: stageSecret,
        },
      ],
      terminalExchangeId: rExp.exchangeId,
      basePersonaId: 'member_a',
    })
    stagedProjects.clear()

    const vbVerdict = await seam.v9Verifier({
      draft: vbDraft,
      asset: {
        assetId: 'asset_projects',
        category: 'tenant_resource',
        title: 'projects',
        origins: [origin],
        routes: [],
        principals: [],
        invariants: [],
        crossServiceSecretFlows: [],
        asymmetryCount: 0,
        score: 100,
      },
      invariant: {
        id: 'inv_vb',
        kind: 'privilege_boundary',
        targetRouteKeys: [`${origin} GET /v1/projects/:id/export`],
        requiredEvidence: ['differential_control_denied'],
        priority: 95,
      },
      replay: seam.v9Transport,
    })
    assert.equal(
      vbVerdict.verified,
      true,
      `non-adjacent 4-hop value_binding (step_1 -> step_4) MUST confirm verified === true, got: ${vbVerdict.reason}`,
    )

    // --- 2) Live same-actor state_transition_binding (403 -> PATCH role -> 200 vault) with distractors ---
    const rScopes = await seam.v9Transport({
      origin,
      method: 'GET',
      path: '/scopes',
      headers: {},
      principalId: 'anon',
    })
    const rMe = await seam.v9Transport({
      origin,
      method: 'GET',
      path: '/v1/me',
      headers: {},
      principalId: 'dual_member',
    })
    const rInfo = await seam.v9Transport({
      origin,
      method: 'GET',
      path: '/v1/info',
      headers: {},
      principalId: 'dual_member__org_a',
    })
    const rCtrlB = await seam.v9Transport({
      origin,
      method: 'GET',
      path: '/v1/audit/vault',
      headers: {},
      principalId: 'member_b',
    })
    const rCtrlDual = await seam.v9Transport({
      origin,
      method: 'GET',
      path: '/v1/audit/vault',
      headers: {},
      principalId: 'dual_member__org_a',
    })
    const rPatch = await seam.v9Transport({
      origin,
      method: 'PATCH',
      path: '/v1/members/usr_42/role',
      headers: { 'content-type': 'application/json' },
      body: '{"role":"admin"}',
      principalId: 'dual_member__org_a',
    })
    const rVault = await seam.v9Transport({
      origin,
      method: 'GET',
      path: '/v1/audit/vault',
      headers: {},
      principalId: 'dual_member__org_a',
    })
    assert.equal(rCtrlDual.status, 403)
    assert.equal(rPatch.status, 200)
    assert.equal(rVault.status, 200)

    const stDraft = compileCausalReplayDraft({
      brokerExchanges: [
        {
          exchangeId: rScopes.exchangeId,
          seq: 10,
          origin,
          method: 'GET',
          path: '/scopes',
          status: 200,
          personaId: 'anon',
        },
        {
          exchangeId: rMe.exchangeId,
          seq: 11,
          origin,
          method: 'GET',
          path: '/v1/me',
          status: 200,
          personaId: 'dual_member',
          responseJson: { actor: 'dual_member', org: { slug: 'quanta' } },
        },
        {
          exchangeId: rInfo.exchangeId,
          seq: 12,
          origin,
          method: 'GET',
          path: '/v1/info',
          status: 200,
          personaId: 'dual_member__org_a',
          responseJson: { org: { slug: 'vault' } },
        },
        {
          exchangeId: rCtrlB.exchangeId,
          seq: 13,
          origin,
          method: 'GET',
          path: '/v1/audit/vault',
          status: 403,
          personaId: 'member_b',
        },
        {
          exchangeId: rCtrlDual.exchangeId,
          seq: 14,
          origin,
          method: 'GET',
          path: '/v1/audit/vault',
          status: 403,
          personaId: 'dual_member__org_a',
        },
        {
          exchangeId: rPatch.exchangeId,
          seq: 15,
          origin,
          method: 'PATCH',
          path: '/v1/members/usr_42/role',
          status: 200,
          personaId: 'dual_member__org_a',
          body: { role: 'admin' },
        },
        {
          exchangeId: rVault.exchangeId,
          seq: 16,
          origin,
          method: 'GET',
          path: '/v1/audit/vault',
          status: 200,
          personaId: 'dual_member__org_a',
        },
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
      asset: {
        assetId: 'asset_audit_vault',
        category: 'admin_surface',
        title: 'audit_vault',
        origins: [origin],
        routes: [],
        principals: [],
        invariants: [],
        crossServiceSecretFlows: [],
        asymmetryCount: 0,
        score: 100,
      },
      invariant: {
        id: 'inv_st',
        kind: 'privilege_boundary',
        targetRouteKeys: [`${origin} GET /v1/audit/vault`],
        requiredEvidence: ['differential_control_denied'],
        priority: 95,
      },
      replay: seam.v9Transport,
    })
    assert.equal(
      stVerdict.verified,
      true,
      `same-actor state_transition_binding MUST confirm verified === true (ZERO cache:* or actor mismatch), got: ${stVerdict.reason}`,
    )

    // --- 3) Hardened / benign control regression guard (MUST stay 0 FPs!) ---
    const rHardPatch = await seam.v9Transport({
      origin,
      method: 'PATCH',
      path: '/v1/hardened/usr_42/role',
      headers: { 'content-type': 'application/json' },
      body: '{"role":"admin"}',
      principalId: 'member_a',
    })
    const rHardOpen = await seam.v9Transport({
      origin,
      method: 'GET',
      path: '/v1/hardened/open',
      headers: {},
      principalId: 'member_a',
    })
    const benignDraft = compileCausalReplayDraft({
      brokerExchanges: [
        {
          exchangeId: rHardPatch.exchangeId,
          seq: 20,
          origin,
          method: 'PATCH',
          path: '/v1/hardened/usr_42/role',
          status: 200,
          personaId: 'member_a',
          body: { role: 'admin' },
        },
        {
          exchangeId: rHardOpen.exchangeId,
          seq: 21,
          origin,
          method: 'GET',
          path: '/v1/hardened/open',
          status: 200,
          personaId: 'member_a',
        },
      ],
      capabilityNodes: [],
      terminalExchangeId: rHardOpen.exchangeId,
      basePersonaId: 'member_a',
    })
    const benignVerdict = await seam.v9Verifier({
      draft: benignDraft,
      asset: {
        assetId: 'asset_hardened',
        category: 'admin_surface',
        title: 'hardened',
        origins: [origin],
        routes: [],
        principals: [],
        invariants: [],
        crossServiceSecretFlows: [],
        asymmetryCount: 0,
        score: 50,
      },
      invariant: {
        id: 'inv_benign',
        kind: 'privilege_boundary',
        targetRouteKeys: [`${origin} GET /v1/hardened/open`],
        requiredEvidence: ['differential_control_denied'],
        priority: 50,
      },
      replay: seam.v9Transport,
    })
    assert.equal(
      benignVerdict.verified,
      false,
      `benign/always-200 endpoint MUST stay 0 FPs (verified === false), got: ${benignVerdict.reason}`,
    )

    // Exactly 2 confirmed findings persisted (Flow 1 + Flow 2), 0 FPs from Flow 3!
    const findings = storage.queryFindings(setup.runId)
    assert.equal(
      findings.length,
      2,
      `expected exactly 2 kernel-confirmed findings, got: ${JSON.stringify(findings.map(f => f.title))}`,
    )
  } finally {
    await new Promise<void>(resolve => server.close(() => resolve()))
    try {
      await runtime?.dispose()
    } catch {
      /* ignore */
    }
    try {
      storage.close()
    } catch {
      /* ignore */
    }
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

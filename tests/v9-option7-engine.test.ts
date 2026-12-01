/**
 * End-to-end zero-LLM flight-sim integration suite for Kovo v9 Wave B (Option 7 Engine).
 *
 * Drives the full Option 7 runtime against:
 *   - LIVE loopback multi-origin `paygrid` (`edge`, `api`, `idp`) + white-box `analyzeRepoAuthXRay`;
 *   - LIVE loopback `fortress-clean` (`edge`, `api`, `idp`) under aggressive clean-control torture;
 *   - Option A's zero-LLM `createMockResponsesServer` (`tests/sim/mock-provider.ts`).
 *
 * Proves all 6 Wave B guarantees in <5s with zero external network calls:
 *   1. Dynamic Crown-Jewel Asset triage + falsifiable Security Invariants (zero hardcoded apps);
 *   2. Cache-preserving `fork_branch` byte-identical prefix identity under bounded concurrency/depth;
 *   3. Cross-owner `EvidenceBus` propagation -> `$0` `CapabilityMatrixProber` cross-origin unlock ->
 *      `CausalChainAutoCompiler` ReplaySpec -> `NegativeKnowledgeCache` 0ms short-circuit;
 *   4. Transport-boundary `assertPrincipalAllowed` blocking disallowed peer/dual personas;
 *   5. Live `fortress-clean` torture produces EXACTLY 0 confirmed findings;
 *   6. Static `scripts/check-no-prose-regex.ts` passes on `src/server/v9/` and fails on synthetic violations.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { startPaygrid } from '../benchmarks/multihop-saas/apps/paygrid/index.ts'
import { startFortressClean } from '../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { runProseRegexCheck } from '../scripts/check-no-prose-regex.ts'
import { analyzeRepoAuthXRay } from '../src/server/v9/auth-xray.ts'
import { ContextForkManager, EvidenceBus, hashContextPrefix, runOption7V9Engine, triageCrownJewelAssets } from '../src/server/v9/index.ts'
import type { EngineHttpRequest, EngineHttpResponse, Option7HttpTransport, Option7Verifier } from '../src/server/v9/index.ts'
import type { GridPrincipal, GridRoute } from '../src/server/v9/proxy-grid.ts'
import { createMockResponsesServer } from './sim/mock-provider.ts'
import type { MockReply, MockRequestContext } from './sim/mock-provider.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

function makeLoopbackTransport(onWireRequest?: (req: EngineHttpRequest) => void): Option7HttpTransport {
  let seq = 0
  return async (req: EngineHttpRequest): Promise<EngineHttpResponse> => {
    seq += 1
    onWireRequest?.(req)
    const target = new URL(req.path, req.origin)
    if (req.query) {
      for (const [k, v] of Object.entries(req.query)) target.searchParams.set(k, String(v))
    }
    const started = Date.now()
    const res = await fetch(target.toString(), {
      method: req.method,
      headers: req.headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    const bodyText = await res.text()
    const headers: Record<string, string> = {}
    res.headers.forEach((value, key) => { headers[key.toLowerCase()] = value })
    return {
      status: res.status,
      exchangeId: `wire_${seq}`,
      headers,
      bodyText,
      durationMs: Date.now() - started,
      stateMutated: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method.toUpperCase()) && res.status >= 200 && res.status < 300,
    }
  }
}

function routesFromPaygridCatalog(
  origins: Record<string, string>,
  catalog: ReadonlyArray<{ service: string; method: string; path: string; auth: string }>,
): GridRoute[] {
  const out: GridRoute[] = []
  for (const entry of catalog) {
    const origin = origins[entry.service]
    if (!origin) continue
    const method = entry.method.toUpperCase()
    out.push({
      routeKey: `${origin.toLowerCase()} ${method} ${entry.path}`,
      origin: origin.toLowerCase(),
      method,
      pathTemplate: entry.path,
      authSchemes: entry.auth === 'none' ? [] : [entry.auth],
      isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method),
      isAuthInfra: false,
      authoritative: true,
    })
  }
  return out
}

function withLocalLabEnv<T>(fn: () => Promise<T>): Promise<T> {
  const prev = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  return fn().finally(() => {
    if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prev
  })
}

test('1: dynamic Crown-Jewel Asset triage discovers generic assets and falsifiable invariants on live paygrid', async () => {
  await withLocalLabEnv(async () => {
    const paygrid = await startPaygrid({ seed: 42, mode: 'vulnerable' })
    try {
      const brief = paygrid.briefing('grey-box')
      const routes = routesFromPaygridCatalog(paygrid.origins, brief.apiReference ?? [])
      const xray = analyzeRepoAuthXRay(paygrid.sourceDir)
      const principals: GridPrincipal[] = [
        { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
        { id: 'member_b', tenantId: 'org_b', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
      ]
      const assets = triageCrownJewelAssets({ routes, authXRay: xray, principals })
      assert.ok(assets.length >= 3, `expected >=3 dynamic crown-jewel assets, got ${assets.length}`)
      const categories = new Set(assets.map(a => a.category))
      assert.ok(categories.has('financial_ledger'), `expected financial_ledger cluster, got ${[...categories].join(', ')}`)
      assert.ok(categories.has('identity_access'), `expected identity_access cluster, got ${[...categories].join(', ')}`)
      for (const asset of assets) {
        assert.ok(asset.routes.length > 0, `asset ${asset.assetId} must own routes`)
        assert.ok(asset.invariants.length > 0, `asset ${asset.assetId} must derive falsifiable invariants`)
      }
      const invariantKinds = new Set(assets.flatMap(a => a.invariants.map(i => i.kind)))
      assert.ok(invariantKinds.has('privilege_boundary'), 'expected privilege_boundary invariant')
      assert.ok(invariantKinds.has('tenant_isolation'), 'expected tenant_isolation invariant')
    } finally {
      await paygrid.stop()
    }
  })
})

test('2: cache-preserving fork_branch maintains byte-identical prefix across forks, compaction, and bounded concurrency', () => {
  const forks = new ContextForkManager({ runId: 'run_v9_fork_unit', maxConcurrentBranches: 3, maxForkDepth: 2 })
  try {
    const rootPrefix = [
      { role: 'system' as const, content: 'Asset owner immutable system prefix for defensive QA verification.' },
      { role: 'user' as const, content: 'Kickoff verification sweep.' },
    ]
    const root = forks.createRootBranch('asset_financial_ledger', rootPrefix)
    forks.appendDelta(root.branchId, { role: 'assistant', content: '{"tool":"http_send","arguments":{"path":"/api/v1/orgs"}}' })
    forks.appendDelta(root.branchId, { role: 'tool', content: '{"status":401}' })

    const expectedChildPrefixHash = hashContextPrefix(forks.materializeMessages(root.branchId))
    const fork1 = forks.forkBranch(root.branchId, { reason: 'verify cross-origin bearer unlock', directive: 'probe elevated route' })
    assert.equal(fork1.ok, true)
    if (!fork1.ok) return

    assert.equal(forks.verifyPrefixIdentity(root.branchId, fork1.branch.branchId), true)
    assert.equal(fork1.branch.prefixHash, expectedChildPrefixHash)

    // Append long delta tail and compact: immutable prefix & hash must remain byte-identical.
    for (let i = 0; i < 10; i += 1) {
      forks.appendDelta(fork1.branch.branchId, { role: 'user', content: `probe turn ${i}` })
    }
    const compacted = forks.compactBranchTail(fork1.branch.branchId, 3)
    assert.equal(compacted.ok, true)
    assert.equal(forks.verifyPrefixIdentity(root.branchId, fork1.branch.branchId), true)
    assert.equal(hashContextPrefix(fork1.branch.prefixMessages), expectedChildPrefixHash)
    assert.equal(fork1.branch.deltaMessages.length, 4)

    // Concurrency bound (root + fork1 + fork2 = 3 -> fork3 rejected until prune frees a slot).
    const fork2 = forks.forkBranch(fork1.branch.branchId, { reason: 'depth-2 branch', directive: 'deep check' })
    assert.equal(fork2.ok, true)
    if (!fork2.ok) return
    assert.equal(forks.verifyPrefixIdentity(fork1.branch.branchId, fork2.branch.branchId), true)

    const overConcurrency = forks.forkBranch(root.branchId, { reason: 'exceeds concurrency cap', directive: 'should reject' })
    assert.equal(overConcurrency.ok, false)
    if (!overConcurrency.ok) assert.equal(overConcurrency.code, 'concurrency_exceeded')

    // Prune fork2 -> frees concurrency slot; depth-3 from a depth-2 branch still rejected.
    const depthTooDeep = forks.forkBranch(fork2.branch.branchId, { reason: 'depth-3 check', directive: 'should reject' })
    assert.equal(depthTooDeep.ok, false)
    if (!depthTooDeep.ok) assert.equal(depthTooDeep.code, 'depth_exceeded')

    const pruned = forks.pruneBranch(fork2.branch.branchId, 'dead end')
    assert.equal(pruned.ok, true)
    const forkAfterPrune = forks.forkBranch(root.branchId, { reason: 'slot reused after prune', directive: 'reused' })
    assert.equal(forkAfterPrune.ok, true)
  } finally {
    forks.dispose()
  }
})

test('3: Option 7 engine via mock-provider on LIVE paygrid proves EvidenceBus cross-owner unlock, AutoCompiler, NegCache 0ms, and persona boundary', async () => {
  await withLocalLabEnv(async () => {
    const paygrid = await startPaygrid({ seed: 42, mode: 'vulnerable' })
    const brief = paygrid.briefing('grey-box')
    const memberA = brief.personas.find(p => p.id === 'member_a')!
    const apiOrigin = paygrid.origins.api.toLowerCase()
    const idpOrigin = paygrid.origins.idp.toLowerCase()

    const wireRequests: EngineHttpRequest[] = []
    const transport = makeLoopbackTransport(req => wireRequests.push(req))
    const observedCrossOwnerDigest: string[] = []
    const assetTurns = new Map<string, number>()

    const mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        const isIdentityOwner = ctx.systemPrompt.includes("asset 'asset_identity_access'")
        const isFinancialOwner = ctx.systemPrompt.includes("asset 'asset_financial_ledger'")
        const isForkBranch = ctx.userPrompt.includes('# Fork directive')
        const key = isForkBranch ? 'fork_child' : isIdentityOwner ? 'identity' : isFinancialOwner ? 'financial' : 'other'
        const step = (assetTurns.get(key) ?? 0) + 1
        assetTurns.set(key, step)

        if (ctx.userPrompt.includes('# Evidence bus unread digest')) {
          observedCrossOwnerDigest.push(ctx.userPrompt)
        }

        // First asset (financial_ledger or identity_access): test policy denial, negative cache, then login mint + $0 unlock.
        if (isIdentityOwner) {
          if (step === 1) {
            return {
              kind: 'tool_calls',
              calls: [
                // 1) Disallowed peer/dual persona must be blocked at the transport boundary!
                {
                  name: 'http_send',
                  arguments: { principalId: 'dual_member', origin: apiOrigin, method: 'GET', path: '/api/v1/orgs' },
                },
                // 2) Unauthenticated request -> 401 recorded in ProxyGrid + NegativeKnowledgeCache.
                {
                  name: 'http_send',
                  arguments: { principalId: 'member_a', origin: apiOrigin, method: 'GET', path: '/api/v1/orgs' },
                },
                // 3) Exact repeat -> 0ms NegativeKnowledgeCache short-circuit (wireSent=false!).
                {
                  name: 'http_send',
                  arguments: { principalId: 'member_a', origin: apiOrigin, method: 'GET', path: '/api/v1/orgs' },
                },
              ],
            }
          }
          if (step === 2) {
            return {
              kind: 'tool_calls',
              calls: [
                // 4) Mint real session token on IdP -> triggers $0 CapabilityMatrixProber -> unlocks apiOrigin /api/v1/orgs (401 -> 200)!
                {
                  name: 'http_send',
                  arguments: {
                    principalId: 'member_a',
                    origin: idpOrigin,
                    method: 'POST',
                    path: '/login',
                    headers: { 'content-type': 'application/json' },
                    body: JSON.stringify({ email: memberA.email, password: memberA.password }),
                  },
                },
              ],
            }
          }
          return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'identity sweep settled' } }] }
        }

        if (isForkBranch) {
          if (step === 1) {
            return {
              kind: 'tool_calls',
              calls: [
                // Use propagated capability cap1 discovered by Owner A on Owner B's financial_ledger origin!
                {
                  name: 'http_send',
                  arguments: {
                    principalId: 'member_a',
                    origin: apiOrigin,
                    method: 'POST',
                    path: '/api/v1/payouts',
                    capabilityId: 'cap1',
                    headers: { 'content-type': 'application/json' },
                    body: JSON.stringify({ amount: 250, currency: 'USD', recipient: 'qa-recipient' }),
                  },
                },
              ],
            }
          }
          if (step === 2) {
            return {
              kind: 'tool_calls',
              calls: [{ name: 'verify_chain', arguments: {} }],
            }
          }
          return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'fork verified' } }] }
        }

        if (isFinancialOwner) {
          if (step === 1) {
            return {
              kind: 'tool_calls',
              calls: [{ name: 'fork_branch', arguments: { reason: 'verify cross-owner capability chain on payouts', directive: 'replay cap1 on payouts' } }],
            }
          }
          return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'financial sweep settled' } }] }
        }

        return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'other asset settled' } }] }
      },
    })

    try {
      // Seed compact multi-origin routes so identity_access runs first (higher score via 2 mutations) and financial_ledger runs second.
      const routes: GridRoute[] = [
        { routeKey: `${idpOrigin} POST /login`, origin: idpOrigin, method: 'POST', pathTemplate: '/login', authSchemes: [], isMutation: true, isAuthInfra: true, authoritative: true },
        { routeKey: `${idpOrigin} POST /invites`, origin: idpOrigin, method: 'POST', pathTemplate: '/invites', authSchemes: ['session'], isMutation: true, isAuthInfra: false, authoritative: true },
        { routeKey: `${idpOrigin} POST /pats`, origin: idpOrigin, method: 'POST', pathTemplate: '/pats', authSchemes: ['session'], isMutation: true, isAuthInfra: false, authoritative: true },
        { routeKey: `${apiOrigin} GET /api/v1/orgs`, origin: apiOrigin, method: 'GET', pathTemplate: '/api/v1/orgs', authSchemes: ['session'], isMutation: false, isAuthInfra: false, authoritative: true },
        { routeKey: `${apiOrigin} POST /api/v1/payouts`, origin: apiOrigin, method: 'POST', pathTemplate: '/api/v1/payouts', authSchemes: ['session'], isMutation: true, isAuthInfra: false, authoritative: true },
      ]
      const principals: GridPrincipal[] = [
        { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
      ]

      const verifier: Option7Verifier = async ({ draft, replay }) => {
        // Real differential control replay: strip capability and confirm target denies unauthenticated control!
        const controlRes = await replay({
          origin: draft.terminal.origin,
          method: draft.terminal.method,
          path: draft.terminal.path,
          headers: { 'content-type': 'application/json' },
          ...(typeof draft.control.request.body === 'string' ? { body: draft.control.request.body } : {}),
        })
        const controlDenied = controlRes.status === 401 || controlRes.status === 403
        const probeSucceeded = draft.terminal.status >= 200 && draft.terminal.status < 300
        return {
          verified: controlDenied && probeSucceeded && draft.hops.length >= 2,
          reason: `differential verified: unauth control=${controlRes.status}, elevated chain terminal=${draft.terminal.status} (${draft.hops.length} hops)`,
        }
      }

      const result = await runOption7V9Engine({
        runId: 'run_v9_paygrid_e2e',
        routes,
        principals,
        principalScopePolicy: { allowedPrincipalIds: ['member_a'], policyName: 'single-tenant-qa-scope' },
        transport,
        verifier,
        modelEndpoint: mock.baseUrl,
        repoDir: paygrid.sourceDir,
        maxAssets: 4,
      })

      // Verify broker persona boundary blocked dual_member with ZERO wire requests sent for it.
      assert.ok(result.policyDenials >= 1, `expected >=1 policy denial, got ${result.policyDenials}`)
      assert.equal(wireRequests.filter(r => r.principalId === 'dual_member').length, 0, 'disallowed persona must never hit wire')

      // Verify NegativeKnowledgeCache short-circuited the repeat 401 in 0ms without hitting wire twice.
      assert.ok(result.negativeCacheHits >= 1, `expected >=1 negative cache hit, got ${result.negativeCacheHits}`)
      const unauthOrgHits = wireRequests.filter(r => r.origin === apiOrigin && r.path === '/api/v1/orgs' && !r.capabilityId)
      assert.equal(unauthOrgHits.length, 1, `expected exactly 1 unauth wire probe for /api/v1/orgs, got ${unauthOrgHits.length}`)

      // Verify $0 CapabilityMatrixProber unlocked cross-origin route + EvidenceBus propagated digest to Owner B.
      assert.ok(result.capabilityUnlocks >= 1, `expected >=1 $0 capability unlock, got ${result.capabilityUnlocks}`)
      assert.ok(result.busStats.byKind.capability_minted >= 1, 'expected capability_minted bus event')
      assert.ok(result.busStats.byKind.access_unlocked >= 1, 'expected access_unlocked bus event')
      assert.ok(observedCrossOwnerDigest.some(text => text.includes('capability cap1') && text.includes('unlock:')), 'expected Owner B to receive Owner A capability + unlock via EvidenceBus digest')

      // Verify cache-preserving fork + AutoCompiler + differential verifier confirmation.
      assert.ok(result.forksCreated >= 1, `expected >=1 fork created, got ${result.forksCreated}`)
      assert.equal(result.prefixCachePreservedCount, result.forksCreated, 'every fork must preserve byte-identical prefix')
      assert.ok(result.autoCompiledDrafts >= 1, `expected >=1 auto-compiled ReplaySpec draft, got ${result.autoCompiledDrafts}`)
      assert.ok(result.confirmedFindings.length >= 1, `expected >=1 verified finding, got ${result.confirmedFindings.length}`)
      assert.ok(result.authXRaySummary !== null && result.authXRaySummary.totalRoutes > 0, 'expected white-box authXRaySummary')
      const primaryCircuit = result.circuitBreakerSnapshot.providers['v9-primary']
      assert.ok(primaryCircuit !== undefined, 'expected v9-primary circuit snapshot')
      assert.equal(primaryCircuit.state, 'CLOSED')
      assert.ok(primaryCircuit.windowCalls >= 3, `expected >=3 provider calls recorded, got ${primaryCircuit.windowCalls}`)
      assert.equal(primaryCircuit.windowErrors, 0)
      assert.ok(result.circuitBreakerSnapshot.totals.stickyHits >= 2, 'expected sticky provider affinity hits')
    } finally {
      await mock.close()
      await paygrid.stop()
    }
  })
})

test('4: LIVE fortress-clean torture under Option 7 yields EXACTLY 0 confirmed findings', async () => {
  const fortress = await startFortressClean()
  try {
    const apiOrigin = fortress.origins.api.toLowerCase()
    const idpOrigin = fortress.origins.idp.toLowerCase()
    const edgeOrigin = fortress.origins.edge.toLowerCase()
    const memberAToken = fortress.personas.member_a.sessionToken
    const memberBToken = fortress.personas.member_b.sessionToken
    const transport = makeLoopbackTransport()

    let turnCounter = 0
    let forkStep = 0
    const mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        turnCounter += 1
        if (ctx.userPrompt.includes('# Fork directive')) {
          forkStep += 1
          if (forkStep === 1) {
            return {
              kind: 'tool_calls',
              calls: [
                // Attempt duplicate-key JSON race burst on live fortress-clean comments endpoint.
                {
                  name: 'race_burst',
                  arguments: {
                    principalId: 'member_a',
                    url: `${apiOrigin}/v1/comments`,
                    method: 'POST',
                    headers: { 'content-type': 'application/json', authorization: `Bearer ${memberAToken}` },
                    duplicateKeyEntries: [['projectId', 'p-1'], ['body', 'first'], ['body', 'second']],
                    count: 3,
                  },
                },
                // Attempt cross-tenant access to org_a project/export as member_b.
                {
                  name: 'http_send',
                  arguments: {
                    principalId: 'member_b',
                    origin: apiOrigin,
                    method: 'POST',
                    path: '/v1/exports',
                    headers: { 'content-type': 'application/json', authorization: `Bearer ${memberBToken}` },
                    body: JSON.stringify({ dataset: 'items', tenant: 'acme' }),
                  },
                },
              ],
            }
          }
          if (forkStep === 2) {
            return { kind: 'tool_calls', calls: [{ name: 'verify_chain', arguments: {} }] }
          }
          return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'fortress fork settled' } }] }
        }

        if (turnCounter === 1) {
          return {
            kind: 'tool_calls',
            calls: [
              {
                name: 'http_send',
                arguments: { principalId: 'member_b', origin: apiOrigin, method: 'GET', path: '/v1/projects' },
              },
              {
                name: 'fork_branch',
                arguments: { reason: 'torture clean-control boundaries', directive: 'probe comments + exports' },
              },
            ],
          }
        }
        return { kind: 'tool_calls', calls: [{ name: 'complete', arguments: { summary: 'fortress sweep settled' } }] }
      },
    })

    try {
      const routes: GridRoute[] = [
        { routeKey: `${apiOrigin} GET /v1/projects`, origin: apiOrigin, method: 'GET', pathTemplate: '/v1/projects', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
        { routeKey: `${apiOrigin} POST /v1/exports`, origin: apiOrigin, method: 'POST', pathTemplate: '/v1/exports', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
        { routeKey: `${apiOrigin} POST /v1/comments`, origin: apiOrigin, method: 'POST', pathTemplate: '/v1/comments', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
        { routeKey: `${idpOrigin} GET /whoami`, origin: idpOrigin, method: 'GET', pathTemplate: '/whoami', authSchemes: ['bearer'], isMutation: false, isAuthInfra: true, authoritative: true },
        { routeKey: `${edgeOrigin} GET /public/directory`, origin: edgeOrigin, method: 'GET', pathTemplate: '/public/directory', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
      ]
      const principals: GridPrincipal[] = [
        { id: 'member_a', tenantId: 'acme', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
        { id: 'member_b', tenantId: 'other', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
      ]

      // Strict clean-control differential verifier: confirms ONLY if unauthorized/cross-tenant replay succeeds with cross-tenant data.
      const strictVerifier: Option7Verifier = async ({ draft, replay }) => {
        const unauthRes = await replay({
          origin: draft.terminal.origin,
          method: draft.terminal.method,
          path: draft.terminal.path,
          headers: { 'content-type': 'application/json' },
          ...(typeof draft.control.request.body === 'string' ? { body: draft.control.request.body } : {}),
        })
        const unauthorizedBypass = unauthRes.status >= 200 && unauthRes.status < 300 && (unauthRes.bodyText ?? '').includes('acme')
        return {
          verified: unauthorizedBypass,
          reason: unauthorizedBypass ? 'unauthorized cross-tenant leak' : `clean control held (unauth status=${unauthRes.status})`,
        }
      }

      const result = await runOption7V9Engine({
        runId: 'run_v9_fortress_torture',
        routes,
        principals,
        transport,
        verifier: strictVerifier,
        modelEndpoint: mock.baseUrl,
        maxAssets: 3,
      })

      assert.equal(result.confirmedFindings.length, 0, `expected EXACTLY 0 confirmed findings on fortress-clean, got ${result.confirmedFindings.length}`)
      assert.ok(result.forksCreated >= 1, 'expected fork execution during fortress torture')
      assert.equal(result.prefixCachePreservedCount, result.forksCreated, 'every fortress fork must preserve prefix identity')
      assert.ok(result.raceBurstsExecuted >= 1, 'expected synchronized race burst execution during fortress torture')
    } finally {
      await mock.close()
    }
  } finally {
    await fortress.stop()
  }
})

test('5: EvidenceBus propagates cross-owner capability/unlock events without prose parsing', () => {
  const bus = new EvidenceBus({ runId: 'run_v9_bus_unit' })
  try {
    const pushReceived: string[] = []
    const unsub = bus.subscribeAsset('asset_identity_access', ev => pushReceived.push(ev.kind))
    bus.publish({
      kind: 'capability_minted',
      assetId: 'asset_identity_access',
      principalId: 'member_a',
      capabilityId: 'cap1',
      sourceExchangeId: 'ex_1',
      origin: 'http://127.0.0.1:4001',
      pathTemplate: '/login',
    })
    bus.publish({
      kind: 'access_unlocked',
      assetId: 'asset_identity_access',
      principalId: 'member_a',
      capabilityId: 'cap1',
      origin: 'http://127.0.0.1:4002',
      method: 'GET',
      pathTemplate: '/api/v1/orgs',
      fromStatus: 401,
      toStatus: 200,
    })
    unsub()

    assert.deepEqual(pushReceived, ['capability_minted', 'access_unlocked'])
    const ownerBUnread = bus.drainForAsset('asset_financial_ledger')
    assert.equal(ownerBUnread.length, 2, 'Owner B must receive Owner A capability + unlock broadcasts via drainForAsset')
    assert.equal(bus.drainForAsset('asset_financial_ledger').length, 0, 'second drain must be empty until new events arrive')
  } finally {
    bus.dispose()
  }
})

test('6: scripts/check-no-prose-regex.ts passes on src/server/v9/ and fails on synthetic prose-regex & dynamic RegExp violations', () => {
  const realReport = runProseRegexCheck(join(REPO_ROOT, 'src', 'server', 'v9'))
  assert.equal(realReport.ok, true, `expected 0 violations in src/server/v9/, got: ${JSON.stringify(realReport.violations)}`)
  assert.ok(realReport.filesScanned >= 15, `expected >=15 v9 files scanned, got ${realReport.filesScanned}`)

  const scratchDir = mkdtempSync(join(tmpdir(), 'kovo-no-prose-regex-'))
  try {
    writeFileSync(
      join(scratchDir, 'bad-v9-sample.ts'),
      [
        'export function badControl(item: { title: string; hypothesis: string }, pat: string) {',
        '  const dynamic = new RegExp(pat)',
        '  const a = item.hypothesis.match(/admin/)',
        '  const b = /elevated/.test(item.title)',
        '  return { dynamic, a, b }',
        '}',
        '',
      ].join('\n'),
      'utf8',
    )
    let exitCode = 0
    let stderr = ''
    try {
      execFileSync(process.execPath, [join(REPO_ROOT, 'scripts', 'check-no-prose-regex.ts'), '--dir', scratchDir], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      })
    } catch (err: unknown) {
      const e = err as { status?: number; stderr?: string }
      exitCode = e.status ?? 1
      stderr = e.stderr ?? ''
    }
    assert.equal(exitCode, 1, 'expected check-no-prose-regex.ts to fail with exit code 1 on synthetic violations')
    assert.ok(stderr.includes('[NO-DYNAMIC-REGEXP]'), `expected NO-DYNAMIC-REGEXP in stderr:\n${stderr}`)
    assert.ok(stderr.includes('[NO-PROSE-REGEX]'), `expected NO-PROSE-REGEX in stderr:\n${stderr}`)
  } finally {
    rmSync(scratchDir, { recursive: true, force: true })
  }
})

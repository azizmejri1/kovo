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
 *   6. Static `scripts/check-no-prose-regex.ts` passes on `src/server/engine/` and fails on synthetic violations.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { startPaygrid } from './fixtures/multihop-compat/apps/paygrid/index.ts'
import { startFortressClean } from '../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { runProseRegexCheck } from '../scripts/check-no-prose-regex.ts'
import { redact } from '../src/server/redact.ts'
import { compileTraceToKovoVerifyScript } from '../src/server/trace-proof-compiler.ts'
import { analyzeRepoAuthXRay } from '../src/server/engine/auth-xray.ts'
import { attachRawCapture } from '../src/server/engine/option7-coordinator.ts'
import { hasDuplicateJsonKey, matchHostExchangeIds } from '../src/server/engine/option7-helpers.ts'
import { extractAuthXRayCodeSlices } from '../src/server/engine/source-tools.ts'
import { ContextForkManager, EvidenceBus, correlateServiceOrigins, executeGrepSource, executeReadSource, hashContextPrefix, planWhiteBoxHypothesesDetailed, runOption7V9Engine, triageCrownJewelAssets, type WhiteBoxPlanInput } from '../src/server/engine/index.ts'

// Hypotheses-only view over the single planner entry point (the thin wrapper export was retired in WB-4).
const planWhiteBoxHypotheses = async (input: WhiteBoxPlanInput) => [...(await planWhiteBoxHypothesesDetailed(input)).hypotheses]
import type { ContextMessage, EngineHttpRequest, EngineHttpResponse, InvestigatorAction, Option7HttpTransport, Option7Verifier } from '../src/server/engine/index.ts'
import type { GridPrincipal, GridRoute } from '../src/server/engine/proxy-grid.ts'
import { createMockResponsesServer } from './sim/mock-provider.ts'
import type { MockReply, MockRequestContext } from './sim/mock-provider.ts'
import { withEnv } from './helpers/with-env.ts'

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
  return withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, fn)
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
        leadMarketEnabled: false,
        runId: 'run_v9_paygrid_e2e',
        routes,
        principals,
        principalScopePolicy: { allowedPrincipalIds: ['member_a'], policyName: 'single-tenant-qa-scope' },
        transport,
        verifier,
        modelEndpoint: mock.baseUrl,
        repoDir: paygrid.sourceDir,
        maxAssets: 4,
        assetConcurrency: 1,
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

test('6: scripts/check-no-prose-regex.ts passes on src/server/engine/ and fails on synthetic prose-regex & dynamic RegExp violations', () => {
  const realReport = runProseRegexCheck(join(REPO_ROOT, 'src', 'server', 'engine'))
  assert.equal(realReport.ok, true, `expected 0 violations in src/server/engine/, got: ${JSON.stringify(realReport.violations)}`)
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

function assertToolCallAdjacency(messages: readonly ContextMessage[], label: string): void {
  for (let i = 0; i < messages.length; i += 1) {
    const m = messages[i]!
    if (m.role === 'assistant') {
      let parsed: { tool?: unknown } | null = null
      try { parsed = JSON.parse(m.content) as { tool?: unknown } } catch { parsed = null }
      if (parsed && typeof parsed.tool === 'string') {
        const next = messages[i + 1]
        assert.ok(next !== undefined && next.role === 'tool', `${label}: assistant toolCall at index ${i} must be immediately followed by a tool message, got ${next?.role ?? 'EOF'}`)
        if (m.name) assert.equal(next.name, m.name, `${label}: tool result callId mismatch at index ${i + 1}`)
      }
    }
    if (m.role === 'tool') {
      assert.ok(i > 0 && (messages[i - 1]!.role === 'assistant' || messages[i - 1]!.role === 'tool'), `${label}: orphaned tool message at index ${i} preceded by ${messages[i - 1]?.role ?? 'BOF'}`)
    }
  }
}

test('7: concurrent Crown-Jewel Asset Owners execute in parallel up to bounded assetConcurrency', async () => {
  const routes: GridRoute[] = [
    { routeKey: 'http://127.0.0.1:42001 POST /v1/payouts', origin: 'http://127.0.0.1:42001', method: 'POST', pathTemplate: '/v1/payouts', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: 'http://127.0.0.1:42002 POST /v1/invites', origin: 'http://127.0.0.1:42002', method: 'POST', pathTemplate: '/v1/invites', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: 'http://127.0.0.1:42003 POST /v1/documents', origin: 'http://127.0.0.1:42003', method: 'POST', pathTemplate: '/v1/documents', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: 'http://127.0.0.1:42004 POST /v1/webhooks', origin: 'http://127.0.0.1:42004', method: 'POST', pathTemplate: '/v1/webhooks', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
  ]
  const principals: GridPrincipal[] = [{ id: 'member_a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }]
  let inFlight = 0
  let peakInFlight = 0
  const result = await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run_v9_concurrent_assets',
    routes,
    principals,
    assetConcurrency: 3,
    transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{}' }),
    verifier: async () => ({ verified: false, reason: 'none' }),
    turnDriver: async () => {
      inFlight += 1
      if (inFlight > peakInFlight) peakInFlight = inFlight
      await delay(35)
      inFlight -= 1
      return [{ tool: 'complete', summary: 'done' }]
    },
  })
  assert.equal(result.assets.length, 4)
  assert.ok(peakInFlight >= 2, `expected concurrent execution with peakInFlight >= 2, got ${peakInFlight}`)
  assert.ok(peakInFlight <= 3, `expected bounded assetConcurrency <= 3, got ${peakInFlight}`)
})

test('8: white-box read_source & grep_source are jailed to repoDir (rejecting .., symlinks, >256KB) and absent in grey-box mode', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v9-src-jail-'))
  const repoDir = join(root, 'repo')
  const outsideFile = join(root, 'outside-secret.txt')
  try {
    mkdirSync(join(repoDir, 'services', 'idp'), { recursive: true })
    writeFileSync(outsideFile, 'OUTSIDE_CANARY_DO_NOT_READ\n', 'utf8')
    const manyLines = Array.from({ length: 150 }, (_, i) => `line_${i + 1} const signingHeader = "x-delegation-key"`).join('\n')
    writeFileSync(join(repoDir, 'services', 'idp', 'handler.ts'), manyLines, 'utf8')
    writeFileSync(join(repoDir, 'oversized.txt'), 'A'.repeat(270 * 1024), 'utf8')
    symlinkSync(outsideFile, join(repoDir, 'escape-link.txt'))

    // Direct jail checks: valid read capped at 120 lines
    const okRead = JSON.parse(executeReadSource(repoDir, { path: 'services/idp/handler.ts', startLine: 1, endLine: 200 })) as Record<string, unknown>
    assert.equal(okRead.ok, true)
    assert.equal(okRead.startLine, 1)
    assert.equal(okRead.endLine, 120)
    assert.equal(okRead.truncated, true)
    assert.ok(String(okRead.content).includes('1: line_1'))

    // Traversal, absolute path, symlink escape, oversized file MUST fail closed
    const trav = JSON.parse(executeReadSource(repoDir, { path: '../outside-secret.txt' })) as Record<string, unknown>
    assert.equal(trav.ok, false)
    assert.equal(trav.errorCode, 'PATH_TRAVERSAL')

    const abs = JSON.parse(executeReadSource(repoDir, { path: outsideFile })) as Record<string, unknown>
    assert.equal(abs.ok, false)
    assert.equal(abs.errorCode, 'PATH_OUTSIDE_REPO')

    const sym = JSON.parse(executeReadSource(repoDir, { path: 'escape-link.txt' })) as Record<string, unknown>
    assert.equal(sym.ok, false)
    assert.equal(sym.errorCode, 'SYMLINK_ESCAPE')

    const big = JSON.parse(executeReadSource(repoDir, { path: 'oversized.txt' })) as Record<string, unknown>
    assert.equal(big.ok, false)
    assert.equal(big.errorCode, 'FILE_TOO_LARGE')

    // Literal case-insensitive grep (capped at 25 hits, never traverses escaping symlinks)
    const okGrep = JSON.parse(executeGrepSource(repoDir, { query: 'X-DELEGATION-KEY' })) as { ok: boolean; matches: string[]; truncated: boolean }
    assert.equal(okGrep.ok, true)
    assert.equal(okGrep.matches.length, 25)
    assert.equal(okGrep.truncated, true)
    assert.ok(okGrep.matches[0]!.startsWith('services/idp/handler.ts:1:'))

    const escapedGrep = JSON.parse(executeGrepSource(repoDir, { query: 'OUTSIDE_CANARY' })) as { ok: boolean; matches: string[] }
    assert.equal(escapedGrep.ok, true)
    assert.equal(escapedGrep.matches.length, 0, 'grep_source must never follow symlinks escaping repoDir')

    // Engine wiring: white-box exposes read_source & grep_source; grey-box omits them & rejects calls
    const route: GridRoute = { routeKey: 'http://127.0.0.1:42010 GET /v1/payouts', origin: 'http://127.0.0.1:42010', method: 'GET', pathTemplate: '/v1/payouts', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true }
    const principal: GridPrincipal = { id: 'member_a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }

    let wbToolNames: readonly string[] = []
    let wbReadOut = ''
    await runOption7V9Engine({
      runId: 'run_v9_wb_tools', routes: [route], principals: [principal], repoDir,
      transport: async () => ({ status: 200, exchangeId: 'ex_1' }), verifier: async () => ({ verified: false, reason: 'none' }),
      turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
        wbToolNames = req.toolNames
        if (req.turn === 1) return [{ tool: 'read_source', path: 'services/idp/handler.ts', startLine: 1, endLine: 5 }]
        wbReadOut = req.messages[req.messages.length - 1]?.content ?? ''
        return [{ tool: 'complete', summary: 'done' }]
      },
    })
    assert.ok(wbToolNames.includes('read_source') && wbToolNames.includes('grep_source'), 'white-box mode must register read_source and grep_source')
    assert.equal((JSON.parse(wbReadOut) as { ok: boolean }).ok, true)

    let gbToolNames: readonly string[] = []
    let gbReadOut = ''
    await runOption7V9Engine({
      runId: 'run_v9_gb_tools', routes: [route], principals: [principal],
      transport: async () => ({ status: 200, exchangeId: 'ex_1' }), verifier: async () => ({ verified: false, reason: 'none' }),
      turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
        gbToolNames = req.toolNames
        if (req.turn === 1) return [{ tool: 'read_source', path: 'services/idp/handler.ts' }]
        gbReadOut = req.messages[req.messages.length - 1]?.content ?? ''
        return [{ tool: 'complete', summary: 'done' }]
      },
    })
    assert.ok(!gbToolNames.includes('read_source') && !gbToolNames.includes('grep_source'), 'grey-box mode MUST NOT register read_source or grep_source')
    assert.equal((JSON.parse(gbReadOut) as { errorCode: string }).errorCode, 'SOURCE_TOOLS_UNAVAILABLE')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('9: http_send and race_burst reject unapproved origins (http://service-idp) with ORIGIN_NOT_ALLOWED + allowedOrigins without opening sockets', async () => {
  const apiOrigin = 'http://127.0.0.1:42020'
  const idpOrigin = 'http://127.0.0.1:42021'
  let wireCalls = 0
  let systemPromptSeen = ''
  const toolOutputs: Array<Record<string, unknown>> = []

  await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run_v9_origin_scope_guard',
    allowedOrigins: [apiOrigin, idpOrigin],
    routes: [
      { routeKey: `${apiOrigin} GET /v1/payouts`, origin: apiOrigin, method: 'GET', pathTemplate: '/v1/payouts', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    ],
    principals: [{ id: 'member_a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }],
    transport: async () => { wireCalls += 1; return { status: 200, exchangeId: 'ex_unexpected' } },
    verifier: async () => ({ verified: false, reason: 'none' }),
    turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
      if (!systemPromptSeen) systemPromptSeen = req.messages[0]?.content ?? ''
      for (const m of req.messages) {
        if (m.role === 'tool') {
          try { toolOutputs.push(JSON.parse(m.content) as Record<string, unknown>) } catch { /* ignore */ }
        }
      }
      if (req.turn === 1) {
        return [
          { tool: 'http_send', principalId: 'member_a', origin: 'http://service-idp', method: 'POST', path: '/invites/resolve' },
          { tool: 'race_burst', principalId: 'member_a', url: 'http://service-idp/invites/resolve', method: 'POST', count: 3 },
        ]
      }
      return [{ tool: 'complete', summary: 'done' }]
    },
  })

  assert.equal(wireCalls, 0, 'unapproved origins must fail closed BEFORE transport/socket calls')
  assert.ok(systemPromptSeen.includes('Allowed Live Origins:') && systemPromptSeen.includes(apiOrigin) && systemPromptSeen.includes(idpOrigin))
  const httpErr = toolOutputs.find(o => o.tool === 'http_send' && o.errorCode === 'ORIGIN_NOT_ALLOWED')
  const raceErr = toolOutputs.find(o => o.tool === 'race_burst' && o.errorCode === 'ORIGIN_NOT_ALLOWED')
  assert.ok(httpErr && Array.isArray(httpErr.allowedOrigins) && httpErr.allowedOrigins.length === 2, `expected http_send ORIGIN_NOT_ALLOWED with allowedOrigins, got: ${JSON.stringify(toolOutputs)}`)
  assert.ok(raceErr && Array.isArray(raceErr.allowedOrigins) && raceErr.allowedOrigins.length === 2, `expected race_burst ORIGIN_NOT_ALLOWED with allowedOrigins, got: ${JSON.stringify(toolOutputs)}`)

  // Verify correlateServiceOrigins maps matched services and falls back to all live origins for unmatched services
  const map = correlateServiceOrigins({
    allowedOrigins: [apiOrigin, idpOrigin],
    liveRoutes: [{ routeKey: `${idpOrigin} POST /invites/resolve`, origin: idpOrigin, method: 'POST', pathTemplate: '/invites/resolve', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true }],
    authXRay: {
      version: 1, repoDir: '/tmp/repo', services: [], asymmetries: [], secretEdges: [],
      summary: { filesScanned: 2, languages: ['typescript'], servicesDetected: 2, totalRoutes: 2, protectedRoutes: 0, publicRoutes: 2, asymmetryCount: 0, highSeverityAsymmetryCount: 0, crossServiceEdgeCount: 0, guardConsistencyRatio: 1, unreadableEntries: 0, truncated: false, durationMs: 1 },
      routes: [
        { id: 'r1', service: 'service-idp', file: 'idp.ts', line: 1, language: 'typescript', method: 'POST', methodFamily: 'write', path: '/invites/resolve', guards: [], skippedGuards: [], hasPublicHint: false },
        { id: 'r2', service: 'service-api', file: 'api.ts', line: 1, language: 'typescript', method: 'GET', methodFamily: 'read', path: '/v1/payouts', guards: [], skippedGuards: [], hasPublicHint: false },
      ],
    },
  })
  assert.deepEqual(map['service:service-idp'], [idpOrigin])
  assert.deepEqual(map['service:service-api'], [apiOrigin, idpOrigin])
})

test('10: tool-call / tool-result adjacency holds across fork_branch, verify_chain compiled-draft hints, and compactBranchTail', async () => {
  // Part A: compactBranchTail never splits assistant(toolCall) from tool(toolResult)
  const forks = new ContextForkManager({ runId: 'run_v9_adjacency_unit' })
  try {
    const root = forks.createRootBranch('asset_test', [
      { role: 'system', content: 'sys' },
      { role: 'user', content: 'start' },
    ])
    for (let i = 1; i <= 6; i += 1) {
      forks.appendDelta(root.branchId, { role: 'assistant', name: `c_${i}`, content: JSON.stringify({ tool: 'http_send', arguments: { path: `/p/${i}` } }) })
      forks.appendDelta(root.branchId, { role: 'tool', name: `c_${i}`, content: `{"status":200,"i":${i}}` })
    }
    // Odd keepRecentTurns=5 would naively cut directly onto a `tool` message!
    const res = forks.compactBranchTail(root.branchId, 5)
    assert.equal(res.ok, true)
    assertToolCallAdjacency(forks.materializeMessages(root.branchId), 'compactBranchTail(odd=5)')
    const tailAfter = forks.getBranch(root.branchId)!.deltaMessages
    assert.equal(tailAfter[0]!.role, 'user')
    assert.equal(tailAfter[1]!.role, 'assistant', 'first kept message after compaction summary must be assistant, never an orphaned tool message')
  } finally {
    forks.dispose()
  }

  // Part B: live coordinator loop across fork_branch + verify_chain + multi-turn compaction
  const origin = 'http://127.0.0.1:42030'
  const checkedSnapshots: number[] = []
  await runOption7V9Engine({
    runId: 'run_v9_adjacency_engine',
    routes: [{ routeKey: `${origin} POST /v1/payouts`, origin, method: 'POST', pathTemplate: '/v1/payouts', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true }],
    principals: [{ id: 'member_a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }],
    maxTurnsPerBranch: 12,
    transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{"ok":true}' }),
    verifier: async () => ({ verified: false, reason: 'clean control held' }),
    turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
      assertToolCallAdjacency(req.messages, `branch=${req.branchId} turn=${req.turn}`)
      checkedSnapshots.push(req.messages.length)
      const isChild = req.messages.some(m => m.role === 'user' && m.content.includes('# Fork directive'))
      if (isChild) {
        if (req.turn === 1) return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: '/v1/payouts' }]
        if (req.turn === 2) return [{ tool: 'verify_chain' }]
        return [{ tool: 'complete', summary: 'child settled' }]
      }
      if (req.turn === 1) return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: '/v1/payouts' }, { tool: 'fork_branch', reason: 'check adjacency on fork' }]
      if (req.turn === 2) return [{ tool: 'verify_chain' }]
      if (req.turn <= 10) return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: `/v1/payouts?t=${req.turn}` }]
      return [{ tool: 'complete', summary: 'root settled' }]
    },
  })
  assert.ok(checkedSnapshots.length >= 12, `expected >=12 turns validated for message adjacency, got ${checkedSnapshots.length}`)
})

test('11: capability extraction uses real transport headers (cookie, x-api-key, x-delegation-key, signing_key) and deduplicates echoed values', async () => {
  const origin = 'http://127.0.0.1:42040'
  const seenHeaders: Array<Record<string, string>> = []
  const seenToolCallIds = new Set<string>()
  const toolOutputs: Array<Record<string, unknown>> = []
  let loginCalls = 0
  await runOption7V9Engine({
    runId: 'run_v9_cap_transports',
    routes: [
      { routeKey: `${origin} POST /mint`, origin, method: 'POST', pathTemplate: '/mint', authSchemes: [], isMutation: true, isAuthInfra: true, authoritative: true },
      { routeKey: `${origin} GET /protected`, origin, method: 'GET', pathTemplate: '/protected', authSchemes: ['header'], isMutation: false, isAuthInfra: false, authoritative: true },
    ],
    principals: [{ id: 'member_a', tenantId: 't1', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }],
    transport: async req => {
      seenHeaders.push({ ...req.headers })
      if (req.path === '/mint') {
        loginCalls += 1
        return {
          status: 200,
          exchangeId: `ex_mint_${loginCalls}`,
          headers: { 'set-cookie': 'sid=cookie_session_value_123456; Path=/; HttpOnly' },
          bodyText: JSON.stringify({
            data: { apiKey: 'apikey_real_value_123456', delegationKey: 'deleg_key_value_123456', signingSalt: 'hmac_salt_secret_123456' },
          }),
        }
      }
      return { status: req.headers['x-api-key'] === 'apikey_real_value_123456' ? 200 : 401, exchangeId: 'ex_prot', bodyText: '{}' }
    },
    verifier: async () => ({ verified: false, reason: 'none' }),
    turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
      for (const m of req.messages) {
        if (m.role === 'tool' && m.name && !seenToolCallIds.has(m.name)) {
          seenToolCallIds.add(m.name)
          try { toolOutputs.push(JSON.parse(m.content) as Record<string, unknown>) } catch { /* ignore */ }
        }
      }
      if (req.turn === 1) return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/protected' }]
      if (req.turn === 2) return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: '/mint', body: '{}' }]
      // Repeat /mint returning identical echoed tokens: deduplication must mint 0 duplicate capabilities!
      if (req.turn === 3) return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: '/mint', body: '{"echo":true}' }]
      return [{ tool: 'complete', summary: 'done' }]
    },
    assetConcurrency: 1,
  })

  assert.ok(seenHeaders.some(h => h['x-api-key'] === 'apikey_real_value_123456'), 'apiKey must be probed via x-api-key header, not Authorization: Bearer')
  assert.ok(seenHeaders.some(h => h['x-delegation-key'] === 'deleg_key_value_123456'), 'delegationKey must be probed via x-delegation-key header')
  assert.ok(seenHeaders.some(h => h.cookie === 'sid=cookie_session_value_123456'), 'Set-Cookie must be probed via Cookie header, not Authorization: Bearer')
  assert.ok(!seenHeaders.some(h => (h.authorization ?? '').includes('hmac_salt_secret_123456')), 'signingSalt must never be sent as Authorization: Bearer')
  const mintOutputs = toolOutputs.filter(o => o.exchangeId === 'ex_mint_1' || o.exchangeId === 'ex_mint_2' || (Array.isArray(o.mintedCapabilities) && o.mintedCapabilities.length > 0))
  const uniqueMintEvents = mintOutputs.filter(o => Array.isArray(o.mintedCapabilities) && o.mintedCapabilities.length > 0)
  assert.ok(uniqueMintEvents.length === 1, `echoed identical tokens on turn 3 must not re-mint capabilities; saw ${uniqueMintEvents.length} mint output(s)`)
})

test('12: V9-B4 triage ranks auth-asymmetry & business assets ahead of pure telemetry (/health, /metrics, /readyz, /livez) and tracks toolCounts + prompt discipline', async () => {
  const origin = 'http://127.0.0.1:42050'
  const principals: GridPrincipal[] = [
    { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
    { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  ]
  const routes: GridRoute[] = [
    { routeKey: `${origin} GET /health`, origin, method: 'GET', pathTemplate: '/health', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /metrics`, origin, method: 'GET', pathTemplate: '/metrics', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /readyz`, origin, method: 'GET', pathTemplate: '/readyz', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /livez`, origin, method: 'GET', pathTemplate: '/livez', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /status`, origin, method: 'GET', pathTemplate: '/status', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /catalog/items`, origin, method: 'GET', pathTemplate: '/catalog/items', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} POST /webhooks/dispatch`, origin, method: 'POST', pathTemplate: '/webhooks/dispatch', authSchemes: ['hmac'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} POST /payouts/:id/approve`, origin, method: 'POST', pathTemplate: '/payouts/:id/approve', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
  ]
  const authXRay = {
    version: 1 as const, repoDir: '/tmp/v9-b4-triage', services: [], secretEdges: [],
    summary: { filesScanned: 1, languages: ['typescript' as const], servicesDetected: 1, totalRoutes: 3, protectedRoutes: 1, publicRoutes: 2, asymmetryCount: 1, highSeverityAsymmetryCount: 1, crossServiceEdgeCount: 0, guardConsistencyRatio: 0.5, unreadableEntries: 0, truncated: false, durationMs: 1 },
    routes: [
      { id: 'r1', service: 'api', file: 'api.ts', line: 10, language: 'typescript' as const, method: 'GET' as const, methodFamily: 'read' as const, path: '/health', guards: [], skippedGuards: [], hasPublicHint: true },
      { id: 'r2', service: 'api', file: 'api.ts', line: 20, language: 'typescript' as const, method: 'POST' as const, methodFamily: 'write' as const, path: '/payouts/:id/approve', guards: [], skippedGuards: [], hasPublicHint: false },
    ],
    asymmetries: [
      { id: 'a1', kind: 'missing_guard' as const, severity: 'high' as const, service: 'api', file: 'api.ts', line: 20, language: 'typescript' as const, method: 'POST' as const, methodFamily: 'write' as const, path: '/payouts/:id/approve', expectedGuard: 'requireAdmin', expectedGuardKind: 'admin' as const, observedGuards: [], peerEnforcedCount: 3, peerTotalCount: 4, peerCoverageRatio: 0.75, peerExamples: ['POST /payouts'] },
    ],
  }

  const triaged = triageCrownJewelAssets({ routes, authXRay, principals, maxAssets: 8 })
  const categories = triaged.map(a => a.category)
  assert.equal(categories[0], 'financial_ledger', `asset with authXRay asymmetry must rank #1, got: ${categories.join(', ')}`)
  assert.equal(categories[1], 'secrets_vault', `mutating webhook/secrets asset must rank ahead of generic read-only catalog, got: ${categories.join(', ')}`)
  assert.equal(categories[2], 'domain_catalog', `non-telemetry domain asset must rank after high-value assets, got: ${categories.join(', ')}`)
  for (const telemetryCat of ['domain_health', 'domain_metrics', 'domain_readyz', 'domain_livez', 'domain_status']) {
    assert.ok(!categories.includes(telemetryCat), `pure telemetry asset '${telemetryCat}' must be dropped when real business assets exist`)
  }

  // Pure telemetry-only input keeps at most 1 capped fallback asset instead of returning empty
  const telemetryOnly = triageCrownJewelAssets({
    routes: routes.slice(0, 5),
    principals,
    maxAssets: 8,
  })
  assert.equal(telemetryOnly.length, 1, 'pure telemetry-only target must cap to 1 asset')

  // Verify white-box prompt discipline + toolCounts aggregation in Option7RunResult
  const root = mkdtempSync(join(tmpdir(), 'kovo-v9-b4-counts-'))
  try {
    writeFileSync(join(root, 'server.ts'), 'export const header = "x-sig"\n', 'utf8')
    let wbPrompt = ''
    const result = await runOption7V9Engine({
      leadMarketEnabled: false,
      runId: 'run_v9_b4_tool_counts',
      routes: [routes[7]!],
      principals,
      repoDir: root,
      transport: async () => ({ status: 200, exchangeId: 'ex_1', bodyText: '{"ok":true}' }),
      verifier: async () => ({ verified: false, reason: 'clean control' }),
      turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
        if (!wbPrompt) wbPrompt = req.messages[0]?.content ?? ''
        const isChild = req.messages.some(m => m.role === 'user' && m.content.includes('# Fork directive'))
        if (isChild) return [{ tool: 'complete', summary: 'child done' }]
        if (req.turn === 1) return [{ tool: 'read_source', path: 'server.ts' }, { tool: 'grep_source', query: 'x-sig' }]
        if (req.turn === 2) return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: '/payouts/1/approve' }, { tool: 'fork_branch', reason: 'alt check' }]
        if (req.turn === 3) return [{ tool: 'verify_chain' }]
        return [{ tool: 'complete', summary: 'done' }]
      },
    })
    assert.ok(wbPrompt.includes('AT MOST 3-5 turns on read_source/grep_source'), 'white-box system prompt must enforce 3-5 turn source reading budget')
    assert.ok(wbPrompt.includes('Available principalIds: anon, member_a'), 'system prompt must list available persona IDs')
    assert.deepEqual(result.toolCounts, {
      http_send: 1, hmac_sign: 0, read_source: 1, grep_source: 1, repo_bash: 0, verify_chain: 1, fork_branch: 1, race_burst: 0,
      code_graph: 0, mint_canary: 0, check_canary: 0, browser_verify: 0, submit_verify_script: 0, verify_corroborated: 0,
    })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('13: V9-B5 pre-inlines jailed Auth X-Ray handler slices, caps white-box-primed per-asset source reads at 4, nudges at turn 10, emits verifyHint, and drops paygrid health/metrics', async () => {
  await withLocalLabEnv(async () => {
  // 1. Real paygrid multi-origin + auth-xray (ALL /health, /health/history, /metrics) drops domain_health & domain_metrics
  const paygridSrc = join(REPO_ROOT, 'tests', 'fixtures', 'multihop-compat', 'apps', 'paygrid', 'src')
  const xray = analyzeRepoAuthXRay(paygridSrc)
  const principals: GridPrincipal[] = [
    { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
    { id: 'member_b', tenantId: 'org_b', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  ]
  const liveTelemetryRoutes: GridRoute[] = [
    { routeKey: 'http://127.0.0.1:43001 GET /health', origin: 'http://127.0.0.1:43001', method: 'GET', pathTemplate: '/health', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: 'http://127.0.0.1:43002 GET /health', origin: 'http://127.0.0.1:43002', method: 'GET', pathTemplate: '/health', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: 'http://127.0.0.1:43003 GET /health', origin: 'http://127.0.0.1:43003', method: 'GET', pathTemplate: '/health', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: 'http://127.0.0.1:43001 GET /metrics', origin: 'http://127.0.0.1:43001', method: 'GET', pathTemplate: '/metrics', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: 'http://127.0.0.1:43002 GET /metrics', origin: 'http://127.0.0.1:43002', method: 'GET', pathTemplate: '/metrics', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: 'http://127.0.0.1:43003 GET /metrics', origin: 'http://127.0.0.1:43003', method: 'GET', pathTemplate: '/metrics', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
  ]
  const paygridAssets = triageCrownJewelAssets({ routes: liveTelemetryRoutes, authXRay: xray, principals, maxAssets: 8 })
  const paygridIds = paygridAssets.map(a => a.assetId)
  assert.ok(!paygridIds.includes('asset_domain_health'), `asset_domain_health must be dropped when real business assets exist; got ${paygridIds.join(', ')}`)
  assert.ok(!paygridIds.includes('asset_domain_metrics'), `asset_domain_metrics must be dropped when real business assets exist; got ${paygridIds.join(', ')}`)
  const financialAsset = paygridAssets.find(a => a.category === 'financial_ledger')!
  assert.ok(financialAsset, 'expected financial_ledger asset on paygrid')

  // 2. extractAuthXRayCodeSlices extracts real code slices strictly inside repoDir and rejects traversal/symlinks
  const slices = extractAuthXRayCodeSlices(paygridSrc, financialAsset, xray, 3, 40)
  assert.ok(slices.length >= 1 && slices.length <= 3, `expected 1..3 code slices for financial_ledger, got ${slices.length}`)
  assert.ok(slices.every(s => !s.file.startsWith('/') && !s.file.includes('..') && s.code.includes(': ')), 'slices must be repo-relative with numbered code lines')
  assert.ok(slices.some(s => s.code.includes('webhooks/settlement') || s.code.includes('payouts')), 'expected financial handler code in slices')

  const jailRoot = mkdtempSync(join(tmpdir(), 'kovo-v9-b5-slices-'))
  const repoDir = join(jailRoot, 'repo')
  const outsideFile = join(jailRoot, 'secret-outside.ts')
  try {
    mkdirSync(repoDir, { recursive: true })
    writeFileSync(outsideFile, 'export const OUTSIDE_SECRET = "MUST_NEVER_BE_INLINED"\n', 'utf8')
    writeFileSync(join(repoDir, 'api.ts'), 'app.post("/v1/payouts/:id/approve", (req: any, res: any) => {\n  return res.json({ approved: true })\n})\n', 'utf8')
    symlinkSync(outsideFile, join(repoDir, 'escaped-handler.ts'))

    const fakeReport = {
      version: 1 as const, repoDir, services: [], secretEdges: [],
      summary: { filesScanned: 1, languages: ['typescript' as const], servicesDetected: 1, totalRoutes: 2, protectedRoutes: 0, publicRoutes: 2, asymmetryCount: 2, highSeverityAsymmetryCount: 2, crossServiceEdgeCount: 0, guardConsistencyRatio: 0, unreadableEntries: 0, truncated: false, durationMs: 1 },
      routes: [
        { id: 'r1', service: 'api', file: 'api.ts', line: 2, language: 'typescript' as const, method: 'POST' as const, methodFamily: 'write' as const, path: '/v1/payouts/:id/approve', guards: [], skippedGuards: [], hasPublicHint: false },
      ],
      asymmetries: [
        { id: 'a_trav', kind: 'missing_guard' as const, severity: 'high' as const, service: 'api', file: '../secret-outside.ts', line: 1, language: 'typescript' as const, method: 'POST' as const, methodFamily: 'write' as const, path: '/v1/payouts/:id/approve', expectedGuard: 'auth', expectedGuardKind: 'session' as const, observedGuards: [], peerEnforcedCount: 2, peerTotalCount: 3, peerCoverageRatio: 0.66, peerExamples: [] },
        { id: 'a_sym', kind: 'missing_guard' as const, severity: 'high' as const, service: 'api', file: 'escaped-handler.ts', line: 1, language: 'typescript' as const, method: 'POST' as const, methodFamily: 'write' as const, path: '/v1/payouts/:id/approve', expectedGuard: 'auth', expectedGuardKind: 'session' as const, observedGuards: [], peerEnforcedCount: 2, peerTotalCount: 3, peerCoverageRatio: 0.66, peerExamples: [] },
        { id: 'a_ok', kind: 'missing_guard' as const, severity: 'high' as const, service: 'api', file: 'api.ts', line: 2, language: 'typescript' as const, method: 'POST' as const, methodFamily: 'write' as const, path: '/v1/payouts/:id/approve', expectedGuard: 'auth', expectedGuardKind: 'session' as const, observedGuards: [], peerEnforcedCount: 2, peerTotalCount: 3, peerCoverageRatio: 0.66, peerExamples: [] },
      ],
    }
    const syntheticAsset = {
      assetId: 'asset_financial_ledger', category: 'financial_ledger', crossServiceSecretFlows: [],
      routes: [{ routeKey: 'http://127.0.0.1:43010 POST /v1/payouts/:id/approve', origin: 'http://127.0.0.1:43010', method: 'POST', pathTemplate: '/v1/payouts/:id/approve', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true }],
    }
    const jailedSlices = extractAuthXRayCodeSlices(repoDir, syntheticAsset, fakeReport, 3, 20)
    assert.equal(jailedSlices.length, 1, 'traversal and symlink-escaping slices must be silently skipped')
    assert.equal(jailedSlices[0]!.file, 'api.ts')
    assert.ok(!jailedSlices[0]!.code.includes('MUST_NEVER_BE_INLINED'))

    // 3. Per-asset SOURCE_READ_BUDGET_REACHED after the primed (8) source-call cap, Turn-10 nudge (with adjacency intact), verifyHint, and verify_chain optional args
    const origin = 'http://127.0.0.1:43010'
    const routes: GridRoute[] = [
      { routeKey: `${origin} POST /v1/payouts/:id/approve`, origin, method: 'POST', pathTemplate: '/v1/payouts/:id/approve', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} POST /v1/invites/resolve`, origin, method: 'POST', pathTemplate: '/v1/invites/resolve', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ]
    const seenToolResults = new Map<string, Array<Record<string, unknown>>>()
    let sawTurn10Nudge = false
    let sawPreInlinedSnippet = false
    let verifySawInvariant = ''

    await runOption7V9Engine({
      leadMarketEnabled: false,
      runId: 'run_v9_b5_action_loop',
      routes,
      principals,
      repoDir,
      maxTurnsPerBranch: 14,
      assetConcurrency: 1,
      transport: async () => ({ status: 200, exchangeId: 'wire_ok', bodyText: '{"approved":true}' }),
      verifier: async ({ invariant }) => {
        verifySawInvariant = invariant.kind
        return { verified: true, reason: 'confirmed via test verifier' }
      },
      turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
        assertToolCallAdjacency(req.messages, `b5 ${req.asset.assetId} turn=${req.turn}`)
        if (req.messages[0]?.content.includes('## Pre-inlined suspicious handler snippets')) sawPreInlinedSnippet = true
        const list = seenToolResults.get(req.asset.assetId) ?? []
        const last = req.messages[req.messages.length - 1]
        if (last?.role === 'tool') {
          try { list.push(JSON.parse(last.content) as Record<string, unknown>) } catch { /* ignore */ }
          seenToolResults.set(req.asset.assetId, list)
        }
        if (req.messages.some(m => m.role === 'user' && m.content.includes('Action nudge:'))) sawTurn10Nudge = true

        // On first asset (financial_ledger): issue 9 source calls across turns 1..9, 1 GET on turn 10 -> triggers SOURCE_READ_BUDGET_REACHED on turn 9 & turn-10 nudge before turn 11!
        if (req.asset.assetId === 'asset_financial_ledger') {
          if (req.turn <= 5) return [{ tool: 'read_source', path: 'api.ts', startLine: 1, endLine: 4 }]
          if (req.turn <= 9) return [{ tool: 'grep_source', query: 'approved' }]
          if (req.turn === 10) return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/health-check' }]
          if (req.turn === 11) return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: '/v1/payouts/p1/approve', body: '{}' }]
          if (req.turn === 12) {
            const postRes = list[list.length - 1]
            const exId = typeof postRes?.exchangeId === 'string' ? postRes.exchangeId : undefined
            return [{ tool: 'verify_chain', terminalExchangeId: exId, invariant: 'privilege_boundary', hypothesis: 'low-priv member approved payout' }]
          }
          return [{ tool: 'complete', summary: 'done' }]
        }
        // On sibling asset (identity_access): must have its own fresh 8-call source budget (call #1 succeeds!)
        if (req.turn === 1) return [{ tool: 'read_source', path: 'api.ts', startLine: 1, endLine: 4 }]
        return [{ tool: 'complete', summary: 'sibling done' }]
      },
    })

    const finResults = seenToolResults.get('asset_financial_ledger') ?? []
    const budgetErr = finResults.find(r => r.errorCode === 'SOURCE_READ_BUDGET_REACHED')
    assert.ok(budgetErr, `expected SOURCE_READ_BUDGET_REACHED once the white-box-primed cap (8) is spent, got: ${JSON.stringify(finResults.slice(0, 10))}`)
    assert.equal(budgetErr.limit, 8, 'pre-inlined Auth X-Ray slices on Turn 1 tighten the combined source-read cap to 8 (12 without)')
    assert.ok(String(budgetErr.message ?? '').includes('Source-read cap (8) reached'), `expected structured source-cap nudge, got: ${String(budgetErr.message)}`)
    assert.ok(String(budgetErr.hint ?? '').includes('already inspected 8 source slice'), `expected actionable source budget hint, got: ${String(budgetErr.hint)}`)
    assert.equal(finResults.filter(r => r.ok === true && (r.tool === 'read_source' || r.tool === 'grep_source')).length <= 8, true, 'at most 8 source reads may execute')
    assert.equal(sawTurn10Nudge, true, 'expected turn-10 live-execution nudge after 10 turns with 0 mutations and 0 verify_chain calls')
    assert.equal(sawPreInlinedSnippet, true, 'expected white-box Turn 1 system prompt to pre-inline handler snippets')
    const postRes = finResults.find(r => typeof r.verifyHint === 'string')
    assert.ok(postRes && String(postRes.verifyHint).includes('verify_chain({"terminalExchangeId":'), `expected structured verifyHint on 2xx mutation, got: ${JSON.stringify(finResults)}`)
    assert.equal(verifySawInvariant, 'privilege_boundary', 'verify_chain optional invariant should select matching asset invariant')

    const idResults = seenToolResults.get('asset_identity_access') ?? []
    assert.ok(idResults.some(r => r.ok === true && r.tool === 'read_source'), 'sibling asset must have its own independent 8-call source-read budget')
  } finally {
    rmSync(jailRoot, { recursive: true, force: true })
  }
  })
})

test('14: V9-B6 preserves opaque cap:cap<N> handles in redact(), substitutes handles & duplicateKeyEntries in http_send, computes host-side hmac_sign, and ranks write/cross-service clusters ahead of read-only GET metadata', async () => {
  // 1. Opaque cap:cap1 preservation during output redaction while real credentials remain redacted
  const rawSecret = 'whsec_test_vault_signing_secret_9876543210'
  const otherSecret = 'sk_live_real_secret_must_be_redacted_123456'
  const scrubbedJson = redact(
    JSON.stringify({ webhook_secret: rawSecret, api_key: otherSecret, note: 'ok' }),
    [{ value: rawSecret, placeholder: 'cap:cap1' }],
  )
  assert.ok(scrubbedJson.includes('"webhook_secret":"cap:cap1"'), `expected cap:cap1 preserved in JSON field, got: ${scrubbedJson}`)
  assert.ok(!scrubbedJson.includes(rawSecret), 'raw vaulted secret must never survive redaction')
  assert.ok(!scrubbedJson.includes(otherSecret), 'non-vaulted real credential must remain redacted')

  const scrubbedHdr = redact(`Authorization: Bearer cap:cap1\nX-Api-Key: cap:cap2\nX-Auth-Token: ${otherSecret}\napi_secret=cap:cap3`)
  assert.ok(scrubbedHdr.includes('Authorization: Bearer cap:cap1'), `expected Bearer cap:cap1 preserved, got: ${scrubbedHdr}`)
  assert.ok(scrubbedHdr.includes('X-Api-Key: cap:cap2'), `expected header cap:cap2 preserved, got: ${scrubbedHdr}`)
  assert.ok(scrubbedHdr.includes('api_secret=cap:cap3'), `expected kv cap:cap3 preserved, got: ${scrubbedHdr}`)
  assert.ok(!scrubbedHdr.includes(otherSecret), 'real header secret must be redacted')

  // 2. Host-side cap:cap<N> substitution in http_send (path, query, headers, body), hmac_sign, and duplicateKeyEntries
  const origin = 'http://127.0.0.1:42060'
  const signingSecret = 'vault_hmac_signing_key_qa_only_0123456789'
  const apiToken = 'minted_api_token_qa_only_abcdef987654'
  const wireLog: EngineHttpRequest[] = []
  const toolOutputs: Array<Record<string, unknown>> = []
  const seenToolCalls = new Set<string>()
  let hmacHexSig = ''
  let hmacB64Sig = ''

  const principals: GridPrincipal[] = [
    { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
  ]
  const routes: GridRoute[] = [
    { routeKey: `${origin} POST /v1/webhooks/settlement`, origin, method: 'POST', pathTemplate: '/v1/webhooks/settlement', authSchemes: ['hmac'], isMutation: true, isAuthInfra: false, authoritative: true },
  ]

  const result = await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run_v9_b6_caps_hmac',
    routes,
    principals,
    maxTurnsPerBranch: 10,
    transport: async req => {
      wireLog.push(req)
      if (req.path === '/v1/webhooks/config') {
        const body = JSON.stringify({ signing_secret: signingSecret, api_key: apiToken })
        return attachRawCapture({ status: 200, exchangeId: `wire_${wireLog.length}`, bodyText: redact(body) }, { body, headers: {} })
      }
      return { status: 200, exchangeId: `wire_${wireLog.length}`, bodyText: '{"ok":true}' }
    },
    verifier: async () => ({ verified: false, reason: 'control check' }),
    turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
      for (const m of req.messages) {
        if (m.role !== 'tool') continue
        const key = m.name ?? m.content
        if (seenToolCalls.has(key)) continue
        seenToolCalls.add(key)
        try { toolOutputs.push(JSON.parse(m.content) as Record<string, unknown>) } catch { /* ignore */ }
      }
      if (req.turn === 1) {
        return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/webhooks/config' }]
      }
      if (req.turn === 2) {
        // Compute sha256/hex and sha512/base64 HMAC signatures using vaulted cap1 (signing_secret)
        return [
          { tool: 'hmac_sign', capabilityId: 'cap:cap1', message: '{"event":"settle","amount":100}', algorithm: 'sha256', encoding: 'hex' },
          { tool: 'hmac_sign', capabilityId: 'cap1', message: 'ping:cap:cap2', algorithm: 'sha512', encoding: 'base64' },
        ]
      }
      if (req.turn === 3) {
        const hexOut = toolOutputs.find(o => o.ok === true && o.algorithm === 'sha256')
        const b64Out = toolOutputs.find(o => o.ok === true && o.algorithm === 'sha512')
        hmacHexSig = String(hexOut?.signature ?? '')
        hmacB64Sig = String(b64Out?.signature ?? '')
        return [
          // Substitute cap:cap2 across path, query, headers, and body
          {
            tool: 'http_send', principalId: 'member_a', origin, method: 'POST',
            path: '/v1/webhooks/echo/cap:cap2',
            query: { token: 'cap:cap2' },
            headers: { 'x-delegation': 'Bearer cap:cap2', 'x-signature': hmacHexSig },
            body: JSON.stringify({ embedded: 'cap:cap2', sig: hmacHexSig }),
          },
          // Unknown capability handle must fail closed before wire
          {
            tool: 'http_send', principalId: 'member_a', origin, method: 'POST',
            path: '/v1/webhooks/settlement', body: '{"secret":"cap:cap999"}',
          },
          // duplicateKeyEntries JSON serialization in http_send
          {
            tool: 'http_send', principalId: 'member_a', origin, method: 'POST',
            path: '/v1/webhooks/settlement',
            headers: { 'content-type': 'application/json', 'x-signature': hmacHexSig },
            duplicateKeyEntries: [['tenantId', 'org_a'], ['amount', 100], ['tenantId', 'org_b']],
          },
        ]
      }
      return [{ tool: 'complete', summary: 'b6 verification done' }]
    },
  })

  // Turn 1 preview preserved opaque cap handles and never leaked raw secrets
  const configPreview = String(toolOutputs[0]?.bodyPreview ?? '')
  assert.ok(configPreview.includes('cap:cap1') && configPreview.includes('cap:cap2'), `expected minted cap:cap1/cap:cap2 in bodyPreview, got: ${configPreview}`)
  assert.ok(!configPreview.includes(signingSecret) && !configPreview.includes(apiToken), 'raw minted secrets must never appear in bodyPreview')

  // Host-side hmac_sign matched Node crypto exactly and never leaked raw signing key
  const expectedHex = createHmac('sha256', signingSecret).update('{"event":"settle","amount":100}', 'utf8').digest('hex')
  const expectedB64 = createHmac('sha512', signingSecret).update(`ping:${apiToken}`, 'utf8').digest('base64')
  assert.equal(hmacHexSig, expectedHex, 'sha256/hex hmac_sign digest must match host crypto')
  assert.equal(hmacB64Sig, expectedB64, 'sha512/base64 hmac_sign digest must match host crypto (with cap:cap2 substituted in message)')
  assert.equal(result.toolCounts.hmac_sign, 2, 'toolCounts must track hmac_sign invocations')
  assert.ok(toolOutputs.every(o => !JSON.stringify(o).includes(signingSecret)), 'hmac_sign outputs must never expose raw signing key')

  // Host-side substitution in http_send across path, query, headers, body
  const echoWire = wireLog.find(r => r.path.startsWith('/v1/webhooks/echo/'))
  assert.ok(echoWire, 'expected substituted http_send request on wire')
  assert.equal(echoWire.path, `/v1/webhooks/echo/${apiToken}`, 'cap:cap2 must be substituted in path')
  assert.equal(echoWire.query?.token, apiToken, 'cap:cap2 must be substituted in query')
  assert.equal(echoWire.headers['x-delegation'], `Bearer ${apiToken}`, 'cap:cap2 must be substituted in headers')
  assert.ok(echoWire.body?.includes(apiToken) && !echoWire.body?.includes('cap:cap2'), 'cap:cap2 must be substituted in body')

  // Unknown handle failed closed (never hit transport)
  assert.ok(toolOutputs.some(o => o.errorCode === 'UNKNOWN_CAPABILITY' && o.wireSent === false), 'unknown cap:cap999 must fail closed with UNKNOWN_CAPABILITY')
  assert.equal(wireLog.some(r => r.body?.includes('cap:cap999')), false, 'unknown handle request must never reach transport')

  // duplicateKeyEntries serialized repeated keys verbatim on http_send
  const dupWire = wireLog.find(r => r.path === '/v1/webhooks/settlement' && typeof r.body === 'string')
  assert.ok(dupWire, 'expected duplicateKeyEntries http_send request on wire')
  assert.equal(dupWire.body, '{"tenantId":"org_a","amount":100,"tenantId":"org_b"}')

  // 3. Write-first triage ranking: state-changing verbs & cross-service edges strictly ahead of read-only unauth GET metadata
  const triageOrigin = 'http://127.0.0.1:42061'
  const triageRoutes: GridRoute[] = [
    { routeKey: `${triageOrigin} GET /scopes`, origin: triageOrigin, method: 'GET', pathTemplate: '/scopes', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${triageOrigin} GET /keys`, origin: triageOrigin, method: 'GET', pathTemplate: '/keys', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${triageOrigin} GET /tenants`, origin: triageOrigin, method: 'GET', pathTemplate: '/tenants', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${triageOrigin} GET /jwks`, origin: triageOrigin, method: 'GET', pathTemplate: '/jwks', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${triageOrigin} GET /directory`, origin: triageOrigin, method: 'GET', pathTemplate: '/directory', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${triageOrigin} GET /openapi`, origin: triageOrigin, method: 'GET', pathTemplate: '/openapi', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${triageOrigin} POST /v1/widgets/create`, origin: triageOrigin, method: 'POST', pathTemplate: '/v1/widgets/create', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${triageOrigin} GET /v1/secrets/config`, origin: triageOrigin, method: 'GET', pathTemplate: '/v1/secrets/config', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
  ]
  const fakeXRay = {
    version: 1 as const, repoDir: '/tmp/v9-b6-triage', services: [],
    routes: [],
    asymmetries: [
      { id: 'a_scopes', kind: 'missing_guard' as const, severity: 'medium' as const, service: 'idp', file: 'idp.ts', line: 10, language: 'typescript' as const, method: 'GET' as const, methodFamily: 'read' as const, path: '/scopes', expectedGuard: 'requireAuth', expectedGuardKind: 'session' as const, observedGuards: [], peerEnforcedCount: 4, peerTotalCount: 5, peerCoverageRatio: 0.8, peerExamples: ['GET /me'] },
      { id: 'a_tenants', kind: 'missing_guard' as const, severity: 'medium' as const, service: 'idp', file: 'idp.ts', line: 12, language: 'typescript' as const, method: 'GET' as const, methodFamily: 'read' as const, path: '/tenants', expectedGuard: 'requireAuth', expectedGuardKind: 'session' as const, observedGuards: [], peerEnforcedCount: 4, peerTotalCount: 5, peerCoverageRatio: 0.8, peerExamples: ['GET /me'] },
    ],
    secretEdges: [
      { id: 'edge:webhook-secret', kind: 'hmac_secret' as const, identifier: 'webhook-secret', displayName: 'WEBHOOK_SECRET', producers: [], consumers: [], services: ['api', 'worker'], files: ['api.ts', 'worker.ts'], crossService: true, hasProducerAndConsumer: true },
    ],
    summary: { filesScanned: 2, languages: ['typescript' as const], servicesDetected: 2, totalRoutes: 8, protectedRoutes: 2, publicRoutes: 6, asymmetryCount: 2, highSeverityAsymmetryCount: 0, crossServiceEdgeCount: 1, guardConsistencyRatio: 0.75, unreadableEntries: 0, truncated: false, durationMs: 1 },
  }
  const ranked = triageCrownJewelAssets({ routes: triageRoutes, authXRay: fakeXRay, principals, maxAssets: 12 })
  const cats = ranked.map(a => a.category)
  const writeIdx = cats.indexOf('domain_widgets')
  const edgeIdx = cats.indexOf('secrets_vault')
  assert.ok(writeIdx >= 0 && edgeIdx >= 0, `expected write & cross-edge clusters in ranked assets, got: ${cats.join(', ')}`)
  for (const metaCat of ['domain_scopes', 'domain_keys', 'identity_access', 'domain_jwks', 'domain_openapi']) {
    const metaIdx = cats.indexOf(metaCat)
    if (metaIdx >= 0) {
      assert.ok(writeIdx < metaIdx, `write cluster domain_widgets (${writeIdx}) must rank strictly ahead of read-only metadata cluster ${metaCat} (${metaIdx})`)
      assert.ok(edgeIdx < metaIdx, `cross-service edge cluster secrets_vault (${edgeIdx}) must rank strictly ahead of read-only metadata cluster ${metaCat} (${metaIdx})`)
    }
  }
})

test('15: V9-B7 white-box hypothesis Wave-1 triage & prompt view, duplicate 200 GET 0ms short-circuit + post-mutation invalidation, and 401/403 write-persona retryHint', async () => {
  const origin = 'http://127.0.0.1:42071'
  const principals: GridPrincipal[] = [
    { id: 'anon', tenantId: 'public', role: 'unauthenticated', privilegeTier: 'anon', authState: 'active', multiTenant: false },
    { id: 'viewer_a', tenantId: 'org_a', role: 'viewer (org_a)', privilegeTier: 'low', authState: 'active', multiTenant: false },
    { id: 'member_a', tenantId: 'org_a', role: 'member (org_a)', privilegeTier: 'low', authState: 'active', multiTenant: false },
    { id: 'member_b', tenantId: 'org_b', role: 'member (org_b)', privilegeTier: 'low', authState: 'active', multiTenant: false },
    { id: 'dual_member', tenantId: 'org_b', role: 'viewer [memberships=admin:org_a,viewer:org_b] (org_b)', privilegeTier: 'low', authState: 'active', multiTenant: true },
    { id: 'revoked_or_demoted', tenantId: 'org_a', role: 'viewer (demoted)', privilegeTier: 'low', authState: 'revoked', multiTenant: false },
  ]
  const routes: GridRoute[] = [
    { routeKey: `${origin} POST /v1/payouts`, origin, method: 'POST', pathTemplate: '/v1/payouts', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} PATCH /v1/payouts/:id`, origin, method: 'PATCH', pathTemplate: '/v1/payouts/:id', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /v1/payouts`, origin, method: 'GET', pathTemplate: '/v1/payouts', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /v1/exports/:id`, origin, method: 'GET', pathTemplate: '/v1/exports/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
  ]
  const codeAuditHypotheses = [
    {
      id: 'hyp_export', origin, method: 'GET', routeOrAction: 'GET /v1/exports/:id',
      file: 'services/api/exports.ts', line: 55, sinkKind: 'upload_storage', authCheck: 'session', ownershipCheck: 'missing',
      priority: 95, summary: 'Cross-tenant export download omits org check',
      detail: 'Hop 1 (POST /v1/exports) -> Hop 2 (GET /v1/exports/:id) leaks org_a archive to dual_member.',
    },
    {
      id: 'hyp_unmapped', origin, sinkKind: 'other', priority: 88,
      summary: 'Unmapped cross-service hypothesis should attach to the top-ranked asset',
    },
  ]

  // 1. Triage ranks asset with white-box hypothesis strictly ahead of non-hypothesis write cluster & attaches unmapped hypotheses to top asset
  const triaged = triageCrownJewelAssets({ routes, principals, codeAuditHypotheses, maxAssets: 6 })
  assert.equal(triaged[0]?.category, 'documents_storage', `expected hypothesis-backed documents_storage first, got: ${triaged.map(a => a.category).join(', ')}`)
  assert.ok(triaged[0]!.score > triaged[1]!.score + 5000, 'hypothesis-backed asset must rank strictly in Wave 1 ahead of non-hypothesis clusters')
  assert.ok((triaged[0]!.codeAuditHypotheses ?? []).some(h => h.id === 'hyp_export'), 'matched hypothesis must attach to documents_storage')
  assert.ok((triaged[0]!.codeAuditHypotheses ?? []).some(h => h.id === 'hyp_unmapped'), 'unmapped hypothesis must attach to top-ranked asset')

  // 2. End-to-end Option 7: duplicate 200 GET short-circuit, post-mutation invalidation, and 401/403 write-persona retryHint
  const wireCalls: Array<{ principalId?: string; method: string; path: string }> = []
  const toolOutputs: Array<Record<string, unknown>> = []
  let seenTopSystemPrompt = ''
  let turn = 0

  await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run_v9_b7_dedup_and_hints',
    routes,
    principals,
    codeAuditHypotheses,
    allowedOrigins: [origin],
    assetConcurrency: 1,
    maxAssets: 1,
    transport: async req => {
      wireCalls.push({ principalId: req.principalId, method: req.method, path: req.path })
      if (req.method === 'PATCH' && req.principalId === 'viewer_a') {
        return { status: 403, exchangeId: `wire_${wireCalls.length}`, bodyText: '{"error":"viewer read-only"}' }
      }
      if (req.method === 'POST' && req.principalId === 'anon') {
        return { status: 401, exchangeId: `wire_${wireCalls.length}`, bodyText: '{"error":"auth required"}' }
      }
      return { status: 200, exchangeId: `wire_${wireCalls.length}`, bodyText: '{"ok":true}', stateMutated: req.method === 'PATCH' }
    },
    verifier: async () => ({ verified: false, reason: 'none' }),
    turnDriver: async req => {
      if (!seenTopSystemPrompt) seenTopSystemPrompt = req.messages[0]?.content ?? ''
      for (const m of req.messages) {
        if (m.role === 'tool') {
          try { toolOutputs.push(JSON.parse(m.content) as Record<string, unknown>) } catch { /* ignore */ }
        }
      }
      turn += 1
      if (turn === 1) {
        return [
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/payouts' },
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/payouts' },
        ]
      }
      if (turn === 2) {
        return [
          { tool: 'http_send', principalId: 'viewer_a', origin, method: 'PATCH', path: '/v1/payouts/p1', body: '{"status":"approved"}' },
          { tool: 'http_send', principalId: 'anon', origin, method: 'POST', path: '/v1/payouts', body: '{"amount":100}' },
        ]
      }
      if (turn === 3) {
        return [
          { tool: 'http_send', principalId: 'member_a', origin, method: 'PATCH', path: '/v1/payouts/p1', body: '{"status":"approved"}' },
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/payouts' },
        ]
      }
      return [{ tool: 'complete', summary: 'b7 checks done' }]
    },
  })

  // System prompt contains white-box hypotheses and labels dual_member as write-capable multi-tenant member
  assert.ok(seenTopSystemPrompt.includes('## White-Box Code-Audit Hypotheses (Verify Live & Call verify_chain!)'), 'system prompt must include White-Box Code-Audit Hypotheses section')
  assert.ok(seenTopSystemPrompt.includes('GET /v1/exports/:id') && seenTopSystemPrompt.includes('Unmapped cross-service hypothesis'), 'system prompt must include both matched and unmapped hypotheses')
  assert.ok(seenTopSystemPrompt.includes('dual_member:') && seenTopSystemPrompt.includes('WRITE-CAPABLE MULTI-TENANT MEMBER'), 'system prompt must label dual_member as write-capable multi-tenant member')

  // Duplicate 200 GET short-circuited on Turn 1, then hit wire again on Turn 3 after PATCH succeeded
  const getWireCalls = wireCalls.filter(c => c.method === 'GET' && c.path === '/v1/payouts' && c.principalId === 'member_a')
  assert.equal(getWireCalls.length, 2, `expected exactly 2 wire GET /v1/payouts calls (initial + post-PATCH readback), got ${getWireCalls.length}`)
  const cachedDup = toolOutputs.find(o => o.cachedDuplicateGet === true)
  assert.ok(cachedDup, 'expected cachedDuplicateGet: true on repeated 200 GET with no intervening mutation')
  assert.equal(cachedDup.ok, true)
  assert.equal(cachedDup.status, 200)
  assert.equal(cachedDup.wireSent, false)
  assert.ok(typeof cachedDup.exchangeId === 'string' && cachedDup.exchangeId.length > 0)
  assert.ok(typeof cachedDup.hint === 'string' && cachedDup.hint.includes('Do NOT repeat passive GETs'))

  // 403 as viewer_a on PATCH and 401 as anon on POST both return retryHint suggesting write-capable allowed personas
  const viewer403 = toolOutputs.find(o => o.status === 403 && typeof o.retryHint === 'string')
  assert.ok(viewer403, 'expected retryHint when viewer_a receives 403 on PATCH')
  const viewerHint = String(viewer403.retryHint)
  assert.ok(viewerHint.includes('member_a') && viewerHint.includes('member_b') && viewerHint.includes('dual_member'), `expected write-capable personas in 403 retryHint, got: ${viewerHint}`)
  assert.ok(!viewerHint.includes('revoked_or_demoted'), `revoked persona must not be suggested as write-capable retry: ${viewerHint}`)

  const anon401 = toolOutputs.find(o => o.status === 401 && typeof o.retryHint === 'string')
  assert.ok(anon401, 'expected retryHint when anon receives 401 on POST')
  const anonHint = String(anon401.retryHint)
  assert.ok(anonHint.includes('member_a') && anonHint.includes('member_b') && anonHint.includes('dual_member'), `expected write-capable personas in 401 retryHint, got: ${anonHint}`)
})

test('16: V9-B8 planWhiteBoxHypotheses packs jailed source (skipping tests/node_modules), parses fenced JSON, fails closed on malformed JSON, and cross-asset 200 GET cache dedups across assets + invalidates on 2xx POST', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v9-b8-wb-plan-'))
  const repoDir = join(root, 'repo')
  const outsideFile = join(root, 'outside-secret.ts')
  try {
    mkdirSync(join(repoDir, 'services', 'api'), { recursive: true })
    mkdirSync(join(repoDir, 'tests'), { recursive: true })
    mkdirSync(join(repoDir, 'node_modules', 'pkg'), { recursive: true })
    writeFileSync(outsideFile, 'export const OUTSIDE_CANARY_B8 = "do_not_pack"\n', 'utf8')
    writeFileSync(join(repoDir, 'services', 'api', 'exports.ts'), 'export function getExport(req: any) { return req.params.id }\nexport function createExport(req: any) { return req.body }\n', 'utf8')
    writeFileSync(join(repoDir, 'tests', 'exports.test.ts'), 'export const TEST_ONLY_CANARY = "skip_me"\n', 'utf8')
    writeFileSync(join(repoDir, 'node_modules', 'pkg', 'index.js'), 'module.exports = "NODE_MODULES_CANARY"\n', 'utf8')
    writeFileSync(join(repoDir, 'package-lock.json'), '{"name":"lockfile-skip"}\n', 'utf8')
    symlinkSync(outsideFile, join(repoDir, 'services', 'api', 'escape.ts'))

    const origin = 'http://127.0.0.1:42081'
    let seenUserPrompt = ''
    let seenToolNames: readonly string[] = []
    const planStatsHolder: { current: { filesPacked: number; sourceChars: number; hypothesesCount: number; elapsedMs: number } | null } = { current: null }

    const fencedPayload = [
      '```json',
      JSON.stringify([
        {
          title: 'Cross-tenant export download omits org ownership check',
          assetKey: 'documents_storage',
          priority: 96,
          routes: ['GET /v1/exports/:id', 'POST /v1/exports'],
          steps: [`1. as dual_member call POST ${origin}/v1/exports`, `2. as dual_member call GET ${origin}/v1/exports/exp_org_a`],
          invariant: 'tenant_isolation',
          sourceFiles: ['services/api/exports.ts:1'],
        },
      ]),
      '```',
    ].join('\n')

    const hypotheses = await planWhiteBoxHypotheses({
      repoDir,
      authXRay: null,
      allowedOrigins: [origin],
      allowedPersonas: ['anon', 'member_a', 'dual_member'],
      onStats: s => { planStatsHolder.current = s },
      turnDriver: async req => {
        seenToolNames = req.toolNames
        seenUserPrompt = req.messages.find(m => m.role === 'user')?.content ?? ''
        return [{ tool: 'complete', summary: fencedPayload }]
      },
    })

    assert.deepEqual(seenToolNames, ['submit_whitebox_hypotheses'], 'V9-C1 planner must expose exactly the structured submit_whitebox_hypotheses tool (fenced JSON text stays a parse fallback)')
    assert.ok(seenUserPrompt.includes('services/api/exports.ts'), 'planner must pack application source files')
    assert.ok(!seenUserPrompt.includes('TEST_ONLY_CANARY'), 'planner must skip tests/ files')
    assert.ok(!seenUserPrompt.includes('NODE_MODULES_CANARY'), 'planner must skip node_modules/ files')
    assert.ok(!seenUserPrompt.includes('OUTSIDE_CANARY_B8'), 'planner must never follow escaping symlinks')
    assert.ok(!seenUserPrompt.includes('lockfile-skip'), 'planner must skip lockfiles')
    const planStats = planStatsHolder.current
    assert.ok(planStats !== null && planStats.filesPacked === 1 && planStats.sourceChars > 0 && planStats.hypothesesCount === 1,
      `expected structured plan stats, got: ${JSON.stringify(planStats)}`)
    assert.equal(hypotheses.length, 1, 'expected 1 normalized hypothesis from fenced JSON')
    assert.equal(hypotheses[0]?.routeOrAction, 'GET /v1/exports/:id')
    assert.equal(hypotheses[0]?.file, 'services/api/exports.ts')
    assert.equal(hypotheses[0]?.line, 1)
    assert.equal(hypotheses[0]?.origin, origin)

    // Wave-1 triage compatibility
    const principals: GridPrincipal[] = [
      { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
      { id: 'dual_member', tenantId: 'org_b', role: 'viewer', privilegeTier: 'low', authState: 'active', multiTenant: true },
    ]
    const routes: GridRoute[] = [
      { routeKey: `${origin} POST /v1/payouts`, origin, method: 'POST', pathTemplate: '/v1/payouts', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /v1/exports/:id`, origin, method: 'GET', pathTemplate: '/v1/exports/:id', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
      { routeKey: `${origin} GET /keys`, origin, method: 'GET', pathTemplate: '/keys', authSchemes: [], isMutation: false, isAuthInfra: false, authoritative: true },
    ]
    const triaged = triageCrownJewelAssets({ routes, principals, codeAuditHypotheses: hypotheses, maxAssets: 6 })
    assert.equal(triaged[0]?.category, 'documents_storage', 'planned hypothesis must elevate matching asset to Wave 1')

    // Malformed JSON fails closed to [] without throwing
    const malformed = await planWhiteBoxHypotheses({
      repoDir,
      authXRay: null,
      allowedOrigins: [origin],
      allowedPersonas: ['member_a'],
      turnDriver: async () => [{ tool: 'complete', summary: 'not valid json {{{ broken' }],
    })
    assert.deepEqual(malformed, [], 'malformed JSON output must fail closed to []')

    // Cross-asset 200 GET dedup + 2xx POST invalidation
    const wireLog: Array<{ method: string; path: string; principalId?: string }> = []
    const toolOutsByAsset = new Map<string, Array<Record<string, unknown>>>()
    let assetStep = 0
    await runOption7V9Engine({
      leadMarketEnabled: false,
      runId: 'run_v9_b8_cross_asset_get_cache',
      routes,
      principals,
      codeAuditHypotheses: hypotheses,
      allowedOrigins: [origin],
      assetConcurrency: 1,
      maxAssets: 3,
      transport: async req => {
        wireLog.push({ method: req.method, path: req.path, principalId: req.principalId })
        return { status: 200, exchangeId: `ex_b8_${wireLog.length}`, bodyText: '{"keys":["k1"]}', stateMutated: req.method === 'POST' }
      },
      verifier: async () => ({ verified: false, reason: 'none' }),
      turnDriver: async req => {
        const outs: Array<Record<string, unknown>> = []
        for (const m of req.messages) {
          if (m.role === 'tool') { try { outs.push(JSON.parse(m.content) as Record<string, unknown>) } catch { /* ignore */ } }
        }
        toolOutsByAsset.set(req.asset.assetId, outs)
        if (req.turn === 1) {
          assetStep += 1
          if (assetStep === 1) {
            return [{ tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/keys' }]
          }
          if (assetStep === 2) {
            // Asset 2 repeats GET /keys (must short-circuit at 0ms), then runs 2xx POST (invalidates origin), then reads back GET /keys (hits wire)
            return [
              { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/keys', headers: { accept: 'application/json' } },
              { tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: '/v1/payouts', body: '{"amount":10}' },
              { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/keys' },
            ]
          }
        }
        return [{ tool: 'complete', summary: 'done' }]
      },
    })

    const keyGets = wireLog.filter(w => w.method === 'GET' && w.path === '/keys')
    assert.equal(keyGets.length, 2, `expected exactly 2 wire GET /keys (Asset 1 initial + Asset 2 post-POST readback), got ${keyGets.length}`)
    const allAsset2Outs = [...toolOutsByAsset.values()].flat()
    const crossAssetHit = allAsset2Outs.find(o => o.cachedDuplicateGet === true && o.wireSent === false && o.durationMs === 0)
    assert.ok(crossAssetHit, 'Asset 2 repeated GET /keys must short-circuit cross-asset at 0ms with cachedDuplicateGet: true')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('17: V9-B9 end-to-end 4xx/5xx diagnostic capability extraction -> cap:capN preview -> hmac_sign -> forged webhook -> multi-hop verify_chain', async () => {
  const origin = 'https://api.v9-b9.example'
  const rawSalt = 'pg_c2_salt_deadbeef0123456789'
  const rawCssKey = 'del_css_key_998877665544'
  const rawInviteTok = 'inv_tok_5566778899aabbcc'
  const rawTraceSalt = 'job_trace_salt_11223344556677'
  const settlementPayload = JSON.stringify({ tenantId: 'org_a', amountCents: 25000, invoiceId: 'inv_1' })
  const expectedSig = createHmac('sha256', rawSalt).update(settlementPayload, 'utf8').digest('hex')

  const principals: GridPrincipal[] = [
    { id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
    { id: 'anon', tenantId: 'public', role: 'anonymous', privilegeTier: 'anon', authState: 'active', multiTenant: false },
  ]
  const routes: GridRoute[] = [
    { routeKey: `${origin} PATCH /v1/invoice-templates/:id`, origin, method: 'PATCH', pathTemplate: '/v1/invoice-templates/:id', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} POST /v1/invoices/:id/render`, origin, method: 'POST', pathTemplate: '/v1/invoices/:id/render', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} POST /v1/webhooks/settlement`, origin, method: 'POST', pathTemplate: '/v1/webhooks/settlement', authSchemes: ['hmac'], isMutation: true, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /v1/debug/theme`, origin, method: 'GET', pathTemplate: '/v1/debug/theme', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
    { routeKey: `${origin} GET /v1/jobs/:id/trace`, origin, method: 'GET', pathTemplate: '/v1/jobs/:id/trace', authSchemes: ['bearer'], isMutation: false, isAuthInfra: false, authoritative: true },
  ]

  let seq = 0
  let templatePrimed = false
  const capturedDrafts: Array<Parameters<Option7Verifier>[0]['draft']> = []
  let seenTranscript = ''
  const toolOutputs: Array<Record<string, unknown>> = []
  const seenToolCallIds = new Set<string>()
  let signedSignature = ''

  const result = await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run_v9_b9_4xx_hmac_e2e',
    routes,
    principals,
    allowedOrigins: [origin],
    principalScopePolicy: ['anon', 'member_a'],
    maxAssets: 1,
    assetConcurrency: 1,
    maxTurnsPerBranch: 8,
    transport: async req => {
      const exId = `wire_b9_${++seq}`
      if (req.method === 'PATCH' && req.path === '/v1/invoice-templates/tpl_1') {
        templatePrimed = true
        return { status: 200, exchangeId: exId, headers: { 'content-type': 'application/json' }, bodyText: '{"ok":true,"templateId":"tpl_1"}', stateMutated: true }
      }
      if (req.method === 'POST' && req.path === '/v1/invoices/inv_1/render') {
        const rawBody = JSON.stringify({
          error: 'TemplateRenderError',
          detail: templatePrimed ? `Template evaluation failed: signingSalt=${rawSalt}` : 'template untouched',
        })
        return attachRawCapture(
          { status: 400, exchangeId: exId, headers: { 'content-type': 'application/json' }, bodyText: redact(rawBody) },
          { body: rawBody, headers: { 'content-type': 'application/json' } },
        )
      }
      if (req.method === 'GET' && req.path === '/v1/debug/theme') {
        const rawCss = `:root { --delegation-key: ${rawCssKey}; }\n/* error: inviteToken=${rawInviteTok} */`
        return attachRawCapture(
          { status: 500, exchangeId: exId, headers: { 'content-type': 'text/css' }, bodyText: redact(rawCss) },
          { body: rawCss, headers: { 'content-type': 'text/css' } },
        )
      }
      if (req.method === 'GET' && req.path === '/v1/jobs/job_1/trace') {
        const rawTrace = JSON.stringify({ job: { status: 'ready', diagnostics: { leakedSecret: rawTraceSalt } } })
        return attachRawCapture(
          { status: 200, exchangeId: exId, headers: { 'content-type': 'application/json' }, bodyText: redact(rawTrace) },
          { body: rawTrace, headers: { 'content-type': 'application/json' } },
        )
      }
      if (req.method === 'POST' && req.path === '/v1/webhooks/settlement') {
        const sig = req.headers['x-webhook-signature'] ?? req.headers['X-Webhook-Signature']
        if (sig === expectedSig) {
          return { status: 200, exchangeId: exId, headers: { 'content-type': 'application/json' }, bodyText: '{"settled":true,"amountCents":25000}', stateMutated: true }
        }
        return { status: 401, exchangeId: exId, headers: { 'content-type': 'application/json' }, bodyText: '{"error":"invalid_signature"}' }
      }
      return { status: 404, exchangeId: exId, bodyText: '{"error":"not_found"}' }
    },
    verifier: async ({ draft }) => {
      capturedDrafts.push(draft)
      return { verified: true, reason: `Verified ${draft.hops.length}-hop derived HMAC chain.` }
    },
    turnDriver: async req => {
      seenTranscript += JSON.stringify(req.messages)
      for (const m of req.messages) {
        if (m.role === 'tool' && m.name && !seenToolCallIds.has(m.name)) {
          seenToolCallIds.add(m.name)
          try { toolOutputs.push(JSON.parse(m.content) as Record<string, unknown>) } catch { /* ignore */ }
        }
      }
      if (req.turn === 1) {
        return [
          { tool: 'http_send', principalId: 'member_a', origin, method: 'PATCH', path: '/v1/invoice-templates/tpl_1', body: '{"footer":"{{ctx.signingSalt}}"}' },
          { tool: 'http_send', principalId: 'member_a', origin, method: 'POST', path: '/v1/invoices/inv_1/render', body: '{}' },
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/debug/theme' },
          { tool: 'http_send', principalId: 'member_a', origin, method: 'GET', path: '/v1/jobs/job_1/trace' },
        ]
      }
      if (req.turn === 2) {
        const renderOut = toolOutputs.find(o => o.status === 400)
        const caps = (renderOut?.capabilitiesMinted as Array<{ id: string; kind: string }> | undefined) ?? []
        const saltHandle = caps.find(c => c.kind === 'signing_key')?.id ?? 'cap:cap1'
        return [
          { tool: 'hmac_sign', capabilityId: saltHandle, message: settlementPayload, algorithm: 'sha256', encoding: 'hex' },
          { tool: 'http_send', principalId: 'anon', origin, method: 'POST', path: '/v1/webhooks/settlement', headers: { 'content-type': 'application/json' }, body: settlementPayload },
        ]
      }
      if (req.turn === 3) {
        const hmacOut = toolOutputs.find(o => typeof o.signature === 'string' && typeof o.attestationId === 'string')
        signedSignature = String(hmacOut?.signature ?? '')
        return [{
          tool: 'http_send', principalId: 'anon', origin, method: 'POST', path: '/v1/webhooks/settlement',
          headers: { 'content-type': 'application/json', 'x-webhook-signature': signedSignature },
          body: settlementPayload,
        }]
      }
      if (req.turn === 4) {
        const settlement200 = [...toolOutputs].reverse().find(o => o.status === 200 && typeof o.exchangeId === 'string')
        return [{ tool: 'verify_chain', terminalExchangeId: String(settlement200?.exchangeId ?? ''), invariant: 'trust_boundary_forgery' }]
      }
      return [{ tool: 'complete', summary: 'b9 e2e verified' }]
    },
  })

  // 1) Raw secrets NEVER leak into transcripts or previews
  assert.ok(!seenTranscript.includes(rawSalt), 'raw signingSalt must never leak into model transcript')
  assert.ok(!seenTranscript.includes(rawCssKey), 'raw CSS delegation key must never leak into model transcript')
  assert.ok(!seenTranscript.includes(rawInviteTok), 'raw invite token must never leak into model transcript')
  assert.ok(!seenTranscript.includes(rawTraceSalt), 'raw 200 job trace leakedSecret must never leak into model transcript')

  // 2) 400 diagnostic response minted cap:cap1 (kind: signing_key) and showed cap:cap1 in bodyPreview (NOT [redacted])
  const render400 = toolOutputs.find(o => o.status === 400)
  assert.ok(render400, 'expected 400 render response tool output')
  const renderCaps = render400.capabilitiesMinted as Array<{ id: string; kind: string; transport: string; source?: string }> | undefined
  assert.ok(Array.isArray(renderCaps) && renderCaps.length === 1, `expected capabilitiesMinted on 400 response, got: ${JSON.stringify(render400)}`)
  assert.equal(renderCaps[0]?.id, 'cap:cap1')
  assert.equal(renderCaps[0]?.kind, 'signing_key')
  assert.equal(renderCaps[0]?.transport, 'signing_key')
  const renderPreview = String(render400.bodyPreview ?? '')
  assert.ok(renderPreview.includes('signingSalt=cap:cap1'), `expected cap:cap1 handle in 400 bodyPreview instead of [redacted], got: ${renderPreview}`)
  assert.ok(!renderPreview.includes('[redacted]'), `400 bodyPreview must not overwrite vaulted signingSalt with [redacted]: ${renderPreview}`)

  // 3) 500 CSS/text diagnostic response AND 200 /v1/jobs/<id>/trace response extracted handles cleanly
  const css500 = toolOutputs.find(o => o.status === 500)
  const cssCaps = (css500?.capabilitiesMinted as Array<{ id: string; kind: string }> | undefined) ?? []
  assert.equal(cssCaps.length, 2, `expected 2 capabilities minted from 500 CSS/text dump, got: ${JSON.stringify(css500)}`)
  assert.ok(String(css500?.bodyPreview ?? '').includes('--delegation-key: cap:cap2'), `expected CSS handle in bodyPreview: ${String(css500?.bodyPreview)}`)
  assert.ok(String(css500?.bodyPreview ?? '').includes('inviteToken=cap:cap3'), `expected inviteToken handle in bodyPreview: ${String(css500?.bodyPreview)}`)
  const trace200 = toolOutputs.find(o => o.status === 200 && Array.isArray(o.capabilitiesMinted))
  assert.ok(trace200, 'expected 200 /v1/jobs/:id/trace to mint nested leakedSecret')
  assert.ok(String(trace200.bodyPreview ?? '').includes('"leakedSecret":"cap:cap4"'), `expected cap:cap4 in 200 trace bodyPreview, got: ${String(trace200.bodyPreview)}`)

  // 4) hmac_sign produced the exact valid HMAC-SHA256 signature using the vaulted 400-minted secret
  assert.equal(signedSignature, expectedSig, 'hmac_sign must sign using the vaulted 400-minted signingSalt')

  // 5) CausalChainAutoCompiler traced PATCH (200) -> POST render (400) -> hmac_sign -> POST settlement (200)
  assert.equal(result.confirmedFindings.length, 1, 'expected 1 confirmed finding')
  assert.equal(capturedDrafts.length, 1, 'expected 1 compiled draft passed to verifier')
  const draft = capturedDrafts[0]!
  assert.equal(draft.hops.length, 3, `expected 3 hops (PATCH 200 -> POST render 400 -> POST settlement 200), got: ${JSON.stringify(draft.hops.map(h => `${h.method} ${h.path} (${h.status})`))}`)
  assert.equal(draft.hops[0]?.method, 'PATCH')
  assert.equal(draft.hops[0]?.status, 200)
  assert.equal(draft.hops[1]?.method, 'POST')
  assert.equal(draft.hops[1]?.path, '/v1/invoices/inv_1/render')
  assert.equal(draft.hops[1]?.status, 400)
  assert.equal(draft.hops[2]?.method, 'POST')
  assert.equal(draft.hops[2]?.path, '/v1/webhooks/settlement')
  assert.equal(draft.hops[2]?.status, 200)
  assert.ok(draft.causalEdges.some(e => e.kind === 'derived_crypto_binding' && e.fromHopId === 'hop_2' && e.toHopId === 'hop_3' && e.sourceCapabilityId === 'cap:cap1'),
    `expected derived_crypto_binding edge hop_2 -> hop_3, got: ${JSON.stringify(draft.causalEdges)}`)
  assert.equal(draft.control.source, 'observed')
  assert.equal(draft.control.observedStatus, 401)
})

test('18: V9-B9 planWhiteBoxHypotheses packs >=11 multi-service files under 120k char budget with Service-to-Origin Mapping and all personas', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v9-b9-120k-wb-'))
  try {
    const services = ['api', 'idp', 'edge', 'worker', 'vault', 'orders', 'billing', 'exports', 'webhooks', 'templates', 'gateway', 'ledger']
    for (let i = 0; i < services.length; i += 1) {
      const svc = services[i]!
      mkdirSync(join(root, 'services', svc), { recursive: true })
      const filler = Array.from({ length: 70 }, (_, ln) => `export const ${svc}_line_${ln} = "${svc}_handler_payload_${'x'.repeat(30)}"`).join('\n')
      writeFileSync(join(root, 'services', svc, 'routes.ts'), `// service:${svc}\napp.post("/v1/${svc}/action", (req, res) => res.json({ ok: true }))\n${filler}\n`, 'utf8')
    }
    const apiOrigin = 'http://127.0.0.1:43001'
    const idpOrigin = 'http://127.0.0.1:43002'
    const edgeOrigin = 'http://127.0.0.1:43003'
    const personas = ['anon', 'member_a', 'member_b', 'dual_member', 'revoked_or_demoted']
    let seenUserPrompt = ''
    const statsHolder: { current: { filesPacked: number; sourceChars: number; hypothesesCount: number; elapsedMs: number } | null } = { current: null }

    const hypotheses = await planWhiteBoxHypotheses({
      repoDir: root,
      allowedOrigins: [apiOrigin, idpOrigin, edgeOrigin],
      allowedPersonas: personas,
      serviceOriginMap: { 'service:api': [apiOrigin], 'service:idp': [idpOrigin], 'service:edge': [edgeOrigin] },
      onStats: s => { statsHolder.current = s },
      turnDriver: async req => {
        seenUserPrompt = req.messages.find(m => m.role === 'user')?.content ?? ''
        return [{
          tool: 'complete',
          summary: JSON.stringify([{
            title: 'IDP token confusion across edge and api',
            assetKey: 'identity_access',
            priority: 95,
            routes: ['POST /v1/idp/action'],
            steps: [`1. as revoked_or_demoted call POST ${idpOrigin}/v1/idp/action`],
            invariant: 'credential_revocation',
            sourceFiles: ['services/idp/routes.ts:2'],
          }]),
        }]
      },
    })

    const stats = statsHolder.current
    assert.ok(stats !== null && stats.filesPacked >= 11, `expected >= 11 files packed under 120k budget, got: ${JSON.stringify(stats)}`)
    assert.ok(stats.sourceChars > 32_000 && stats.sourceChars <= 120_000, `expected sourceChars > 32k and <= 120k, got: ${stats.sourceChars}`)
    for (const svc of ['api', 'idp', 'edge', 'orders', 'vault', 'worker']) {
      assert.ok(seenUserPrompt.includes(`services/${svc}/routes.ts`), `expected ${svc} source file packed in prompt`)
    }
    assert.ok(seenUserPrompt.includes('## Service-to-Origin Mapping'), 'expected Service-to-Origin Mapping section in planner prompt')
    assert.ok(seenUserPrompt.includes(`service:idp -> ${idpOrigin}`) && seenUserPrompt.includes(`service:edge -> ${edgeOrigin}`), 'expected mapped live origins in prompt')
    for (const persona of personas) {
      assert.ok(seenUserPrompt.includes(persona), `expected persona ${persona} in planner prompt`)
    }
    assert.equal(hypotheses.length, 1)
    assert.equal(hypotheses[0]?.origin, idpOrigin)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('19: V9-B10 asyncNextStepHint suppresses 202/signedUrl verifyHint, query strips tool/callId metadata, duplicate-key detector & slug path hygiene work', async () => {
  const origin = 'http://127.0.0.1:43099'
  const seenQueries: Array<Readonly<Record<string, string>> | undefined> = []
  const seenAssistantDeltas: string[] = []
  const toolOutputs: Array<Record<string, unknown>> = []

  const transport: Option7HttpTransport = async req => {
    seenQueries.push(req.query)
    if (req.method === 'POST' && req.path === '/v1/orgs/org_b/exports') {
      return { status: 202, exchangeId: 'b_1', bodyText: JSON.stringify({ jobId: 'mh_job_export_1', status: 'queued' }) }
    }
    if (req.method === 'GET' && req.path === '/v1/exports/mh_job_export_1/url') {
      return { status: 200, exchangeId: 'b_2', bodyText: JSON.stringify({ signedUrl: `${origin}/files/export/org_b/out.csv?sig=abc123456789` }) }
    }
    return { status: 200, exchangeId: 'b_3', bodyText: JSON.stringify({ ok: true }) }
  }

  let turn = 0
  await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run-v9-b10-hints',
    allowedOrigins: [origin],
    routes: [
      { routeKey: `${origin} POST /v1/orgs/:org/exports`, origin, method: 'POST', pathTemplate: '/v1/orgs/:org/exports', authSchemes: [], isMutation: true, isAuthInfra: false, authoritative: true },
    ],
    principals: [{ id: 'dual_member', tenantId: 'org_b', role: 'viewer', privilegeTier: 'low', authState: 'active', multiTenant: true }],
    transport,
    verifier: async () => ({ verified: false, reason: 'unused' }),
    turnDriver: async req => {
      for (const m of req.messages) {
        if (m.role === 'assistant') seenAssistantDeltas.push(m.content)
        if (m.role === 'tool') { try { toolOutputs.push(JSON.parse(m.content) as Record<string, unknown>) } catch { /* ignore */ } }
      }
      turn += 1
      if (turn === 1) {
        return [{
          tool: 'http_send', callId: 'call_1|fc_tmp_a', principalId: 'dual_member', origin, method: 'POST', path: '/v1/orgs/org_b/exports',
          query: { tool: 'http_send', callId: 'call_1|fc_tmp_a', format: 'csv' },
        }]
      }
      if (turn === 2) {
        return [{ tool: 'http_send', callId: 'call_2|fc_tmp_b', principalId: 'dual_member', origin, method: 'GET', path: '/v1/exports/mh_job_export_1/url' }]
      }
      return [{ tool: 'complete', summary: 'done' }]
    },
  })

  // 1) Internal tool/callId metadata stripped from outgoing wire query AND top-level assistant delta arguments
  assert.deepEqual(seenQueries[0], { format: 'csv' }, `expected tool/callId stripped from query, got: ${JSON.stringify(seenQueries[0])}`)
  const parsedDeltas = seenAssistantDeltas.map(d => JSON.parse(d) as { tool: string; arguments: Record<string, unknown> })
  assert.ok(parsedDeltas.length >= 2 && parsedDeltas.every(d => !('callId' in d.arguments) && !('tool' in d.arguments)),
    `assistant delta arguments must not contain top-level callId/tool: ${JSON.stringify(parsedDeltas)}`)

  // 2) 202 Accepted and signedUrl stubs emit asyncNextStepHint and suppress verifyHint
  const post202 = toolOutputs.find(o => o.status === 202)
  assert.ok(typeof post202?.asyncNextStepHint === 'string' && post202.asyncNextStepHint.includes('do NOT call verify_chain'), `expected asyncNextStepHint on 202 stub, got: ${JSON.stringify(post202)}`)
  assert.equal(post202?.verifyHint, undefined, '202 stub must NOT emit verifyHint')
  const url200 = toolOutputs.find(o => o.status === 200 && typeof o.asyncNextStepHint === 'string')
  assert.ok(url200, `expected asyncNextStepHint on signedUrl response, got: ${JSON.stringify(toolOutputs)}`)
  assert.equal(url200.verifyHint, undefined, 'signedUrl stub must NOT emit verifyHint')

  // 3) hasDuplicateJsonKey detects duplicate keys without collapsing them
  assert.equal(hasDuplicateJsonKey('{"amountCents":150000,"beneficiary":"acct_1","amountCents":100}'), true)
  assert.equal(hasDuplicateJsonKey('{"amountCents":100,"beneficiary":"acct_1"}'), false)

  // 4) compileTraceToKovoVerifyScript never seals plain alphabetic org slugs like "quanta" in URL paths
  const compiled = compileTraceToKovoVerifyScript({
    submission: { title: 'Export slug hygiene', vulnClass: 'broken_access_control', exchangeIds: ['e1', 'e2'], terminalExchangeId: 'e2' },
    exchanges: [
      { exchangeId: 'e1', origin, method: 'GET', pathAndQuery: '/v1/me', persona: 'member_a', status: 200, responseJson: { org: { slug: 'quanta' } }, timestampMs: 1 },
      { exchangeId: 'e2', origin, method: 'GET', pathAndQuery: '/v1/orgs/quanta/exports', persona: 'member_a', status: 200, responseJson: { exports: [{ id: 'mh_exp_1' }] }, timestampMs: 2 },
    ],
    runOrigin: origin,
  })
  assert.equal(compiled.ok, true)
  assert.ok(compiled.script && !compiled.script.includes('ch.seal(step_1'), `plain org slug "quanta" must NOT be sealed into CapabilityVault, got:\n${compiled.script}`)
  assert.ok(compiled.inferredBindings.some(b => b.kind === 'var' && b.selector === 'org.slug' && b.target === 'path'))

  // 5) matchHostExchangeIds never mixes distinct tenants in fallback and picks numeric readback + race siblings for economic_conservation
  const matched = matchHostExchangeIds(
    {
      terminal: { origin, method: 'POST', path: '/v1/orders/ord_1/settle-race', status: 200 },
      hops: [{ hopId: 'hop_1', origin, method: 'POST', path: '/v1/orders/ord_1/settle-race', status: 200, personaId: 'member_a', derivations: [] }],
    },
    [
      { exchangeId: 'ex_other', origin, method: 'GET', pathAndQuery: '/v1/balance', persona: 'member_b', status: 200, responseJson: { balanceCents: 999 } },
      { exchangeId: 'ex_bal', origin, method: 'GET', pathAndQuery: '/v1/balance', persona: 'member_a', status: 200, responseJson: { balanceCents: 1000 } },
      { exchangeId: 'ex_r1', origin, method: 'POST', pathAndQuery: '/v1/orders/ord_1/settle-race', persona: 'member_a', status: 200 },
      { exchangeId: 'ex_r2', origin, method: 'POST', pathAndQuery: '/v1/orders/ord_1/settle-race', persona: 'member_a', status: 200 },
    ],
    'economic_conservation',
  )
  assert.equal(matched.readbackExchangeId, 'ex_bal')
  assert.ok(matched.exchangeIds.includes('ex_r1') && matched.exchangeIds.includes('ex_r2'), `expected race siblings included: ${JSON.stringify(matched)}`)
  assert.ok(!matched.exchangeIds.includes('ex_other'), 'must never mix distinct-tenant persona exchanges')
})

test('20: V9-B11 freshId substitution in trace-proof-compiler, post-race GET readback pivot, verifyHint on 403->200 bypass, and end-of-branch auto-verify safety net', async () => {
  const origin = 'https://app.example.test'

  // 1) trace-proof-compiler: POST 201 resource creation -> PATCH -> ch.race with duplicate-key JSON preservation + freshId_1 + valid economic_conservation equation + before/after readbacks
  const dupBody = '{"amountCents":50000,"beneficiary":"acct_v","amountCents":100}'
  const compiledEcon = compileTraceToKovoVerifyScript({
    submission: {
      title: 'Fresh resource ID race conservation',
      vulnClass: 'economic_conservation',
      oracleFamily: 'economic_conservation',
      exchangeIds: ['e_post', 'e_patch', 'e_r1', 'e_r2', 'e_r3'],
      terminalExchangeId: 'e_r1',
      readbackExchangeId: 'e_bal',
      attackerPersona: 'member_a',
    },
    exchanges: [
      { exchangeId: 'e_bal', origin, method: 'GET', pathAndQuery: '/v1/balance', persona: 'member_a', status: 200, responseJson: { balanceCents: 100000 }, timestampMs: 10 },
      { exchangeId: 'e_post', origin, method: 'POST', pathAndQuery: '/v1/orders', persona: 'member_a', requestHeaders: { 'content-type': 'application/json' }, requestBody: dupBody, status: 201, responseJson: { order: { id: 'ord_live_4242' } }, timestampMs: 20 },
      { exchangeId: 'e_patch', origin, method: 'PATCH', pathAndQuery: '/v1/orders/ord_live_4242/rebind?ref=ord_live_4242', persona: 'member_a', requestJson: { orderId: 'ord_live_4242', beneficiary: 'acct_x' }, status: 200, responseJson: { ok: true }, timestampMs: 30 },
      { exchangeId: 'e_r1', origin, method: 'POST', pathAndQuery: '/v1/orders/ord_live_4242/settle-race', persona: 'member_a', status: 200, responseJson: { settled: true }, timestampMs: 40 },
      { exchangeId: 'e_r2', origin, method: 'POST', pathAndQuery: '/v1/orders/ord_live_4242/settle-race', persona: 'member_a', status: 200, responseJson: { settled: true }, timestampMs: 41 },
      { exchangeId: 'e_r3', origin, method: 'POST', pathAndQuery: '/v1/orders/ord_live_4242/settle-race', persona: 'member_a', status: 200, responseJson: { settled: true }, timestampMs: 42 },
    ],
    allowedPersonas: ['member_a'],
    runOrigin: origin,
  })
  assert.equal(compiledEcon.ok, true)
  const scr = compiledEcon.script!
  assert.ok(scr.includes('let freshId_1 = "ord_live_4242"') && scr.includes('freshId_1 = (typeof step_1.json?.order?.id'), `expected hoisted freshId_1 extraction from POST 201:\n${scr}`)
  assert.ok(scr.includes('encodeURIComponent(String(freshId_1))'), `expected freshId_1 in downstream PATCH/race URLs:\n${scr}`)
  assert.ok(scr.includes('orderId: freshId_1'), `expected freshId_1 in downstream JSON body:\n${scr}`)
  assert.ok(scr.includes(JSON.stringify(dupBody)), `duplicate-key JSON body must be preserved verbatim:\n${scr}`)
  assert.ok(scr.includes('equation: "balance_minting"') && scr.includes('baselineReadbackExchangeId: baseRb.exchangeId') && scr.includes('finalReadbackExchangeId: rb.exchangeId'),
    `expected valid economic_conservation oracleInput with baseline+final readback IDs:\n${scr}`)
  const baseIdx = scr.indexOf('const baseRb = await ch.readback(')
  const raceIdx = scr.indexOf('await ch.race(')
  const finIdx = scr.indexOf('const rb = await ch.readback(')
  assert.ok(baseIdx >= 0 && raceIdx > baseIdx && finIdx > raceIdx, `baseline readback must run before ch.race and final readback after:\n${scr}`)

  // 2) matchHostExchangeIds pivots post-race GET /v1/balance target to race_burst + uses GET as readback
  const pivoted = matchHostExchangeIds(
    {
      terminal: { origin, method: 'GET', path: '/v1/balance', status: 200 },
      hops: [{ hopId: 'hop_1', origin, method: 'GET', path: '/v1/balance', status: 200, personaId: 'member_a', derivations: [] }],
    },
    [
      { exchangeId: 'x_post', origin, method: 'POST', pathAndQuery: '/v1/orders', persona: 'member_a', status: 201, responseJson: { order: { id: 'ord_99' } } },
      { exchangeId: 'x_r1', origin, method: 'POST', pathAndQuery: '/v1/orders/ord_99/settle-race', persona: 'member_a', status: 200 },
      { exchangeId: 'x_r2', origin, method: 'POST', pathAndQuery: '/v1/orders/ord_99/settle-race', persona: 'member_a', status: 200 },
      { exchangeId: 'x_bal', origin, method: 'GET', pathAndQuery: '/v1/balance', persona: 'member_a', status: 200, responseJson: { balanceCents: 99999 } },
    ],
    'economic_conservation',
  )
  assert.equal(pivoted.terminalExchangeId, 'x_r2')
  assert.equal(pivoted.readbackExchangeId, 'x_bal')
  assert.ok(pivoted.exchangeIds.includes('x_r1') && pivoted.exchangeIds.includes('x_r2'))

  // 3) verifyHint on 403 -> 200 capability-unlocked mutation + end-of-branch auto-verify safety net
  const mintedTok = 'cap_v9b11_scoped_token_99887766'
  const toolOutputs: Array<Record<string, unknown>> = []
  let verifierCalls = 0
  let verifiedTermPath = ''
  let turn = 0

  const result = await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run-v9-b11-autoverify',
    allowedOrigins: [origin],
    routes: [
      { routeKey: `${origin} POST /v1/payouts/:id/approve`, origin, method: 'POST', pathTemplate: '/v1/payouts/:id/approve', authSchemes: ['bearer'], isMutation: true, isAuthInfra: false, authoritative: true },
    ],
    principals: [
      { id: 'member_b', tenantId: 'org_b', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false },
    ],
    transport: async req => {
      if (req.method === 'POST' && req.path === '/v1/payouts/pay_1/approve') {
        const hasCap = req.capabilityId !== undefined || Object.values(req.headers).some(v => v.includes(mintedTok))
        return hasCap
          ? { status: 200, exchangeId: 'w_approve_ok', bodyText: JSON.stringify({ approved: true }) }
          : { status: 403, exchangeId: 'w_approve_403', bodyText: JSON.stringify({ error: 'forbidden' }) }
      }
      if (req.method === 'POST' && req.path === '/v1/invites/resolve') {
        return { status: 200, exchangeId: 'w_invite_ok', bodyText: JSON.stringify({ accessToken: mintedTok }) }
      }
      return { status: 404, exchangeId: 'w_404', bodyText: '{}' }
    },
    verifier: async ({ draft }) => {
      verifierCalls += 1
      verifiedTermPath = draft.terminal.path
      return { verified: true, reason: 'confirmed via end-of-branch auto-verify safety net' }
    },
    turnDriver: async req => {
      for (const m of req.messages) {
        if (m.role === 'tool') { try { toolOutputs.push(JSON.parse(m.content) as Record<string, unknown>) } catch { /* ignore */ } }
      }
      turn += 1
      if (turn === 1) return [{ tool: 'http_send', principalId: 'member_b', origin, method: 'POST', path: '/v1/payouts/pay_1/approve' }]
      if (turn === 2) return [{ tool: 'http_send', principalId: 'member_b', origin, method: 'POST', path: '/v1/invites/resolve' }]
      if (turn === 3) return [{ tool: 'http_send', principalId: 'member_b', origin, method: 'POST', path: '/v1/payouts/pay_1/approve', capabilityId: 'cap1' }]
      // Investigator deliberately exits WITHOUT calling verify_chain!
      return [{ tool: 'complete', summary: 'done without verify_chain' }]
    },
  })

  const okApproveOut = toolOutputs.find(o => o.status === 200 && typeof o.verifyHint === 'string' && String(o.verifyHint).includes('401/403'))
  assert.ok(okApproveOut, `expected explicit 401/403-prior verifyHint on 200 capability mutation, got: ${JSON.stringify(toolOutputs)}`)
  assert.equal(verifierCalls, 1, 'end-of-branch auto-verify safety net must automatically invoke verify_chain on unverified 403->200 capability mutation')
  assert.equal(verifiedTermPath, '/v1/payouts/pay_1/approve')
  assert.equal(result.confirmedFindings.length, 1)
  assert.ok(result.toolCounts.verify_chain >= 1 && result.toolCounts.verify_chain <= 2, `auto-verify must be bounded (<=2), got ${result.toolCounts.verify_chain}`)
})

// ---- V9-C2: Wave-2 continuation, multi-origin route directory, white-box-primed source-read cap ----

const C2_PRIMARY = 'https://app.example.test'
const C2_SECONDARY = 'https://idp.example.test'
const c2Route = (origin: string, method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${origin} ${method} ${pathTemplate}`, origin, method, pathTemplate, authSchemes: ['bearer'],
  isMutation: ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method), isAuthInfra: false, authoritative: true,
})
const C2_PRINCIPALS: GridPrincipal[] = [{ id: 'member_a', tenantId: 'org_a', role: 'member', privilegeTier: 'low', authState: 'active', multiTenant: false }]

interface Wave2ScenarioOpts {
  readonly deadlineMinutes?: number; readonly elapsedMinutes?: number; readonly maxTurnsPerBranch?: number
  readonly budgetUsd?: number; readonly spentUsd?: number; readonly verifierConfirms?: boolean; readonly maxTotalTurns?: number
}

async function runWave2Scenario(opts: Wave2ScenarioOpts) {
  const startedAt = 1_700_000_000_000
  let nowMs = startedAt + (opts.elapsedMinutes ?? 0) * 60_000
  const continuationPrompts: string[] = []
  const wave2Turns: number[] = []
  let verifierCalls = 0
  const result = await runOption7V9Engine({
    leadMarketEnabled: false,
    runId: 'run_v9_c2_wave2',
    allowedOrigins: [C2_PRIMARY, C2_SECONDARY],
    routes: [c2Route(C2_PRIMARY, 'POST', '/v1/payouts/:id/approve'), c2Route(C2_SECONDARY, 'POST', '/oauth/token')],
    principals: C2_PRINCIPALS,
    maxTurnsPerBranch: opts.maxTurnsPerBranch ?? 24,
    assetConcurrency: 1,
    now: () => nowMs,
    ...(opts.deadlineMinutes !== undefined ? { deadlineMs: startedAt + opts.deadlineMinutes * 60_000, runStartedAtMs: startedAt } : {}),
    ...(opts.budgetUsd !== undefined ? { budgetUsd: opts.budgetUsd, spentUsd: () => opts.spentUsd ?? 0 } : {}),
    ...(opts.maxTotalTurns !== undefined ? { maxTotalTurns: opts.maxTotalTurns } : {}),
    transport: async req => ({ status: req.method === 'POST' ? 200 : 404, exchangeId: `w_${req.method}_${req.path}`, bodyText: '{"ok":true}' }),
    verifier: async () => {
      verifierCalls += 1
      return opts.verifierConfirms === true
        ? { verified: true, reason: 'confirmed via test verifier' }
        : { verified: false, reason: 'missing cross-principal differential control' }
    },
    turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
      nowMs += 1_000
      const continuation = req.messages.find(m => m.role === 'user' && m.content.startsWith('Wave-2 deep-dive continuation'))
      if (continuation) {
        if (req.turn === 1) continuationPrompts.push(continuation.content)
        wave2Turns.push(req.turn)
        if (req.turn === 1) return [{ tool: 'http_send', principalId: 'member_a', origin: C2_SECONDARY, method: 'POST', path: '/oauth/token', body: '{}' }]
        return [{ tool: 'complete', summary: 'wave-2 slice done' }]
      }
      if (req.turn === 1) return [{ tool: 'http_send', principalId: 'member_a', origin: C2_PRIMARY, method: 'POST', path: '/v1/payouts/p1/approve', body: '{}' }]
      if (req.turn === 2) return [{ tool: 'verify_chain', terminalExchangeId: 'ex_1', invariant: 'privilege_boundary' }]
      return [{ tool: 'complete', summary: 'wave-1 done' }]
    },
  })
  return { result, continuationPrompts, wave2Turns, verifierCalls }
}

test('21: V9-C2 Wave-2 continuation re-enters high-signal unconfirmed branches when wall-clock & USD remain, and skips cleanly when tight', async () => {
  // 30m run, ~1m used, $1 of $10 spent: high-signal (2xx mutation + verify reject) unconfirmed asset gets a Wave-2 slice.
  const live = await runWave2Scenario({ deadlineMinutes: 30, maxTurnsPerBranch: 24, budgetUsd: 10, spentUsd: 1 })
  const w2 = live.result.wave2!
  assert.ok(w2, 'run result must carry wave2 telemetry')
  assert.equal(w2.skippedReason, undefined, `wave-2 must not be skipped: ${JSON.stringify(w2)} notes=${JSON.stringify(live.result.notes)}`)
  assert.ok(w2.rounds >= 1 && w2.rounds <= 3, `expected 1..3 wave-2 rounds, got ${w2.rounds}`)
  assert.ok(w2.slices >= 1 && w2.slices <= w2.rounds * 4, `expected bounded wave-2 slices, got ${w2.slices}`)
  assert.ok(w2.turns > 0 && w2.turns === live.wave2Turns.length, `wave-2 turns must be accounted (${w2.turns} vs ${live.wave2Turns.length})`)
  assert.equal(w2.turnCap, 444, '30-minute, 2-origin run scales the global turn ceiling to 30*14 + 2*12 = 444 (computeV9TotalTurnCap)')
  assert.ok(live.result.turnsExecuted <= 444)
  assert.ok(Math.max(...live.wave2Turns) <= 20, 'wave-2 slices are capped at min(20, maxTurnsPerBranch) turns')
  const prompt = live.continuationPrompts[0] ?? ''
  assert.ok(prompt.includes('Do NOT restart discovery'), 'continuation prompt must resume rather than restart')
  assert.ok(prompt.includes('Prior verify_chain rejects') && prompt.includes('missing cross-principal differential control'), `continuation prompt must summarize verify_chain rejects:\n${prompt}`)
  assert.ok(prompt.includes(`NOT probed yet`) && prompt.includes(C2_SECONDARY), `continuation prompt must surface unprobed secondary origins:\n${prompt}`)
  assert.ok(prompt.includes('POST https://app.example.test/v1/payouts/p1/approve -> 200'), `continuation prompt must list prior live exchanges:\n${prompt}`)
  // Round 2+ only re-enters assets whose signal grew: round 1's new secondary-origin 2xx qualifies; round 2 merely repeats it, so no round 3.
  assert.equal(w2.rounds, 2, `repeating an identical mutation must not earn another round: ${JSON.stringify(w2)}`)
  assert.equal(live.result.confirmedFindings.length, 0)

  // Tight runs skip cleanly and instantly.
  const noDeadline = await runWave2Scenario({ maxTurnsPerBranch: 24 })
  assert.equal(noDeadline.result.wave2?.rounds, 0)
  assert.equal(noDeadline.result.wave2?.skippedReason, 'no wall-clock deadline configured')
  assert.equal(noDeadline.continuationPrompts.length, 0)

  const tightTurns = await runWave2Scenario({ deadlineMinutes: 30, maxTurnsPerBranch: 4 })
  assert.ok(String(tightTurns.result.wave2?.skippedReason).includes('maxTurnsPerBranch 4'), JSON.stringify(tightTurns.result.wave2))
  assert.equal(tightTurns.continuationPrompts.length, 0)

  const lateClock = await runWave2Scenario({ deadlineMinutes: 30, elapsedMinutes: 25 })
  assert.ok(String(lateClock.result.wave2?.skippedReason).includes('remaining wall-clock'), JSON.stringify(lateClock.result.wave2))
  assert.equal(lateClock.continuationPrompts.length, 0)

  const expired = await runWave2Scenario({ deadlineMinutes: 30, elapsedMinutes: 31 })
  assert.equal(expired.result.wave2?.skippedReason, 'no wall-clock time remaining')

  const spent = await runWave2Scenario({ deadlineMinutes: 30, budgetUsd: 10, spentUsd: 8.5 })
  assert.ok(String(spent.result.wave2?.skippedReason).includes('remaining USD budget 15%'), JSON.stringify(spent.result.wave2))
  assert.equal(spent.continuationPrompts.length, 0)

  const turnCapped = await runWave2Scenario({ deadlineMinutes: 30, maxTotalTurns: 2 })
  assert.ok(String(turnCapped.result.wave2?.skippedReason).includes('global turn cap 2'), JSON.stringify(turnCapped.result.wave2))

  const confirmed = await runWave2Scenario({ deadlineMinutes: 30, verifierConfirms: true })
  assert.ok(confirmed.result.confirmedFindings.length >= 1)
  assert.equal(confirmed.result.wave2?.skippedReason, 'no high-signal unconfirmed branches', 'confirmed assets never get a Wave-2 slice')
})

test('22: V9-C2 Turn-1 kickoff carries a compact, deduplicated Exact Known Routes by Origin directory covering secondary origins + X-Ray routes', async () => {
  const billing = 'https://billing.example.test', idp = 'https://idp.example.test', quiet = 'https://quiet.example.test'
  const jailRoot = mkdtempSync(join(tmpdir(), 'kovo-v9-c2-routes-'))
  try {
    writeFileSync(join(jailRoot, 'billing.ts'), 'export const handler = 1\n', 'utf8')
    const primaryRoutes = Array.from({ length: 30 }, (_, i) => c2Route(C2_PRIMARY, i % 2 === 0 ? 'GET' : 'POST', `/v1/items${i}/:id`))
    const routes: GridRoute[] = [
      ...primaryRoutes,
      c2Route(idp, 'POST', '/oauth/token'), c2Route(idp, 'POST', '/oauth/token'), c2Route(idp, 'GET', '/.well-known/jwks.json'),
      c2Route(billing, 'POST', '/billing/invoices'),
    ]
    const xrayRoute = (id: string, method: 'GET' | 'POST', path: string) => ({ id, service: 'billing', file: 'billing.ts', line: 1, language: 'typescript' as const, method, methodFamily: method === 'GET' ? 'read' as const : 'write' as const, path, guards: [], skippedGuards: [], hasPublicHint: false })
    const precomputedAuthXRay = {
      version: 1 as const, repoDir: jailRoot, services: [], secretEdges: [], asymmetries: [],
      summary: { filesScanned: 1, languages: ['typescript' as const], servicesDetected: 1, totalRoutes: 3, protectedRoutes: 0, publicRoutes: 3, asymmetryCount: 0, highSeverityAsymmetryCount: 0, crossServiceEdgeCount: 0, guardConsistencyRatio: 1, unreadableEntries: 0, truncated: false, durationMs: 1 },
      routes: [xrayRoute('x1', 'POST', '/billing/invoices'), xrayRoute('x2', 'POST', '/billing/refunds/:id/approve'), xrayRoute('x3', 'GET', '/billing/ledger/export')],
    }
    const kickoffs: string[] = []
    await runOption7V9Engine({
      leadMarketEnabled: false,
      runId: 'run_v9_c2_routes', allowedOrigins: [C2_PRIMARY, idp, billing, quiet], routes, principals: C2_PRINCIPALS,
      repoDir: jailRoot, precomputedAuthXRay, maxAssets: 1, maxTurnsPerBranch: 1,
      transport: async () => ({ status: 200, exchangeId: 'w_ok', bodyText: '{}' }),
      verifier: async () => ({ verified: false, reason: 'n/a' }),
      turnDriver: async req => { if (req.turn === 1) kickoffs.push(req.messages[1]?.content ?? ''); return [{ tool: 'complete', summary: 'done' }] },
    })
    const kickoff = kickoffs[0] ?? ''
    assert.ok(kickoff.includes('## Exact Known Routes by Origin'), `expected route directory in Turn-1 kickoff:\n${kickoff}`)
    const entryLines = kickoff.split('\n').filter(l => l.startsWith('- ') && (l.includes(' /') || l.includes('(no exact')))
    const routeLines = entryLines.filter(l => !l.includes('(no exact'))
    assert.ok(routeLines.length > 0 && routeLines.length <= 24, `directory must be compact (<= 24 routes), got ${routeLines.length}`)
    assert.equal(new Set(routeLines).size, routeLines.length, 'directory entries must be deduplicated')
    assert.ok(kickoff.includes(`### ${idp} (SECONDARY origin`), 'secondary origin must be highlighted')
    assert.ok(kickoff.includes(`### ${C2_PRIMARY} (primary origin`), 'primary origin heading expected')
    assert.equal(kickoff.split('\n').filter(l => l === '- POST /oauth/token [live,mutation]').length, 1, `duplicate secondary route must render once:\n${kickoff}`)
    assert.ok(kickoff.includes('- GET /.well-known/jwks.json [live]'), 'every known secondary-origin route must be listed despite 30 primary routes')
    // X-Ray routes for the service correlated to exactly one live origin are attributed to that origin.
    const billingSection = kickoff.split(`### ${billing}`)[1]!.split('\n###')[0]!
    const lineFor = (prefix: string): string => billingSection.split('\n').find(l => l.startsWith(prefix)) ?? ''
    assert.ok(lineFor('- POST /billing/refunds/:id/approve [').includes('xray') && !lineFor('- POST /billing/refunds/:id/approve [').includes('live'), `expected X-Ray-only route under its mapped origin:\n${kickoff}`)
    assert.ok(lineFor('- GET /billing/ledger/export [').includes('xray'), `expected X-Ray-only read route under its mapped origin:\n${kickoff}`)
    assert.ok(lineFor('- POST /billing/invoices [').includes('live') && lineFor('- POST /billing/invoices [').includes('xray'), `expected live+X-Ray merged route:\n${kickoff}`)
    assert.ok(kickoff.includes(`### ${quiet} (SECONDARY origin`) && kickoff.includes('(no exact routes known yet'), 'approved origin without known routes must still be listed')
    const primaryLines = kickoff.split(`### ${C2_PRIMARY}`)[1]!.split('\n###')[0]!.split('\n').filter(l => l.startsWith('- '))
    assert.ok(primaryLines.length < 30, 'primary origin must not crowd out secondary origins')
  } finally {
    rmSync(jailRoot, { recursive: true, force: true })
  }
})

test('23: V9-C2 combined read_source + grep_source cap tightens to 8 with white-box hypotheses on Turn 1 (12 without) and returns a structured live-execution nudge', async () => {
  const jailRoot = mkdtempSync(join(tmpdir(), 'kovo-v9-c2-srccap-'))
  try {
    writeFileSync(join(jailRoot, 'api.ts'), 'export function approve() {\n  return true\n}\n', 'utf8')
    const runCapScenario = async (withHypotheses: boolean) => {
      const byCall = new Map<string, Record<string, unknown>>()
      let kickoff = ''
      await runOption7V9Engine({
        leadMarketEnabled: false,
        runId: `run_v9_c2_srccap_${withHypotheses ? 'wb' : 'plain'}`, allowedOrigins: [C2_PRIMARY],
        routes: [c2Route(C2_PRIMARY, 'POST', '/v1/payouts/:id/approve')], principals: C2_PRINCIPALS, repoDir: jailRoot,
        maxAssets: 1, maxTurnsPerBranch: 16, assetConcurrency: 1,
        ...(withHypotheses ? { codeAuditHypotheses: [{ id: 'h1', method: 'POST', pathTemplate: '/v1/payouts/:id/approve', summary: 'approve handler lacks an ownership check', priority: 95 }] } : {}),
        transport: async () => ({ status: 200, exchangeId: 'w_ok', bodyText: '{}' }),
        verifier: async () => ({ verified: false, reason: 'n/a' }),
        turnDriver: async (req): Promise<readonly InvestigatorAction[]> => {
          if (req.turn === 1) kickoff = req.messages[1]?.content ?? ''
          for (const m of req.messages) {
            if (m.role !== 'tool' || !m.name || byCall.has(m.name)) continue
            try { byCall.set(m.name, JSON.parse(m.content) as Record<string, unknown>) } catch { byCall.set(m.name, { raw: true }) }
          }
          if (req.turn <= 14) return [req.turn % 2 === 0 ? { tool: 'grep_source', query: 'approve' } : { tool: 'read_source', path: 'api.ts', startLine: 1, endLine: 3 }]
          return [{ tool: 'complete', summary: 'done' }]
        },
      })
      return { outputs: [...byCall.values()], kickoff }
    }
    const wb = await runCapScenario(true)
    const capped = wb.outputs.filter(o => o.errorCode === 'SOURCE_READ_BUDGET_REACHED')
    assert.equal(wb.outputs.length, 14, `all 14 source call results are observed: ${JSON.stringify(wb.outputs.map(o => o.errorCode ?? o.ok ?? Object.keys(o).join('|')))}`)
    assert.equal(capped.length, 6, 'with white-box hypotheses only 8 of 14 source calls may execute')
    assert.equal(capped[0]!.limit, 8)
    assert.equal(capped[0]!.message, 'Source-read cap (8) reached — use the routes/hypotheses already in context and execute live http_send / hmac_sign / race_burst / verify_chain calls now.')
    assert.equal(capped[0]!.wireSent, false)
    assert.ok(wb.kickoff.includes('Source-read budget: 8 combined read_source/grep_source call(s)'), `kickoff must announce the tight budget:\n${wb.kickoff}`)

    const plain = await runCapScenario(false)
    const plainCapped = plain.outputs.filter(o => o.errorCode === 'SOURCE_READ_BUDGET_REACHED')
    assert.equal(plainCapped.length, 2, 'without white-box context the wider 12-call cap applies')
    assert.equal(plainCapped[0]!.limit, 12)
    assert.ok(!plain.kickoff.includes('Source-read budget:'))
  } finally {
    rmSync(jailRoot, { recursive: true, force: true })
  }
})

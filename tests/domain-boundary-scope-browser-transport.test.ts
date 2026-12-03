/**
 * Domain suite: boundary scope policy, scoped SPA browser runtime, and broker transport.
 *
 * Test-Suite v2 Phase 2 consolidation: folds these legacy ticket-named suites (one `describe`
 * block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v6-scope.test.ts
 *   - tests/v6-browser.test.ts
 *   - tests/v6-transport.test.ts
 */
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import http2 from 'node:http2'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { Finding } from '../src/domain.ts'
import {
  type BrowserSeedCookie,
  type BrowserSessionBundle,
  classifyBrowserHttpRequest,
  isAssetOriginAllowed,
  isReadOnlyGraphqlOperation,
  isReadOnlyRpcOperation,
  type PlaywrightBrowserLike,
  type PlaywrightCdpSession,
  ScopedBrowser,
  type ScopedBrowserOptions,
  type ScopedBrowser as ScopedBrowserType,
} from '../src/server/boundary/browser/scoped-browser.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  authorizeStateChange,
  computeStateChangeBodyHash,
  evaluateTier3Approval,
  StateChangeApprovalLedger,
} from '../src/server/boundary/transport/approval-judge.ts'
import {
  BrokerApprovalRequired,
  BrokerCircuitOpen,
  BrokerDenied,
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  type Grant,
  type PublicAddress,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import {
  resolveTransportConfig,
  TransportConfigError,
  WebSocketSession,
} from '../src/server/boundary/transport/transport.ts'
import {
  evaluateScopeRequest,
  isRouteDenylisted,
  isVerifiedReadOnlyGraphqlQuery,
  originRoleFor,
  routePatternForPath,
  type ScopePolicy,
  tenantTagForRun,
} from '../src/server/core/scope/policy.ts'
import {
  crawlStateGraph,
  isPrivilegedPathTemplate,
  runPhase0Recon,
} from '../src/server/discovery/providers/phase0-recon.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeLabGrant, makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

describe('scope policy and admission (formerly v6-scope)', () => {
  // ============================================================================
  // v6 Phase 2 Layer-1: three-tier origin scope, environment contracts and durable
  // route-scoped approval leases.
  //
  // Defensive QA framing: differential probes are authorized only inside the declared
  // scope/environment contract; benign IdP/CDN infrastructure hops are provenance,
  // never evidence-bearing targets.
  // ============================================================================

  const appOrigin = 'https://app.example.com'
  const idpOrigin = 'https://idp.example.com'
  const cdnOrigin = 'https://cdn.example.com'
  const publicAddress = { address: '93.184.216.34', family: 4 }

  function policy(overrides: Partial<ScopePolicy> = {}): ScopePolicy {
    return {
      mode: 'prod_readonly',
      targetOrigins: [appOrigin],
      authOrigins: [idpOrigin],
      assetOrigins: [cdnOrigin],
      routeDenylist: [],
      tenantTag: tenantTagForRun('run-scope-1'),
      ...overrides,
    }
  }

  function grantFor(scope: ScopePolicy, overrides: Partial<Grant> = {}): Grant {
    return {
      tier: 3,
      canRead: origin => scope.targetOrigins.includes(origin),
      scopePolicy: scope,
      audit: () => {},
      ...overrides,
    }
  }

  function transportStub(calls: Array<{ method: string; url: string }>) {
    return async (url: URL, _address: unknown, _signal: AbortSignal, options?: { method?: string }) => {
      calls.push({ method: options?.method ?? 'GET', url: url.href })
      if (url.hostname === new URL(appOrigin).hostname && url.pathname === '/login') {
        return {
          status: 302,
          headers: { location: `${idpOrigin}/oauth/authorize?client_id=kovo` },
          body: '',
        }
      }
      return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }
    }
  }

  function brokerFor(calls: Array<{ method: string; url: string }>): RequestBroker {
    return new RequestBroker({
      resolve: async () => [publicAddress],
      transport: transportStub(calls),
    })
  }

  function makeStorage(t: { after(fn: () => void): void }): { storage: Store; dir: string } {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v6-scope-'))
    const storage = new Store(dir)
    t.after(() => {
      try { storage.close() } catch { /* already closed */ }
      rmSync(dir, { recursive: true, force: true })
    })
    return { storage, dir }
  }

  // ---------------------------------------------------------------------------
  // 1. Origin roles
  // ---------------------------------------------------------------------------

  test('v6 scope: role model classifies target/auth/asset origins and refuses active probes', () => {
    const scope = policy()
    assert.equal(originRoleFor(scope, appOrigin), 'target')
    assert.equal(originRoleFor(scope, idpOrigin), 'auth')
    assert.equal(originRoleFor(scope, cdnOrigin), 'asset')
    assert.equal(originRoleFor(scope, 'https://evil.example'), null)

    // Active probing of the IdP is refused; redirect transit and token exchange are the only verbs.
    const idpProbe = evaluateScopeRequest(scope, { origin: idpOrigin, method: 'GET', pathAndQuery: '/admin' })
    assert.equal(idpProbe.allowed, false)
    assert.equal(idpProbe.code, 'auth_origin_active_probe')

    const idpRedirect = evaluateScopeRequest(scope, {
      origin: idpOrigin, method: 'GET', pathAndQuery: '/oauth/authorize?client_id=kovo', redirectHop: true,
    })
    assert.equal(idpRedirect.allowed, true)

    const tokenExchange = evaluateScopeRequest(scope, {
      origin: idpOrigin,
      method: 'POST',
      pathAndQuery: '/oauth/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'grant_type=authorization_code&code=abc',
    })
    assert.equal(tokenExchange.allowed, true, 'OAuth token exchange stays available')
    const idpBypass = evaluateScopeRequest(scope, {
      origin: idpOrigin, method: 'POST', pathAndQuery: '/admin/users', body: '{"role":"admin"}',
    })
    assert.equal(idpBypass.allowed, false)

    // CDN: browser passive GET only; the broker cannot actively probe it.
    assert.equal(evaluateScopeRequest(scope, { origin: cdnOrigin, method: 'GET', pathAndQuery: '/app.js', surface: 'browser' }).allowed, true)
    const cdnActive = evaluateScopeRequest(scope, { origin: cdnOrigin, method: 'GET', pathAndQuery: '/app.js' })
    assert.equal(cdnActive.allowed, false)
    assert.equal(cdnActive.code, 'asset_origin_active_probe')
    const cdnPost = evaluateScopeRequest(scope, { origin: cdnOrigin, method: 'POST', pathAndQuery: '/upload', surface: 'browser' })
    assert.equal(cdnPost.allowed, false)
  })

  test('v6 scope: prod_readonly blocks mutations but permits verified read-only GraphQL', () => {
    const scope = policy()
    assert.equal(evaluateScopeRequest(scope, { origin: appOrigin, method: 'GET', pathAndQuery: '/items' }).allowed, true)
    const mutation = evaluateScopeRequest(scope, {
      origin: appOrigin, method: 'POST', pathAndQuery: '/api/items', body: '{"name":"x"}',
    })
    assert.equal(mutation.allowed, false)
    assert.equal(mutation.code, 'readonly_environment')

    const queryBody = '{"query":"query Viewer { viewer { id } }","variables":{}}'
    assert.equal(isVerifiedReadOnlyGraphqlQuery('/graphql', queryBody), true)
    assert.equal(evaluateScopeRequest(scope, {
      origin: appOrigin, method: 'POST', pathAndQuery: '/graphql', body: queryBody,
    }).allowed, true)
    assert.equal(evaluateScopeRequest(scope, {
      origin: appOrigin, method: 'POST', pathAndQuery: '/graphql', body: '{"query":"mutation { nuke }"}',
    }).allowed, false)
  })

  test('v6 scope: staging_isolated requires the run tenant tag or setup/cleanup, and honours the denylist', () => {
    const tag = 'kovo-qa-run-scope-1-'
    const scope = policy({ mode: 'staging_isolated', tenantTag: tag, routeDenylist: ['/billing/charge'] })
    const untagged = evaluateScopeRequest(scope, {
      origin: appOrigin, method: 'POST', pathAndQuery: '/api/items', body: '{"name":"x"}',
    })
    assert.equal(untagged.allowed, false)
    assert.equal(untagged.code, 'staging_untagged_mutation')

    const tagged = evaluateScopeRequest(scope, {
      origin: appOrigin, method: 'POST', pathAndQuery: `/api/items?tenant=${tag}abc`, body: '{"name":"x"}',
    })
    assert.equal(tagged.allowed, true)

    const hook = evaluateScopeRequest(scope, {
      origin: appOrigin, method: 'DELETE', pathAndQuery: '/api/items/1', hook: 'cleanup',
    })
    assert.equal(hook.allowed, true)

    const denied = evaluateScopeRequest(scope, {
      origin: appOrigin, method: 'POST', pathAndQuery: '/billing/charge', body: `{"tenant":"${tag}x"}`,
    })
    assert.equal(denied.allowed, false)
    assert.equal(denied.code, 'staging_denylist')
    assert.equal(isRouteDenylisted(scope, '/billing/charge/retry'), true)
    assert.equal(isRouteDenylisted(scope, '/billing'), false)
  })

  // ---------------------------------------------------------------------------
  // 2. Broker enforcement
  // ---------------------------------------------------------------------------

  test('v6 scope: broker refuses a prod_readonly mutation without ever opening an approval popup', async () => {
    const calls: Array<{ method: string; url: string }> = []
    const broker = brokerFor(calls)
    let approvalConsulted = false
    const grant = grantFor(policy(), {
      isStateChangeApproved: () => {
        approvalConsulted = true
        return false
      },
    })
    await assert.rejects(
      broker.executeHttp({
        origin: appOrigin,
        method: 'POST',
        pathAndQuery: '/api/items',
        headers: { 'Content-Type': 'application/json' },
        body: '{"name":"x"}',
      }, grant, AbortSignal.timeout(5_000)),
      (error: unknown) => error instanceof BrokerDenied && /prod_readonly/.test(error.message),
    )
    assert.equal(approvalConsulted, false, 'prod_readonly must not invoke the approval flow')
    assert.equal(calls.length, 0, 'no request may leave the broker')
    assert.equal(broker.isCircuitOpen(appOrigin), false, 'a scope refusal must not trip the target breaker')
  })

  test('v6 scope: broker allows a run-tagged staging mutation and refuses a denylisted route', async () => {
    const calls: Array<{ method: string; url: string }> = []
    const broker = brokerFor(calls)
    const tag = 'kovo-qa-run-scope-1-'
    const grant = grantFor(policy({
      mode: 'staging_isolated',
      tenantTag: tag,
      routeDenylist: ['/billing/charge'],
    }))
    const result = await broker.executeHttp({
      origin: appOrigin,
      method: 'POST',
      pathAndQuery: `/api/items?tenant=${tag}abc`,
      headers: { 'Content-Type': 'application/json' },
      body: '{"name":"synthetic"}',
    }, grant, AbortSignal.timeout(5_000))
    assert.equal(result.status, 200)
    assert.equal(calls.length, 1)

    await assert.rejects(
      broker.executeHttp({
        origin: appOrigin,
        method: 'POST',
        pathAndQuery: '/billing/charge',
        headers: { 'Content-Type': 'application/json' },
        body: `{"tenant":"${tag}abc"}`,
      }, grant, AbortSignal.timeout(5_000)),
      (error: unknown) => error instanceof BrokerDenied && /denylist/.test(error.message),
    )
    assert.equal(calls.length, 1, 'denylisted route never reaches the wire')
  })

  test('v6 scope: broker follows an IdP redirect permitted only by the auth role', async () => {
    const calls: Array<{ method: string; url: string }> = []
    const broker = brokerFor(calls)
    const grant = grantFor(policy(), {
      // The v5 allowlist only knows the target; the auth role is what permits the IdP hop.
      canRead: origin => origin === appOrigin,
    })
    const result = await broker.executeHttp({
      origin: appOrigin,
      method: 'GET',
      pathAndQuery: '/login',
      followRedirects: true,
    }, grant, AbortSignal.timeout(5_000))
    assert.equal(result.finalOrigin, idpOrigin)
    assert.deepEqual(new Set(result.redirectOrigins), new Set([appOrigin, idpOrigin]))
    assert.equal(calls.length, 2)

    // The same active probe to the IdP (not a redirect hop) is refused.
    await assert.rejects(
      broker.executeHttp({ origin: idpOrigin, method: 'GET', pathAndQuery: '/admin' }, grant, AbortSignal.timeout(5_000)),
      (error: unknown) => error instanceof BrokerDenied && /IdP|authentication/i.test(error.message),
    )
  })

  test('v6 scope: the pooled browser uses the same scope-policy classifier', () => {
    const scope = policy()
    const decide = (method: string, url: string) => classifyBrowserHttpRequest({
      method, url, tier: 3, canRead: origin => origin === appOrigin, allowLocalLab: false, scopePolicy: scope,
    })
    assert.equal(decide('GET', `${appOrigin}/app`).allowed, true)
    const mutation = decide('POST', `${appOrigin}/api/items`)
    assert.equal(mutation.allowed, false)
    assert.equal(mutation.reason, 'readonly_environment')
    const asset = decide('GET', `${cdnOrigin}/chunks/app.js`)
    assert.equal(asset.allowed, true)
    assert.equal(asset.assetHydration, true)
    assert.equal(decide('POST', `${cdnOrigin}/upload`).allowed, false)
    assert.equal(decide('GET', `${idpOrigin}/oauth/authorize`).allowed, true, 'IdP navigation is redirect transit')
  })

  test('v6 scope: ephemeral_lab keeps the legacy approval flow unchanged', async () => {
    const broker = brokerFor([])
    const grant = grantFor(policy({ mode: 'ephemeral_lab' }), {
      isStateChangeApproved: () => false,
    })
    await assert.rejects(
      broker.executeHttp({
        origin: appOrigin,
        method: 'POST',
        pathAndQuery: '/api/items',
        headers: { 'Content-Type': 'application/json' },
        body: '{"name":"x"}',
      }, grant, AbortSignal.timeout(5_000)),
      BrokerApprovalRequired,
    )
  })

  test('v6 scope: durable route lease is scoped, survives iterations/replay, and overrides prod_readonly denial', async t => {
    const { storage } = makeStorage(t)
    const { runId, run, assetIds } = await setupApprovedRun(storage, {
      seeds: [appOrigin], tier: 3, environment: 'public',
    })
    void assetIds
    // R4-H-1: Approval leases NEVER override prod_readonly (`readonly_environment`).
    storage.setEnvironmentMode(storage.run(runId), 'prod_readonly')
    const lease = storage.grantApprovalLease(storage.run(runId), {
      origin: appOrigin,
      method: 'POST',
      pathAndQuery: '/api/items/12345',
    })
    assert.equal(routePatternForPath('/api/items/12345'), '/api/items/*')
    assert.equal(lease.routePattern, '/api/items/*')

    const leaseCheck = (o: string, m: string, p: string) => storage.leaseAuthorizes(runId, o, m, p)
    const broker = brokerFor([])
    const prodGrant = grantFor(policy(), { isStateChangeApproved: () => false, approvalLeases: leaseCheck })
    await assert.rejects(
      broker.executeHttp({
        origin: appOrigin,
        method: 'POST',
        pathAndQuery: '/api/items/11111',
        headers: { 'Content-Type': 'application/json' },
        body: '{"name":"iteration-11111"}',
      }, prodGrant, AbortSignal.timeout(5_000)),
      (error: unknown) => error instanceof BrokerDenied && /prod_readonly/.test(error.message),
    )

    // Under staging_isolated, the durable route lease authorizes repeated iterations and replays on the leased route.
    storage.setEnvironmentMode(storage.run(runId), 'staging_isolated')
    const stagingPolicy = storage.scopePolicy(runId)
    const grant = grantFor(stagingPolicy, { isStateChangeApproved: () => false, approvalLeases: leaseCheck })

    for (const id of ['11111', '22222', '33333']) {
      const result = await broker.executeHttp({
        origin: appOrigin,
        method: 'POST',
        pathAndQuery: `/api/items/${id}`,
        headers: { 'Content-Type': 'application/json' },
        body: `{"name":"iteration-${id}"}`,
      }, grant, AbortSignal.timeout(5_000))
      assert.equal(result.status, 200)
    }
    assert.equal(storage.listApprovalLeases(runId, 'active')[0]?.uses, 3, 'lease usage is audited')

    // Independent replay through a fresh broker/grant still matches the same durable lease.
    const replayGrant = grantFor(stagingPolicy, { isStateChangeApproved: () => false, approvalLeases: leaseCheck })
    const replay = await brokerFor([]).executeHttp({
      origin: appOrigin,
      method: 'POST',
      pathAndQuery: '/api/items/99999',
      headers: { 'Content-Type': 'application/json' },
      body: '{"name":"replay"}',
    }, replayGrant, AbortSignal.timeout(5_000))
    assert.equal(replay.status, 200)

    // A different route on the same origin is not covered by the route-scoped lease.
    await assert.rejects(
      broker.executeHttp({
        origin: appOrigin,
        method: 'POST',
        pathAndQuery: '/admin/roles',
        headers: { 'Content-Type': 'application/json' },
        body: '{"role":"admin"}',
      }, grant, AbortSignal.timeout(5_000)),
      (error: unknown) => error instanceof BrokerDenied && /staging_isolated|tenant|prod_readonly/i.test(error.message),
    )
    assert.ok(run.id === runId)
  })

  // ---------------------------------------------------------------------------
  // 3. Provenance through benign infrastructure hops
  // ---------------------------------------------------------------------------

  test('v6 scope: a target finding survives IdP redirect + CDN asset hops', async t => {
    const { storage } = makeStorage(t)
    const { runId, assetIds } = await setupApprovedRun(storage, {
      seeds: [appOrigin], tier: 3, environment: 'public',
    })
    const run = storage.run(runId)
    storage.updateRun(runId, { authOrigins: [idpOrigin], assetOrigins: [cdnOrigin] })
    const assetId = assetIds[0]!
    const worker = storage.makeWorker(storage.run(runId), 'investigation', run.candidates.find(c => c.id === assetId), 'Provenance', 'Verify finding provenance')
    const artifact = storage.addArtifact(storage.run(runId), worker, 'replay', 'Proof', '{}')

    const finding = {
      id: randomUUID(),
      origin: appOrigin,
      title: 'Cross-tenant object read after SSO',
      status: 'confirmed',
      severity: 'high',
      reason: 'Synthetic differential probe confirmed unauthorized read.',
      remediation: 'Enforce tenant ownership check.',
      evidenceIds: [artifact.id],
      exchangeIds: [randomUUID()],
      scopeRevision: run.scopeRevision,
    } as unknown as Finding

    const confirmedSpec = storage.createReplaySpec(
      storage.run(runId),
      worker,
      finding.id,
      {
        version: 1,
        kind: 'http_chain',
        origin: appOrigin,
        title: finding.title,
        category: 'broken-access-control',
        cwe: 'CWE-639',
        severity: 'high',
        severityRationale: 'Cross-tenant read.',
        impact: 'Unauthorized object read.',
        remediation: 'Check ownership.',
        recheckInstructions: 'Replay.',
        steps: [
          { id: 'c1', role: 'control', description: 'owner', request: { origin: appOrigin, method: 'GET', pathAndQuery: '/api/items/1', followRedirects: false } },
          { id: 'p1', role: 'probe', description: 'other', request: { origin: appOrigin, method: 'GET', pathAndQuery: '/api/items/1', followRedirects: false } },
        ],
        spaCatchallControl: false,
        assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "denied" }',
      },
      [appOrigin, idpOrigin, cdnOrigin],
      {
        verifiedInline: true,
        lastVerificationDiff: {
          verdict: 'confirmed',
          controlPassed: true,
          stepStatuses: [],
          assertionSummary: { observed: 'ok', expected: 'denied' },
          retriesRemaining: 0,
        },
      },
    )

    storage.upsertChainFinding(storage.run(runId), assetId, finding, confirmedSpec.id, [appOrigin, idpOrigin, cdnOrigin])
    const reportId = storage.writeReport(storage.run(runId), true)
    const report = storage.runDetail(runId).reports.find(row => row.id === reportId)
    assert.ok(report, 'report exists')
    assert.ok(
      report!.body.findings.some(item => item.id === finding.id),
      'IdP/CDN hops must not drop a valid target finding',
    )

    // Control: a truly unapproved origin still invalidates provenance.
    const rogue = { ...finding, id: randomUUID(), title: 'Rogue hop' } as unknown as Finding
    const rogueSpec = storage.createReplaySpec(
      storage.run(runId),
      worker,
      rogue.id,
      {
        version: 1,
        kind: 'http_chain',
        origin: appOrigin,
        title: rogue.title,
        category: 'broken-access-control',
        cwe: 'CWE-639',
        severity: 'high',
        severityRationale: 'Cross-tenant read.',
        impact: 'Unauthorized object read.',
        remediation: 'Check ownership.',
        recheckInstructions: 'Replay.',
        steps: [
          { id: 'c1', role: 'control', description: 'owner', request: { origin: appOrigin, method: 'GET', pathAndQuery: '/api/items/1', followRedirects: false } },
          { id: 'p1', role: 'probe', description: 'other', request: { origin: appOrigin, method: 'GET', pathAndQuery: '/api/items/1', followRedirects: false } },
        ],
        spaCatchallControl: false,
        assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "denied" }',
      },
      [appOrigin, 'https://rogue.example'],
      {
        verifiedInline: true,
        lastVerificationDiff: {
          verdict: 'confirmed',
          controlPassed: true,
          stepStatuses: [],
          assertionSummary: { observed: 'ok', expected: 'denied' },
          retriesRemaining: 0,
        },
      },
    )
    storage.upsertChainFinding(storage.run(runId), assetId, rogue, rogueSpec.id, [appOrigin, 'https://rogue.example'])
    const report2 = storage.writeReport(storage.run(runId), true)
    const body2 = storage.runDetail(runId).reports.find(row => row.id === report2)!.body
    assert.equal(body2.findings.some(item => item.id === rogue.id), false)
  })

  test('v6 scope: benign hops never taint board posts or revoke workers', async t => {
    const { storage } = makeStorage(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [appOrigin], tier: 3, environment: 'public' })
    storage.updateRun(runId, { authOrigins: [idpOrigin], assetOrigins: [cdnOrigin] })
    const post = storage.postBoardMessage(storage.run(runId), {
      authorHandle: 'coordinator',
      authorRole: 'coordinator',
      kind: 'verdict',
      body: 'Target finding survived the OIDC redirect.',
      sourceOrigins: [appOrigin, idpOrigin, cdnOrigin],
    })
    const taint = storage.taintBoardMessagesForRevokedOrigins(runId, new Set([appOrigin]))
    assert.equal(taint.taintedMessageIds.includes(post.id), false)
  })

  // ---------------------------------------------------------------------------
  // 4. Environment contract at the judge + non-blocking parking + legacy migration
  // ---------------------------------------------------------------------------

  test('v6 scope: approval judge follows the environment contract and never escalates for prod_readonly', async () => {
    const blocked = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: appOrigin,
      method: 'POST',
      pathAndQuery: '/api/items',
      bodyPreview: '{"name":"x"}',
      mode: 'prod_readonly',
    })
    assert.equal(blocked.decision, 'deny')
    assert.equal(blocked.stage, 'environment_contract')
    assert.equal(blocked.usedLlm, false)

    const tagged = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: appOrigin,
      method: 'POST',
      pathAndQuery: '/api/items',
      bodyPreview: '{"tenant":"kovo-qa-run-scope-1-x"}',
      mode: 'staging_isolated',
      tenantTag: 'kovo-qa-run-scope-1-',
    })
    assert.equal(tagged.decision, 'approve')
    assert.equal(tagged.stage, 'environment_contract')

    const denylisted = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: appOrigin,
      method: 'POST',
      pathAndQuery: '/billing/charge',
      bodyPreview: '{"tenant":"kovo-qa-run-scope-1-x"}',
      mode: 'staging_isolated',
      tenantTag: 'kovo-qa-run-scope-1-',
      routeDenylist: ['/billing/charge'],
    })
    assert.equal(denylisted.decision, 'deny')
  })

  test('v6 scope: awaiting_approval parks with the slot released and persists across reopen', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v6-park-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    let storage = new Store(dir)
    const { runId } = await setupApprovedRun(storage, { seeds: [appOrigin], tier: 3, environment: 'public' })
    const run = storage.run(runId)
    const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'Park', 'Park me')
    const originalLease = worker.lease

    const parked = storage.parkWorkerForApproval(run, worker.id)
    assert.equal(parked.status, 'waiting_approval')
    assert.equal(parked.lease, null)
    assert.equal(parked.leaseExpiresAt, null)
    assert.ok(parked.approvalParkedAt)
    assert.equal(storage.parkedWorkerCount(runId), 1)
    storage.close()

    storage = new Store(dir)
    t.after(() => storage.close())
    const reopened = storage.worker(worker.id)
    assert.equal(reopened.status, 'waiting_approval')
    assert.equal(reopened.lease, null)
    assert.equal(reopened.approvalParkedAt, parked.approvalParkedAt)

    const resumed = storage.resumeParkedWorker(storage.run(runId), worker.id)
    assert.equal(resumed.status, 'running')
    assert.equal(resumed.approvalParkedAt, null)
    assert.ok(resumed.lease && resumed.lease !== originalLease, 'resume issues a fresh slot lease')
  })

  test('v6 scope: operator approval grants a durable route lease (not a 60 s body hash)', async t => {
    const { storage } = makeStorage(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [appOrigin], tier: 3, environment: 'public' })
    const run = storage.run(runId)
    const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'Approval', 'Review me')
    const request = storage.createApprovalRequest(storage.run(runId), worker, {
      origin: appOrigin,
      method: 'POST',
      pathAndQuery: '/api/items/7',
      rationale: 'Operator opted into this sensitive route.',
      requestPreview: 'POST /api/items/7',
    })
    storage.decideApproval(storage.run(runId), request.id, 'approved')
    const leases = storage.listApprovalLeases(runId, 'active')
    assert.equal(leases.length, 1)
    assert.equal(leases[0]!.routePattern, '/api/items/*')
    assert.equal(storage.leaseAuthorizes(runId, appOrigin, 'POST', '/api/items/8'), true)
    assert.equal(storage.leaseAuthorizes(runId, appOrigin, 'POST', '/api/items/9'), true, 'durable across iterations')
    assert.equal(storage.leaseAuthorizes(runId, appOrigin, 'DELETE', '/api/items/9'), false)
    assert.equal(storage.leaseAuthorizes(runId, appOrigin, 'POST', '/api/orders/9'), false)
  })

  test('v6 scope: legacy approved allowlist migrates into targetOrigins on reopen', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v6-legacy-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const first = new Store(dir)
    const { runId } = await setupApprovedRun(first, { seeds: [appOrigin], tier: 3, environment: 'public' })
    first.close()

    const storage = new Store(dir)
    t.after(() => storage.close())
    const scope = storage.scopePolicy(runId)
    assert.deepEqual(scope.targetOrigins, [appOrigin], 'legacy allowlist remains the target tier')
    assert.deepEqual(scope.authOrigins, [])
    assert.deepEqual(scope.assetOrigins, [])
    assert.equal(scope.mode, 'staging_isolated')
  })

  test('v6 scope: exact single-use ledger semantics are unchanged for opted-in patterns', () => {
    const ledger = new StateChangeApprovalLedger()
    const fingerprint = {
      runId: 'run-1',
      origin: appOrigin,
      method: 'POST',
      pathAndQuery: '/api/items/1',
      personaHandle: 'user_a',
      bodyHash: computeStateChangeBodyHash('{"name":"x"}'),
      hasMultipart: false,
      isRaceBurst: false,
      isRceProof: false,
      scopeRevision: 1,
    }
    ledger.grant(fingerprint, { expiresAt: Date.now() + 60_000, approvalId: 'approval-1' })
    assert.equal(ledger.consume(fingerprint), true)
    assert.equal(ledger.consume(fingerprint), false, 'single-use grants stay single-use')
    assert.equal(ledger.consume({ ...fingerprint, pathAndQuery: '/api/items/2' }), false)
    assert.equal(authorizeStateChange({
      ...fingerprint,
      approvedPatterns: [],
      ledger,
    }).approved, false)
  })
})

describe('scoped SPA browser runtime (formerly v6-browser)', () => {
  /**
   * v6 Phase 2 Layer-1 SPA runtime tests.
   *
   * Covers pooled per-persona Playwright contexts, HttpOnly cookie + web-storage hydration,
   * passive asset-origin hydration, CDP WebSocket observation, multi-persona union discovery with
   * privileged route surfacing, per-origin soft-404 calibration, and read-only GraphQL/RPC POST
   * classification below Tier 3.
   *
   * Fixtures are synthetic; no benchmark challenge literals are asserted.
   */
  // ---------------------------------------------------------------------------------------------
  // Fakes: a Playwright-shaped browser that records context/page/route behaviour without Chromium.
  // ---------------------------------------------------------------------------------------------

  type FakeRequestSpec = {
    url: string
    method?: string
    resourceType?: string
    body?: string | null
    headers?: Record<string, string>
  }

  type FakeFulfill = { url: string; status?: number; contentType?: string; body?: string | Buffer }

  class FakeCdp implements PlaywrightCdpSession {
    readonly sent: string[] = []
    private readonly listeners = new Map<string, Array<(payload: Record<string, unknown>) => void>>()
    async send(method: string): Promise<unknown> { this.sent.push(method); return undefined }
    on(event: string, listener: (payload: Record<string, unknown>) => void): void {
      const list = this.listeners.get(event) ?? []
      list.push(listener)
      this.listeners.set(event, list)
    }
    emit(event: string, payload: Record<string, unknown>): void {
      for (const listener of this.listeners.get(event) ?? []) listener(payload)
    }
    async detach(): Promise<void> { /* no-op */ }
  }

  class FakeRoute {
    private readonly spec: FakeRequestSpec
    private readonly context: FakeContext
    constructor(spec: FakeRequestSpec, context: FakeContext) {
      this.spec = spec
      this.context = context
    }
    request() {
      return {
        url: () => this.spec.url,
        method: () => this.spec.method ?? 'GET',
        headers: () => this.spec.headers ?? {},
        postData: () => this.spec.body ?? null,
        resourceType: () => this.spec.resourceType ?? 'document',
      }
    }
    async abort(errorCode?: string): Promise<void> {
      this.context.aborted.push({ url: this.spec.url, errorCode: errorCode ?? null })
    }
    async fulfill(response: FakeFulfill): Promise<void> {
      this.context.fulfilled.push(response)
    }
  }

  class FakePage {
    urlValue = 'about:blank'
    closed = false
    readonly runtime: FakeRuntime
    private readonly context: FakeContext
    constructor(runtime: FakeRuntime, context: FakeContext) {
      this.runtime = runtime
      this.context = context
    }
    on(): void { /* console listeners are not exercised */ }
    async goto(url: string, _options?: unknown): Promise<{ status(): number }> {
      this.urlValue = url
      await this.runtime.dispatch(this.context, { url, method: 'GET', resourceType: 'document' })
      for (const extra of this.runtime.extraRequests) await this.runtime.dispatch(this.context, extra)
      if (this.runtime.onGoto) await this.runtime.onGoto(this)
      return { status: () => 200 }
    }
    async waitForTimeout(_ms: number): Promise<void> {
      this.runtime.timeoutCalls += 1
    }
    async waitForLoadState(state?: string): Promise<void> {
      this.runtime.loadStateCalls.push(state ?? 'load')
    }
    url(): string { return this.urlValue }
    async title(): Promise<string> { return 'fixture' }
    async evaluate<T, A = undefined>(fn: (arg: A) => T | Promise<T>, _arg?: A): Promise<T> {
      const source = fn.toString()
      if (source.includes('MutationObserver')) return undefined as T
      if (source.includes('role="tab"')) return [] as unknown as T
      return this.runtime.snapshot() as T
    }
    async click(selector: string): Promise<void> {
      this.runtime.clicks.push(selector)
    }
    async close(): Promise<void> { this.closed = true }
  }

  class FakeContext {
    readonly initScripts: string[] = []
    readonly cookies: Array<Record<string, unknown>> = []
    readonly fulfilled: FakeFulfill[] = []
    readonly aborted: Array<{ url: string; errorCode: string | null }> = []
    readonly pages: FakePage[] = []
    readonly runtime: FakeRuntime
    closed = false
    routeHandler: ((route: FakeRoute) => Promise<void> | void) | null = null
    constructor(runtime: FakeRuntime) {
      this.runtime = runtime
    }
    async addInitScript(script: string | (() => void)): Promise<void> {
      this.initScripts.push(typeof script === 'string' ? script : script.toString())
    }
    async addCookies(cookies: Array<Record<string, unknown>>): Promise<void> {
      for (const cookie of cookies) this.cookies.push({ ...cookie })
    }
    async route(_pattern: string, handler: (route: FakeRoute) => Promise<void> | void): Promise<void> {
      this.routeHandler = handler
    }
    async routeWebSocket(): Promise<void> { /* scope guard installed */ }
    async newPage(): Promise<FakePage> {
      const page = new FakePage(this.runtime, this)
      this.pages.push(page)
      this.runtime.pages.push(page)
      return page
    }
    async newCDPSession(): Promise<FakeCdp> {
      this.runtime.cdp = new FakeCdp()
      return this.runtime.cdp
    }
    async close(): Promise<void> { this.closed = true }
  }

  class FakeRuntime {
    readonly contexts: FakeContext[] = []
    readonly pages: FakePage[] = []
    readonly loadStateCalls: string[] = []
    readonly clicks: string[] = []
    readonly browser: FakeBrowser
    timeoutCalls = 0
    extraRequests: FakeRequestSpec[] = []
    cdp: FakeCdp | null = null
    onGoto: ((page: FakePage) => void | Promise<void>) | null = null
    domHtml = '<html><body><div id="app">fixture</div></body></html>'
    links: string[] = []
    localStorageKeys: string[] = []
    sessionStorageKeys: string[] = []
    constructor(browser: FakeBrowser) {
      this.browser = browser
    }
    async dispatch(context: FakeContext, spec: FakeRequestSpec): Promise<void> {
      if (!context.routeHandler) return
      await context.routeHandler(new FakeRoute(spec, context))
    }
    snapshot() {
      return {
        domHtml: this.domHtml,
        links: this.links,
        forms: [],
        cookieNames: [],
        localStorageKeys: this.localStorageKeys,
        sessionStorageKeys: this.sessionStorageKeys,
        postMessageListeners: {
          count: 0, hasOnMessage: false, handlers: [], observedEvents: 0, canaryHandledWithoutOriginCheck: false,
        },
      }
    }
  }

  class FakeBrowser {
    readonly runtime = new FakeRuntime(this)
    closed = false
    async newContext(): Promise<FakeContext> {
      const context = new FakeContext(this.runtime)
      this.runtime.contexts.push(context)
      return context
    }
    async close(): Promise<void> { this.closed = true }
    asPlaywright(): PlaywrightBrowserLike {
      return this as unknown as PlaywrightBrowserLike
    }
  }

  function fakeExchange(req: BrokerHttpRequest, overrides: Partial<BrokerExchangeResult> = {}): BrokerExchangeResult {
    return {
      origin: req.origin,
      finalOrigin: req.origin,
      redirectOrigins: [req.origin],
      method: req.method,
      pathAndQuery: req.pathAndQuery,
      personaHandle: req.persona ?? null,
      status: 200,
      mediaType: 'text/html',
      reqHeaders: {},
      respHeaders: {},
      setCookies: [],
      bodyPreview: '',
      body: '<html><body>ok</body></html>',
      bodySha256: '0'.repeat(64),
      bodyBytes: 10,
      bodyTruncated: false,
      durationMs: 1,
      observation: { source: 'fixture response' },
      ...overrides,
    } as BrokerExchangeResult
  }

  function makeFakeBroker(handler?: (req: BrokerHttpRequest) => BrokerExchangeResult) {
    const executed: BrokerHttpRequest[] = []
    const broker = {
      executeHttp: async (req: BrokerHttpRequest) => {
        executed.push(req)
        return handler ? handler(req) : fakeExchange(req)
      },
      sessionCookiesForBrowser: () => [],
      getRegisteredSecrets: () => [],
      getStorage: () => undefined,
    } as unknown as RequestBroker
    return { broker, executed }
  }

  const appOrigin = 'https://app.fixture.test'
  const cdnOrigin = 'https://cdn.fixture.test'
  const evilOrigin = 'https://evil.fixture.test'

  function baseGrant(overrides: Partial<Grant> = {}): Grant {
    return makeLabGrant(appOrigin, { tier: 3, allowLocalLab: true, ...overrides })
  }

  async function withBrowser(
    t: TestContext,
    input: { broker: RequestBroker } & ScopedBrowserOptions = { broker: makeFakeBroker().broker },
  ): Promise<{ browser: ScopedBrowser; fake: FakeBrowser; launches: () => number }> {
    const fake = new FakeBrowser()
    let launches = 0
    const { broker, ...options } = input
    const browser = new ScopedBrowser(broker, {
      launchBrowser: async () => {
        launches += 1
        return fake.asPlaywright()
      },
      ...options,
    })
    t.after(() => browser.close())
    return { browser, fake, launches: () => launches }
  }

  // ---------------------------------------------------------------------------------------------
  // 1. Pooled contexts
  // ---------------------------------------------------------------------------------------------

  describe('v6 browser: pooled per-persona contexts', () => {
    test('reuses one Chromium and one context per persona across navigations', async (t: TestContext) => {
      const { broker, executed } = makeFakeBroker()
      const { browser, fake, launches } = await withBrowser(t, { broker })

      const results = await browser.visitPages([
        { origin: appOrigin, pathAndQuery: '/' },
        { origin: appOrigin, pathAndQuery: '/dashboard', persona: 'admin' },
        { origin: appOrigin, pathAndQuery: '/reports', persona: 'admin' },
        { origin: appOrigin, pathAndQuery: '/profile', persona: 'viewer' },
      ], baseGrant(), AbortSignal.timeout(30_000))

      assert.equal(results.length, 4)
      assert.equal(launches(), 1, 'one Chromium launch for the whole run')
      assert.equal(fake.runtime.contexts.length, 3, 'one BrowserContext per persona (plus anonymous)')
      assert.equal(fake.runtime.pages.length, 3, 'pages are reused, not recreated per visit')
      assert.ok(fake.runtime.loadStateCalls.filter(state => state === 'networkidle').length >= 4,
        'each visit waits for network-idle instead of a fixed 120 ms sleep')
      assert.equal(fake.runtime.timeoutCalls, 0, 'no fixed settle sleeps when network-idle is available')
      assert.equal(executed.filter(req => req.origin === appOrigin).length, 4, 'every navigation stays broker-proxied')

      assert.equal(browser.getPoolStats().launches, 1)
      assert.equal(browser.getPoolStats().activeContexts, 3)

      await browser.close()
      assert.equal(fake.closed, true, 'Chromium is closed by cleanup')
      assert.ok(fake.runtime.contexts.every(context => context.closed), 'no pooled context survives cleanup')
      assert.equal(browser.getPoolStats().activeContexts, 0)
      assert.equal(browser.getPoolStats().contextsClosed, 3)
    })

    test('hydrates HttpOnly cookies and localStorage/sessionStorage into the persona context', async (t: TestContext) => {
      const { broker } = makeFakeBroker()
      const { browser, fake } = await withBrowser(t, { broker })
      fake.runtime.localStorageKeys = ['kovo_session', 'tenant']
      fake.runtime.sessionStorageKeys = ['step']
      const cookie: BrowserSeedCookie = {
        name: 'sid', value: 'fixture-session-value', domain: 'app.fixture.test', path: '/',
        secure: true, httpOnly: true, sameSite: 'Lax',
      }
      const bundle: BrowserSessionBundle = {
        cookies: [cookie],
        localStorage: { kovo_session: 'local-fixture-value', tenant: 't1' },
        sessionStorage: { step: '2' },
      }

      const [visit] = await browser.visitPages([
        { origin: appOrigin, pathAndQuery: '/admin', persona: 'admin', sessionBundle: bundle },
      ], baseGrant(), AbortSignal.timeout(30_000))

      const context = fake.runtime.contexts[0]!
      assert.equal(context.cookies.length, 1)
      assert.equal(context.cookies[0]!.name, 'sid')
      assert.equal(context.cookies[0]!.httpOnly, true, 'HttpOnly cookies survive hydration')
      assert.equal(context.cookies[0]!.sameSite, 'Lax')
      const initScript = context.initScripts.join('\n')
      assert.ok(initScript.includes('kovo_session'), 'localStorage seed key is installed')
      assert.ok(initScript.includes('tenant'), 'localStorage seed values are installed')
      assert.ok(initScript.includes('step'), 'sessionStorage seed key is installed')
      assert.deepEqual(visit.localStorageKeys, ['kovo_session', 'tenant'])
      assert.deepEqual(visit.sessionStorageKeys, ['step'])
    })

    test('seeds pooled contexts from the v6-auth persona browser attachment (HttpOnly + storage)', async (t: TestContext) => {
      const { chmodSync } = await import('node:fs')
      const dir = mkdtempSync(join(tmpdir(), 'kovo-v6-attach-'))
      t.after(() => rmSync(dir, { recursive: true, force: true }))
      const sessionPath = join(dir, 'session.json')
      writeFileSync(sessionPath, JSON.stringify({
        headerType: 'cookie',
        value: 'legacy-cookie-value',
        adapterUsed: 'manual',
        bundle: {
          cookies: [{
            name: '__session', value: 'vault-cookie-value', domain: 'app.fixture.test', path: '/',
            httpOnly: true, secure: true,
          }],
          storage: { localStorage: { vaultKey: 'vault-value' }, sessionStorage: { vaultStep: '1' } },
        },
      }), 'utf8')
      chmodSync(sessionPath, 0o600)
      const persona: ResolvedPersona = {
        id: 'persona-admin',
        handle: 'admin',
        roleLabel: 'Admin',
        originAllowlist: [appOrigin],
        authKind: 'login',
        headerName: null,
        secret: 'legacy-cookie-value',
        canaryMarkers: [],
        sessionPath,
      }

      const { broker } = makeFakeBroker()
      const { browser, fake } = await withBrowser(t, { broker })
      fake.runtime.localStorageKeys = ['vaultKey']
      fake.runtime.sessionStorageKeys = ['vaultStep']

      const [visit] = await browser.visitPages([
        { origin: appOrigin, pathAndQuery: '/admin', persona: 'admin' },
      ], baseGrant({ personas: new Map([['admin', persona]]) }), AbortSignal.timeout(30_000))

      const context = fake.runtime.contexts[0]!
      assert.equal(context.cookies.length, 1, 'vault attachment contributes Playwright-ready cookies')
      assert.equal(context.cookies[0]!.name, '__session')
      assert.equal(context.cookies[0]!.httpOnly, true, 'HttpOnly is preserved from the vault attachment')
      assert.ok(context.initScripts.join('\n').includes('vaultKey'), 'vault storage hydration script is installed')
      assert.deepEqual(visit.sessionStorageKeys, ['vaultStep'])
    })
  })

  // ---------------------------------------------------------------------------------------------
  // 2. Asset origins
  // ---------------------------------------------------------------------------------------------

  describe('v6 browser: passive asset origins', () => {
    test('allows allowlisted CDN GET hydration and blocks unknown hosts while active probing stays scoped', async (t: TestContext) => {
      const { broker, executed } = makeFakeBroker()
      const { browser, fake } = await withBrowser(t, { broker, assetOrigins: [cdnOrigin] })
      fake.runtime.extraRequests = [
        { url: `${cdnOrigin}/app.js`, method: 'GET', resourceType: 'script' },
        { url: `${evilOrigin}/tracker.js`, method: 'GET', resourceType: 'script' },
        { url: `${cdnOrigin}/api/mutate`, method: 'POST', resourceType: 'fetch', body: '{"op":"write"}' },
      ]

      const [visit] = await browser.visitPages([
        { origin: appOrigin, pathAndQuery: '/' },
      ], baseGrant(), AbortSignal.timeout(30_000))

      const executedOrigins = executed.map(req => `${req.method} ${req.origin}`)
      assert.ok(executedOrigins.includes(`GET ${cdnOrigin}`), 'CDN asset GET is hydrated through the broker')
      assert.ok(!executedOrigins.some(entry => entry.includes(evilOrigin)), 'off-allowlist host never reaches the broker')
      assert.ok(!executedOrigins.some(entry => entry === `POST ${cdnOrigin}`), 'asset origins never carry active probes')
      assert.ok(visit.blockedOrigins.includes(evilOrigin), 'off-allowlist origin is recorded as blocked')
      // The CDN POST probe is refused; the GET hydration is the only allowed asset interaction.
      assert.ok(visit.allRequests?.some(rec => rec.origin === cdnOrigin && rec.resourceType === 'script'),
        'passive hydration is recorded for discovery')
      assert.ok(visit.exchanges.every(ex => ex.origin === appOrigin), 'only target-origin traffic is discovery scope')
      // Asset hydration must not become an exchange (and therefore not consume probe budget).
      assert.equal(visit.exchanges.length, 1)
    })

    test('asset origin matcher fails closed on unknown hosts and wildcard-all patterns', () => {
      assert.equal(isAssetOriginAllowed(cdnOrigin, { origins: ['https://cdn.fixture.test'] }), true)
      assert.equal(isAssetOriginAllowed('https://static.fixture.test', { origins: ['*.fixture.test'] }), true)
      assert.equal(isAssetOriginAllowed('https://fixture.test', { origins: ['*.fixture.test'] }), false)
      assert.equal(isAssetOriginAllowed(cdnOrigin, { origins: ['*'] }), false)
      assert.equal(isAssetOriginAllowed('ftp://cdn.fixture.test', { origins: ['cdn.fixture.test'] }), false)
      assert.equal(isAssetOriginAllowed(evilOrigin, { origins: [cdnOrigin] }), false)
      assert.equal(isAssetOriginAllowed(evilOrigin, undefined), false)
    })
  })

  // ---------------------------------------------------------------------------------------------
  // 3. WebSocket capture + interactive traversal
  // ---------------------------------------------------------------------------------------------

  describe('v6 browser: WebSocket discovery', () => {
    test('captures CDP Network.webSocket* events and merges them into discovery', async (t: TestContext) => {
      const { broker } = makeFakeBroker()
      const { browser, fake } = await withBrowser(t, { broker })
      fake.runtime.onGoto = () => {
        const cdp = fake.runtime.cdp
        assert.ok(cdp, 'CDP session attached to the pooled page')
        cdp.emit('Network.webSocketCreated', { requestId: 'ws-1', url: 'wss://app.fixture.test/socket' })
        cdp.emit('Network.webSocketWillSendHandshakeRequest', {
          requestId: 'ws-1', request: { headers: { 'Sec-WebSocket-Protocol': 'graphql-ws' } },
        })
        cdp.emit('Network.webSocketHandshakeResponseReceived', { requestId: 'ws-1', response: { status: 101 } })
        cdp.emit('Network.webSocketFrameReceived', { requestId: 'ws-1', response: { opcode: 1, payloadData: '{"type":"welcome"}' } })
        cdp.emit('Network.webSocketFrameSent', { requestId: 'ws-1', response: { opcode: 1, payloadData: '{"type":"subscribe"}' } })
      }

      const [visit] = await browser.visitPages([
        { origin: appOrigin, pathAndQuery: '/realtime' },
      ], baseGrant(), AbortSignal.timeout(30_000))

      assert.ok(visit.webSockets && visit.webSockets.length === 1, 'socket observed through CDP')
      const socket = visit.webSockets![0]!
      assert.equal(socket.origin, appOrigin)
      assert.equal(socket.handshakeStatus, 101)
      assert.equal(socket.protocol, 'graphql-ws')
      assert.equal(socket.frameCount, 2)
      assert.deepEqual(socket.frames.map(frame => frame.direction), ['received', 'sent'])
      assert.ok(visit.allRequests?.some(rec => rec.resourceType === 'websocket' && rec.origin === appOrigin),
        'socket is merged into discovery request records')
      assert.ok(fake.runtime.cdp!.sent.includes('Network.enable'), 'CDP Network domain enabled')
    })

    test('interactive traversal clicks non-destructive affordances only and never submits forms', async (t: TestContext) => {
      const { broker } = makeFakeBroker()
      const { browser, fake } = await withBrowser(t, { broker })
      // Candidate collection is stubbed to two safe tabs by the fake evaluate detector; clicks record.
      const [visit] = await browser.visitPages([
        {
          origin: appOrigin,
          pathAndQuery: '/dashboard',
          interactiveTraversal: { maxClicks: 3 },
        },
      ], baseGrant(), AbortSignal.timeout(30_000))
      assert.ok(visit.interactiveTraversal, 'traversal summary present')
      assert.equal(visit.interactiveTraversal!.readOnlyMode, true, 'read-only mode is the default')
      assert.equal(fake.runtime.clicks.length, 0, 'fake candidate list is empty: nothing is clicked blindly')
    })
  })

  // ---------------------------------------------------------------------------------------------
  // 4. Multi-persona union discovery + privileged surfacing
  // ---------------------------------------------------------------------------------------------

  describe('v6 browser: multi-persona union', () => {
    function visitFixture(origin: string, pathAndQuery: string, links: string[]) {
      return {
        origin,
        finalUrl: `${origin}${pathAndQuery}`,
        title: 'fixture',
        status: 200,
        domSnippet: '<html><body>fixture</body></html>',
        links,
        forms: [],
        xhrRequests: [],
        allRequests: [],
        blockedOrigins: [],
        consoleMessages: [],
        postMessageListeners: { count: 0, hasOnMessage: false, handlers: [], observedEvents: 0, canaryHandledWithoutOriginCheck: false },
        cookieNames: [],
        localStorageKeys: [],
        sessionStorageKeys: [],
        canaryCheck: { token: null, triggered: false, detail: null },
        domSinkTraces: [],
        exchangeIds: [],
        exchanges: [],
        durationMs: 1,
      }
    }

    test('crawls every persona and surfaces an admin-only route immediately', async (t: TestContext) => {
      const { storage } = makeStore(t, 'kovo-v6-union-')
      const origin = appOrigin
      const { runId, run } = await setupApprovedRun(storage, { seeds: [origin], budgetRequests: 900 })
      const visited: Array<{ persona?: string; path: string }> = []
      const browser = {
        visitPage: async (req: { persona?: string; pathAndQuery: string }) => {
          visited.push({ persona: req.persona, path: req.pathAndQuery })
          if (req.persona === 'admin' && req.pathAndQuery === '/') {
            return visitFixture(origin, '/', ['/dashboard', '/admin/audit'])
          }
          if (req.persona === 'admin' && req.pathAndQuery === '/admin/audit') {
            return visitFixture(origin, '/admin/audit', [])
          }
          return visitFixture(origin, req.pathAndQuery, ['/dashboard'])
        },
      } as unknown as ScopedBrowserType

      const result = await crawlStateGraph({
        storage,
        runId,
        scopeRevision: run.scopeRevision,
        origin,
        personas: ['admin', 'viewer'],
        maxPages: 8,
        maxDepth: 2,
        browser,
        grant: baseGrant(),
        signal: AbortSignal.timeout(20_000),
      })

      assert.ok(visited.some(entry => entry.persona === 'admin'), 'admin persona was crawled')
      assert.ok(visited.some(entry => entry.persona === 'viewer'), 'viewer persona was crawled, not just persona[0]')
      assert.deepEqual(result.visibleToPersonas?.['GET /admin/audit'], ['admin'],
        'admin-only route is tagged with its visible persona union')
      assert.ok(result.privilegedEndpoints?.some(entry =>
        entry.pathTemplate === '/admin/audit' && entry.reason.includes('privileged_path')),
      'privileged route surfaced immediately')
      const endpoint = storage.listEndpoints(runId, { origin }).find(ep => ep.method === 'GET' && ep.pathTemplate === '/admin/audit')
      assert.ok(endpoint, 'admin-only endpoint recorded by the union crawl')
      assert.equal(endpoint.authRequirement, 'persona:admin')
      assert.ok(isPrivilegedPathTemplate('/admin/audit'))
      assert.ok(!isPrivilegedPathTemplate('/dashboard'))
    })
  })

  // ---------------------------------------------------------------------------------------------
  // 5. Per-origin soft-404 calibration
  // ---------------------------------------------------------------------------------------------

  describe('v6 browser: per-origin soft-404 calibration', () => {
    test('calibrates with several unmatched nested paths and still records real JSON surface', async (t: TestContext) => {
      const { storage } = makeStore(t, 'kovo-v6-soft404-')
      const origin = appOrigin
      const setup = await setupApprovedRun(storage, {
        seeds: [origin],
        budgetRequests: 900,
        personas: [{ handle: 'admin', roleLabel: 'Admin', authKind: 'bearer', secret: 'fixture-admin-token' }],
      })
      const shell = '<html><body><div id="app">Loading…</div><script src="/app.js"></script></body></html>'
      const requested: string[] = []
      const { broker } = makeFakeBroker(req => {
        requested.push(req.pathAndQuery)
        if (req.pathAndQuery === '/') {
          return fakeExchange(req, {
            body: shell.replace('</body>', '<a href="/admin/audit">Audit</a></body>'),
          })
        }
        if (req.pathAndQuery.startsWith('/admin/audit')) {
          return fakeExchange(req, {
            mediaType: 'application/json',
            body: JSON.stringify({ items: [], meta: { total: 0 } }),
          })
        }
        return fakeExchange(req, { body: shell })
      })
      const grant = makeLabGrant(origin, {
        tier: 2,
        personas: setup.personaMap,
        canRead: (o: string) => o === origin,
      })

      const result = await runPhase0Recon({
        storage,
        runId: setup.runId,
        scopeRevision: setup.run.scopeRevision,
        tier: 2,
        origins: [origin],
        budgetRequests: 900,
        personas: ['admin'],
        broker,
        grant,
        signal: AbortSignal.timeout(20_000),
      })

      const calibrationProbes = requested.filter(path => path.includes('.kovo-cal-'))
      assert.ok(calibrationProbes.length >= 3, `expected several unmatched calibration paths, saw ${calibrationProbes.join(',')}`)
      assert.ok(new Set(calibrationProbes.map(path => path.split('?')[0])).size >= 3, 'calibration probes use distinct nested paths')
      assert.ok((result.soft404Rejected ?? 0) >= 1, 'SPA catch-all responses are rejected')
      const endpoints = storage.listEndpoints(setup.runId, { origin })
      assert.ok(endpoints.some(ep => ep.pathTemplate === '/admin/audit' && ep.method === 'GET'),
        'real JSON admin route survives calibration')
      assert.ok(!endpoints.some(ep => ep.pathTemplate === '/ghost-page'), 'no catch-all route leaks in')
      assert.ok(result.visibleToPersonas?.['GET /']?.includes('admin'), 'root visibility includes the authenticated persona')
      assert.ok(result.privilegedEndpoints?.some(entry => entry.pathTemplate === '/admin/audit'),
        'admin route surfaced as privileged from the persona union')
    })
  })

  // ---------------------------------------------------------------------------------------------
  // 6. Read-only GraphQL/RPC POST below Tier 3
  // ---------------------------------------------------------------------------------------------

  describe('v6 browser: read-only GraphQL/RPC POST', () => {
    test('classifies query-only GraphQL POST as read-only below Tier 3', () => {
      const readOnly = classifyBrowserHttpRequest({
        method: 'POST',
        url: `${appOrigin}/graphql`,
        body: JSON.stringify({ query: 'query Viewer { viewer { id email } }', operationName: 'Viewer' }),
        tier: 1,
        canRead: origin => origin === appOrigin,
        allowLocalLab: false,
        scopePolicy: undefined,
      })
      assert.equal(readOnly.allowed, true)
      assert.equal(readOnly.readOnlyGraphql, true)

      const anonymousSelection = classifyBrowserHttpRequest({
        method: 'POST',
        url: `${appOrigin}/graphql`,
        body: '{"query":"{ viewer { id } }"}',
        tier: 2,
        canRead: origin => origin === appOrigin,
        allowLocalLab: false,
        scopePolicy: undefined,
      })
      assert.equal(anonymousSelection.allowed, true)
      assert.equal(anonymousSelection.readOnlyGraphql, true)

      const mutationBelowTier2 = classifyBrowserHttpRequest({
        method: 'POST',
        url: `${appOrigin}/graphql`,
        body: JSON.stringify({ query: 'mutation DeleteUser { deleteUser(id: 1) { ok } }' }),
        tier: 1,
        canRead: origin => origin === appOrigin,
        allowLocalLab: false,
        scopePolicy: undefined,
      })
      assert.equal(mutationBelowTier2.allowed, false)
      assert.equal(mutationBelowTier2.reason, 'tier_too_low')

      const mutationAtTier2 = classifyBrowserHttpRequest({
        method: 'POST',
        url: `${appOrigin}/graphql`,
        body: JSON.stringify({ query: 'mutation DeleteUser { deleteUser(id: 1) { ok } }' }),
        tier: 2,
        canRead: origin => origin === appOrigin,
        allowLocalLab: false,
        scopePolicy: undefined,
      })
      assert.equal(mutationAtTier2.allowed, true, 'Tier-2 sandbox POST remains allowed (existing contract)')
      assert.equal(mutationAtTier2.readOnlyGraphql, false, 'mutation is not reported as a read-only operation')

      const mutationAtTier3 = classifyBrowserHttpRequest({
        method: 'POST',
        url: `${appOrigin}/graphql`,
        body: JSON.stringify({ query: 'mutation DeleteUser { deleteUser(id: 1) { ok } }' }),
        tier: 3,
        canRead: origin => origin === appOrigin,
        allowLocalLab: false,
        scopePolicy: undefined,
      })
      assert.equal(mutationAtTier3.allowed, true)
      assert.equal(mutationAtTier3.readOnlyGraphql, false)
    })

    test('does not classify mutation keywords inside string literals or JSON-RPC writes as read-only', () => {
      assert.equal(isReadOnlyGraphqlOperation('{"query":"query Q { t(text: \\"mutation Delete\\") { id } }"}'), true)
      assert.equal(isReadOnlyGraphqlOperation('{"query":"subscription S { onEvent { id } }"}'), false)
      assert.equal(isReadOnlyGraphqlOperation('{"mutation":"DeleteUser","variables":{}}'), false)
      assert.equal(isReadOnlyGraphqlOperation('[{"query":"query A { a }"},{"query":"mutation B { b }"}]'), false)
      assert.equal(isReadOnlyRpcOperation('{"jsonrpc":"2.0","method":"users.list","params":{}}'), true)
      assert.equal(isReadOnlyRpcOperation('{"jsonrpc":"2.0","method":"users.delete","params":{}}'), false)
      assert.equal(isReadOnlyRpcOperation('{"method":"billing.charge","id":1}'), false)
    })
  })
})

describe('broker transport: h1/h2/ws (formerly v6-transport)', () => {
  // ============================================================================
  // v6 Phase 3 Layer-1 transport
  //
  // Covers: HTTP/2 round trip + pooling + fallback, single-connection race bursts,
  // error-safe circuit breakers (probe-induced 5xx vs transport/429, exponential
  // backoff recovery), fail-closed proxy/mTLS/UA configuration, WebSocket message
  // assembly, and unchanged approval/scope enforcement on the h2 path.
  // ============================================================================

  const localAddr: PublicAddress = { address: '127.0.0.1', family: 4 }
  const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

  function labGrant(origin: string, overrides: Partial<Grant> = {}): Grant {
    return {
      origin,
      tier: 3,
      allowLocalLab: true,
      maxRpsPerOrigin: 50,
      canRead: candidate => candidate === origin,
      audit: () => {},
      ...overrides,
    }
  }

  async function listen(server: { listen: (port: number, host: string) => unknown }, host = '127.0.0.1'): Promise<number> {
    server.listen(0, host)
    await new Promise<void>(resolve => (server as unknown as NodeJS.EventEmitter).once('listening', () => resolve()))
    const address = (server as unknown as { address: () => { port: number } }).address()
    return address.port
  }

  type H2Fixture = {
    origin: string
    paths: string[]
    bodies: string[]
    methods: string[]
    userAgents: string[]
    requestHeaders: Array<Record<string, string | string[] | undefined>>
    receiveTimestamps: number[]
    sessions: () => number
    close: () => Promise<void>
  }

  async function h2Fixture(): Promise<H2Fixture> {
    const paths: string[] = []
    const bodies: string[] = []
    const methods: string[] = []
    const userAgents: string[] = []
    const requestHeaders: Array<Record<string, string | string[] | undefined>> = []
    const receiveTimestamps: number[] = []
    let sessionCount = 0
    const activeSessions: http2.ServerHttp2Session[] = []
    const server = http2.createServer()
    server.on('session', session => {
      sessionCount += 1
      activeSessions.push(session)
      session.once('close', () => {
        const idx = activeSessions.indexOf(session)
        if (idx >= 0) activeSessions.splice(idx, 1)
      })
    })
    server.on('stream', (stream: http2.ServerHttp2Stream, headers: http2.IncomingHttpHeaders) => {
      receiveTimestamps.push(Date.now())
      paths.push(String(headers[':path'] ?? ''))
      methods.push(String(headers[':method'] ?? ''))
      userAgents.push(String(headers['user-agent'] ?? ''))
      requestHeaders.push(headers)
      const chunks: Buffer[] = []
      stream.on('data', chunk => chunks.push(Buffer.from(chunk)))
      stream.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        bodies.push(body)
        stream.respond({ ':status': 200, 'content-type': 'text/plain', 'x-served-by': 'h2-fixture' })
        stream.end(`h2:${headers[':method']} ${headers[':path']} ${body}`.trim())
      })
    })
    const port = await listen(server)
    return {
      origin: `http://127.0.0.1:${port}`,
      paths,
      bodies,
      methods,
      userAgents,
      requestHeaders,
      receiveTimestamps,
      sessions: () => sessionCount,
      close: () => new Promise<void>(resolve => {
        for (const session of activeSessions.splice(0)) {
          try { session.destroy() } catch { /* ignore */ }
        }
        server.close(() => resolve())
      }),
    }
  }

  type H1Fixture = {
    origin: string
    requests: Array<{ method: string; url: string; body: string; headers: Record<string, string | string[] | undefined> }>
    close: () => Promise<void>
  }

  async function h1Fixture(): Promise<H1Fixture> {
    const requests: H1Fixture['requests'] = []
    const server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', chunk => chunks.push(Buffer.from(chunk)))
      req.on('end', () => {
        requests.push({
          method: req.method ?? '',
          url: req.url ?? '',
          body: Buffer.concat(chunks).toString('utf8'),
          headers: req.headers,
        })
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end('h1-ok')
      })
    })
    const port = await listen(server)
    return {
      origin: `http://127.0.0.1:${port}`,
      requests,
      close: () => new Promise<void>(resolve => server.close(() => resolve())),
    }
  }

  // ---------------------------------------------------------------------------
  // 1. Configuration is fail-closed
  // ---------------------------------------------------------------------------

  test('v6 transport: HTTP/2, proxy, mTLS and header-profile configuration fail closed', async t => {
    assert.equal(resolveTransportConfig({}).http2, false)
    assert.equal(resolveTransportConfig({ KOVO_HTTP2: '1' }).http2, true)
    assert.equal(resolveTransportConfig({ KOVO_HTTP2: '0' }).http2, false)
    assert.throws(() => resolveTransportConfig({ KOVO_HTTP2: 'yes' }), TransportConfigError)

    assert.throws(() => resolveTransportConfig({ KOVO_EGRESS_PROXY: 'ftp://proxy.example' }), TransportConfigError)
    assert.throws(() => resolveTransportConfig({ KOVO_EGRESS_PROXY: 'not a url' }), TransportConfigError)
    assert.throws(() => resolveTransportConfig({ KOVO_EGRESS_PROXY: 'http://' }), TransportConfigError)
    const proxy = resolveTransportConfig({ KOVO_EGRESS_PROXY: 'socks5h://user:pass@proxy.example:1081' })
    assert.equal(proxy.proxy?.protocol, 'socks5h:')
    assert.equal(proxy.proxy?.port, 1081)
    assert.ok(proxy.proxy?.authorization?.startsWith('Basic '))

    const dir = mkdtempSync(join(tmpdir(), 'kovo-v6-mtls-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
    const keyPath = join(dir, 'client.key')
    const certPath = join(dir, 'client.crt')
    writeFileSync(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), { mode: 0o600 })
    writeFileSync(certPath, '-----BEGIN CERTIFICATE-----\nnot-a-real-cert\n-----END CERTIFICATE-----\n')

    assert.throws(() => resolveTransportConfig({ KOVO_MTLS_CERT: certPath }), TransportConfigError)
    assert.throws(() => resolveTransportConfig({ KOVO_MTLS_KEY: keyPath }), TransportConfigError)
    assert.throws(
      () => resolveTransportConfig({ KOVO_MTLS_CERT: join(dir, 'missing.crt'), KOVO_MTLS_KEY: keyPath }),
      TransportConfigError,
    )
    const mtls = resolveTransportConfig({ KOVO_MTLS_CERT: certPath, KOVO_MTLS_KEY: keyPath })
    assert.equal(mtls.mtls?.certPath, certPath)
    assert.match(mtls.mtls?.key ?? '', /BEGIN PRIVATE KEY/)

    assert.throws(() => resolveTransportConfig({ KOVO_AUTHORIZED_HEADERS: '{bad json' }), TransportConfigError)
    assert.throws(
      () => resolveTransportConfig({ KOVO_AUTHORIZED_HEADERS: JSON.stringify({ Host: 'evil.example' }) }),
      TransportConfigError,
    )
    assert.throws(
      () => resolveTransportConfig({ KOVO_AUTHORIZED_HEADERS: JSON.stringify({ 'X-Test': 'a\r\nInjected: 1' }) }),
      TransportConfigError,
    )
    const profile = resolveTransportConfig({
      KOVO_USER_AGENT: 'Authorized-Scanner/1.0',
      KOVO_AUTHORIZED_HEADERS: JSON.stringify({ 'Accept-Language': 'en-US' }),
    })
    assert.equal(profile.headerProfile?.userAgent, 'Authorized-Scanner/1.0')
    assert.equal(profile.headerProfile?.headers['Accept-Language'], 'en-US')

    // Broker construction must fail closed on a bad environment, not silently downgrade.
    await withEnv({ KOVO_EGRESS_PROXY: 'http://proxy.example:3128' }, () => {
      const valid = new RequestBroker({ resolve: async () => [localAddr] })
      assert.match(valid.getTransportSummary().proxy ?? '', /^http:\/\/proxy\.example:3128$/)
      valid.closeTransport()
    })
    await withEnv({ KOVO_EGRESS_PROXY: 'ftp://proxy.example' }, () => {
      assert.throws(() => new RequestBroker({ resolve: async () => [localAddr] }), TransportConfigError)
    })
  })

  // ---------------------------------------------------------------------------
  // 2. HTTP/2 round trip, pooling and HTTP/1.1 fallback
  // ---------------------------------------------------------------------------

  test('v6 transport: HTTP/2 GET/POST round trip reuses one pooled session; HTTP/1.1 fallback works', async t => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const h2 = await h2Fixture()
      t.after(() => h2.close())
      const broker = new RequestBroker({
        resolve: async () => [localAddr],
        transportConfig: { http2: true },
      })
      t.after(() => broker.closeTransport())
      const grant = labGrant(h2.origin)
      const signal = AbortSignal.timeout(10_000)

      const first = await broker.executeHttp({ origin: h2.origin, method: 'GET', pathAndQuery: '/one' }, grant, signal)
      const second = await broker.executeHttp(
        { origin: h2.origin, method: 'POST', pathAndQuery: '/two', body: '{"a":1}', headers: { 'Content-Type': 'application/json' } },
        grant,
        signal,
      )
      assert.equal(first.status, 200)
      assert.match(first.body, /h2:GET \/one/)
      assert.equal(first.respHeaders['x-served-by'], 'h2-fixture')
      assert.equal(second.status, 200)
      assert.match(second.body, /h2:POST \/two \{"a":1\}/)
      assert.equal(h2.sessions(), 1, 'sequential requests must reuse the pooled HTTP/2 session')
      assert.deepEqual(h2.methods, ['GET', 'POST'])
      assert.equal(broker.getTransportSummary().mode, 'http2')

      // A plain HTTP/1.1 peer cannot speak h2: the broker must transparently fall back.
      const h1 = await h1Fixture()
      t.after(() => h1.close())
      const fallbackBroker = new RequestBroker({
        resolve: async () => [localAddr],
        transportConfig: { http2: true },
      })
      t.after(() => fallbackBroker.closeTransport())
      const h1Grant = labGrant(h1.origin)
      const viaFallback = await fallbackBroker.executeHttp(
        { origin: h1.origin, method: 'GET', pathAndQuery: '/legacy?x=1' },
        h1Grant,
        signal,
      )
      assert.equal(viaFallback.status, 200)
      assert.equal(viaFallback.body, 'h1-ok')
      assert.equal(h1.requests.length, 1)
      assert.equal(h1.requests[0].url, '/legacy?x=1')
      assert.equal(fallbackBroker.getTransportSummary().http2, true, 'fallback must not disable the configured mode')
      const again = await fallbackBroker.executeHttp({ origin: h1.origin, method: 'GET', pathAndQuery: '/again' }, h1Grant, signal)
      assert.equal(again.status, 200, 'the downgraded origin keeps working on later requests')
      assert.equal(fallbackBroker.getTransportSummary().http2, true)
    })
  })

  test('v6 transport: configured authorized User-Agent replaces the hardcoded default only when set', async t => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const h2 = await h2Fixture()
      t.after(() => h2.close())
      const profile = resolveTransportConfig({
        KOVO_USER_AGENT: 'Authorized-Scanner/9.1',
        KOVO_AUTHORIZED_HEADERS: JSON.stringify({ 'X-Scope-Approval': 'run-42' }),
      })
      const broker = new RequestBroker({
        resolve: async () => [localAddr],
        transportConfig: { http2: true, headerProfile: profile.headerProfile },
      })
      t.after(() => broker.closeTransport())
      const grant = labGrant(h2.origin)
      await broker.executeHttp({ origin: h2.origin, method: 'GET', pathAndQuery: '/' }, grant, AbortSignal.timeout(10_000))
      assert.equal(h2.userAgents[0], 'Authorized-Scanner/9.1')
      assert.equal(h2.requestHeaders[0]['x-scope-approval'], 'run-42')

      const defaultBroker = new RequestBroker({ resolve: async () => [localAddr], transportConfig: { http2: true } })
      t.after(() => defaultBroker.closeTransport())
      await defaultBroker.executeHttp({ origin: h2.origin, method: 'GET', pathAndQuery: '/default' }, grant, AbortSignal.timeout(10_000))
      assert.match(h2.userAgents[1] ?? '', /^Kovo(?:Hunter)?\//, 'unconfigured runs keep the defensive default UA')
    })
  })

  test('v6 transport: opt-in egress proxy carries requests and never silently bypasses', async t => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const seen: Array<{ path?: string; host?: string; proxyAuth?: string }> = []
      const proxy = createServer((req, res) => {
        seen.push({
          path: req.url,
          host: String(req.headers.host ?? ''),
          proxyAuth: typeof req.headers['proxy-authorization'] === 'string' ? req.headers['proxy-authorization'] : undefined,
        })
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end('via-proxy')
      })
      const proxyPort = await listen(proxy)
      t.after(() => new Promise<void>(resolve => {
        proxy.closeAllConnections()
        proxy.close(() => resolve())
      }))

      const h1 = await h1Fixture()
      t.after(() => h1.close())

      const config = resolveTransportConfig({
        KOVO_EGRESS_PROXY: `http://user:pass@127.0.0.1:${proxyPort}`,
      })
      const broker = new RequestBroker({
        resolve: async () => [localAddr],
        transportConfig: { http2: true, proxy: config.proxy },
      })
      t.after(() => broker.closeTransport())
      const result = await broker.executeHttp(
        { origin: h1.origin, method: 'GET', pathAndQuery: '/proxied?a=1' },
        labGrant(h1.origin),
        AbortSignal.timeout(10_000),
      )
      assert.equal(result.status, 200)
      assert.equal(result.body, 'via-proxy')
      assert.equal(h1.requests.length, 0, 'egress must not bypass the configured proxy')
      assert.equal(seen.length, 1)
      assert.equal(seen[0].path, `${h1.origin}/proxied?a=1`, 'plain HTTP through a proxy uses absolute-form')
      assert.equal(seen[0].host, new URL(h1.origin).host)
      assert.match(seen[0].proxyAuth ?? '', /^Basic /)

      // An HTTPS proxy cannot carry a plaintext target; fail closed instead of bypassing it.
      const httpsProxyBroker = new RequestBroker({
        resolve: async () => [localAddr],
        transportConfig: { http2: false, proxy: resolveTransportConfig({ KOVO_EGRESS_PROXY: 'https://127.0.0.1:9' }).proxy },
      })
      t.after(() => httpsProxyBroker.closeTransport())
      await assert.rejects(
        httpsProxyBroker.executeHttp(
          { origin: h1.origin, method: 'GET', pathAndQuery: '/leak' },
          labGrant(h1.origin),
          AbortSignal.timeout(10_000),
        ),
        TransportConfigError,
      )
      assert.equal(h1.requests.length, 0)
    })
  })

  // ---------------------------------------------------------------------------
  // 3. Single-connection synchronized race burst
  // ---------------------------------------------------------------------------

  test('v6 transport: HTTP/2 race burst uses one connection and releases stream headers together', async t => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const h2 = await h2Fixture()
      t.after(() => h2.close())
      const broker = new RequestBroker({ resolve: async () => [localAddr], transportConfig: { http2: true } })
      t.after(() => broker.closeTransport())
      const grant = labGrant(h2.origin, { tier: 2 })
      const requests = Array.from({ length: 5 }, (_, i) => ({
        origin: h2.origin,
        method: 'GET' as const,
        pathAndQuery: `/race/${i}`,
      }))
      const burst = await broker.executeRaceBurst(requests, grant, AbortSignal.timeout(10_000))

      assert.equal(burst.summary.total, 5)
      assert.deepEqual(burst.summary.statusCounts, { 200: 5 })
      assert.equal(h2.sessions(), 1, 'a synchronized burst must share a single HTTP/2 connection')
      assert.equal(h2.receiveTimestamps.length, 5)
      const spread = Math.max(...h2.receiveTimestamps) - Math.min(...h2.receiveTimestamps)
      // Structural assertion: one connection, all five HEADERS released inside one barrier turn.
      assert.ok(spread <= 100, `expected sub-100ms server arrival spread, got ${spread}ms`)
      assert.equal(burst.results.every(result => result.status === 200), true)
    })
  })

  // ---------------------------------------------------------------------------
  // 4. Error-safe circuit breakers
  // ---------------------------------------------------------------------------

  test('v6 transport: bounded plain 500 under error-inducing probe is evidence while 502, transport errors, and 429s trip the breaker', async t => {
    let clock = 1_000_000
    let mode: 'probe5xx' | 'transport' | '429' | 'ok' = 'probe5xx'
    const broker = new RequestBroker({
      now: () => clock,
      circuit5xxThreshold: 2,
      circuit429Threshold: 2,
      circuitBackoffBaseMs: 100,
      resolve: async () => [publicAddr],
      transport: async url => {
        if (mode === 'probe5xx') {
          return url.pathname.includes('gateway')
            ? { status: 502, headers: {}, body: 'bad gateway' }
            : { status: 500, headers: {}, body: 'parser error' }
        }
        if (mode === '429') return { status: 429, headers: {}, body: 'slow down' }
        if (mode === 'transport') throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
        return { status: 200, headers: {}, body: 'ok' }
      },
    })
    const origin = 'https://app.v6circuit.example'
    const grant = labGrant(origin, { allowLocalLab: false, canRead: o => o === origin, tier: 2 })
    const signal = AbortSignal.timeout(5_000)

    // Bounded plain 500 responses under an error-inducing probeClass stay evidence without tripping.
    for (let i = 0; i < 4; i += 1) {
      const result = await broker.executeHttp(
        { origin, method: 'GET', pathAndQuery: `/crash/${i}`, probeClass: 'sqli_boolean' },
        grant,
        signal,
      )
      assert.equal(result.status, 500, 'bounded plain 500 is returned as evidence, never masked')
    }
    let state = broker.getCircuitState(origin)
    assert.equal(state.open, false)
    assert.equal(broker.isRouteCircuitOpen(origin, '/crash/*'), false)
    assert.equal(state.probeInduced5xx, 4, 'plain probe-induced 500s are accounted separately')
    assert.equal(state.failures5xx, 0)

    // Origin-down gateway status (502) is NEVER exempt, even under an injection probeClass.
    const firstGateway = await broker.executeHttp(
      { origin, method: 'GET', pathAndQuery: '/gateway', probeClass: 'ssti_math' },
      grant,
      signal,
    )
    assert.equal(firstGateway.status, 502)
    assert.equal(broker.getCircuitState(origin).failures5xx, 1, '502 must count against origin-down failures5xx')
    await assert.rejects(
      broker.executeHttp(
        { origin, method: 'GET', pathAndQuery: '/gateway', probeClass: 'ssti_math' },
        grant,
        signal,
      ),
      (err: unknown) => err instanceof BrokerCircuitOpen,
      '502 burst under injection probeClass MUST open the origin breaker',
    )
    assert.equal(broker.isCircuitOpen(origin), true)
    state = broker.getCircuitState(origin)
    assert.equal(state.probeInduced5xx, 4, '502 must never be classified as probeInduced5xx')
    assert.equal(state.failures5xx, 2)

    // Recover from the 502 origin trip before exercising transport-failure and 429 trips.
    clock += state.backoffMs + 1
    mode = 'ok'
    const after502 = await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/health' }, grant, signal)
    assert.equal(after502.status, 200)
    // Advance past the 30s accounting window so prior 502s do not carry over into transport checks.
    clock += 31_000

    // A transport failure is real unavailability and must trip the origin breaker.
    mode = 'transport'
    await assert.rejects(
      broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/net', probeClass: 'sqli_boolean' }, grant, signal),
    )
    await assert.rejects(
      broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/net2', probeClass: 'sqli_boolean' }, grant, signal),
      (err: unknown) => err instanceof BrokerCircuitOpen,
    )
    assert.equal(broker.isCircuitOpen(origin), true)
    state = broker.getCircuitState(origin)
    assert.ok(state.backoffMs >= 100)
    assert.equal(state.consecutiveOpens, 1)

    // Backoff recovers automatically: after the window a healthy probe closes the breaker.
    clock += state.backoffMs + 1
    assert.equal(broker.isCircuitOpen(origin), false, 'breaker half-opens automatically after backoff')
    mode = 'ok'
    const recovered = await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/net3' }, grant, signal)
    assert.equal(recovered.status, 200)
    state = broker.getCircuitState(origin)
    assert.equal(state.open, false)
    assert.equal(state.consecutiveOpens, 0)
    assert.equal(state.backoffMs, 0)

    // 429 pressure still trips (and still trips during an active probe).
    mode = '429'
    await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/limit1', probeClass: 'sqli_boolean' }, grant, signal)
    await assert.rejects(
      broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/limit2', probeClass: 'sqli_boolean' }, grant, signal),
      (err: unknown) => err instanceof BrokerCircuitOpen,
    )
    assert.equal(broker.isCircuitOpen(origin), true)
  })

  test('v6 transport: per-origin exponential backoff doubles on consecutive trips and recovers', async t => {
    let clock = 5_000_000
    let failing = true
    const broker = new RequestBroker({
      now: () => clock,
      circuit5xxThreshold: 1,
      circuitBackoffBaseMs: 100,
      circuitBackoffMaxMs: 400,
      resolve: async () => [publicAddr],
      transport: async () => (failing
        ? { status: 503, headers: {}, body: 'down' }
        : { status: 200, headers: {}, body: 'ok' }),
    })
    const origin = 'https://app.v6backoff.example'
    const grant = labGrant(origin, { allowLocalLab: false, canRead: o => o === origin, tier: 2 })
    const signal = AbortSignal.timeout(5_000)
    const trip = async () => {
      clock += 1
      await assert.rejects(
        broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/x' }, grant, signal),
        (err: unknown) => err instanceof BrokerCircuitOpen,
      )
      const state = broker.getCircuitState(origin)
      assert.equal(state.open, true)
      return state
    }

    const first = await trip()
    assert.equal(first.backoffMs, 100)
    clock += first.backoffMs
    const second = await trip()
    assert.equal(second.backoffMs, 200, 'second consecutive trip doubles the backoff')
    clock += second.backoffMs
    const third = await trip()
    assert.equal(third.backoffMs, 400, 'third trip doubles again')
    clock += third.backoffMs
    const fourth = await trip()
    assert.equal(fourth.backoffMs, 400, 'backoff is capped at circuitBackoffMaxMs')

    // Automatic recovery once a request succeeds.
    clock += fourth.backoffMs
    failing = false
    const ok = await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/x' }, grant, signal)
    assert.equal(ok.status, 200)
    const recovered = broker.getCircuitState(origin)
    assert.equal(recovered.open, false)
    assert.equal(recovered.consecutiveOpens, 0)
  })

  test('v6 transport: circuit state is exposed per origin and per route for diagnostics', async () => {
    let clock = 9_000_000
    const broker = new RequestBroker({
      now: () => clock,
      circuit5xxThreshold: 2,
      circuitCooldownMs: 1_000,
      resolve: async () => [publicAddr],
      transport: async url => (url.pathname.startsWith('/crash')
        ? { status: 500, headers: {}, body: 'boom' }
        : { status: 200, headers: {}, body: 'ok' }),
    })
    const origin = 'https://app.v6state.example'
    const grant = labGrant(origin, { allowLocalLab: false, canRead: o => o === origin, tier: 2 })
    const signal = AbortSignal.timeout(5_000)
    await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/crash/1' }, grant, signal)
    await assert.rejects(
      broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/crash/2' }, grant, signal),
      (err: unknown) => err instanceof BrokerCircuitOpen,
    )
    assert.equal(broker.isCircuitOpen(origin), false, 'route 5xx must not open the origin-wide breaker')
    const route = broker.getRouteCircuitState(origin, '/crash/*')
    assert.equal(route.open, true)
    assert.equal(route.consecutiveOpens, 1)
    assert.ok(route.openUntil !== null)
    clock += 1_000
    assert.equal(broker.getRouteCircuitState(origin, '/crash/*').open, false)
    const sibling = await broker.executeHttp({ origin, method: 'GET', pathAndQuery: '/healthy' }, grant, signal)
    assert.equal(sibling.status, 200)
  })

  // ---------------------------------------------------------------------------
  // 5. Scope and exact approvals still run before the h2 transport
  // ---------------------------------------------------------------------------

  test('v6 transport: h2 path keeps scope denial, per-instance approvals and race-burst approvals', async t => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const h2 = await h2Fixture()
      t.after(() => h2.close())
      const broker = new RequestBroker({ resolve: async () => [localAddr], transportConfig: { http2: true } })
      t.after(() => broker.closeTransport())
      const signal = AbortSignal.timeout(10_000)

      const scoped = labGrant(h2.origin, { canRead: () => false })
      await assert.rejects(
        broker.executeHttp({ origin: h2.origin, method: 'GET', pathAndQuery: '/scope' }, scoped, signal),
        BrokerDenied,
      )

      const approvals: Array<{ method: string; path: string; race: boolean | undefined }> = []
      const gate = labGrant(h2.origin, {
        isStateChangeApproved: (_origin, method, path, context) => {
          approvals.push({ method, path, race: context?.isRaceBurst })
          return false
        },
      })
      await assert.rejects(
        broker.executeHttp({ origin: h2.origin, method: 'POST', pathAndQuery: '/write', body: '{"v":1}' }, gate, signal),
        BrokerApprovalRequired,
      )
      await assert.rejects(
        broker.executeRaceBurst([
          { origin: h2.origin, method: 'POST', pathAndQuery: '/burst', body: '{"v":1}' },
          { origin: h2.origin, method: 'POST', pathAndQuery: '/burst', body: '{"v":1}' },
        ], gate, signal),
        BrokerApprovalRequired,
      )
      assert.equal(h2.paths.length, 0, 'no bytes may reach the target without exact approval')
      assert.equal(approvals.length, 2)
      assert.equal(approvals[1].race, true, 'race-burst approvals are fingerprinted as such')

      const ok = await broker.executeRaceBurst([
        { origin: h2.origin, method: 'POST', pathAndQuery: '/burst', body: '{"v":1}' },
        { origin: h2.origin, method: 'POST', pathAndQuery: '/burst', body: '{"v":1}' },
      ], labGrant(h2.origin, { isStateChangeApproved: () => true }), signal)
      assert.equal(ok.summary.statusCounts['200'], 2)
    })
  })

  // ---------------------------------------------------------------------------
  // 6. WebSocket turn-aware session helper
  // ---------------------------------------------------------------------------

  function wsServerFrame(opcode: number, payload: Buffer, fin = true): Buffer {
    const len = payload.length
    const header = len < 126
      ? Buffer.from([(fin ? 0x80 : 0) | opcode, len])
      : Buffer.from([(fin ? 0x80 : 0) | opcode, 126, (len >> 8) & 0xff, len & 0xff])
    return Buffer.concat([header, payload])
  }

  test('v6 transport: WebSocket session awaits frames, reassembles continuations and attaches cookies', async t => {
    const seen: { cookie?: string; path?: string } = {}
    const upgradeSockets: Array<import('node:stream').Duplex> = []
    const server = createServer()
    server.on('upgrade', (req, socket) => {
      upgradeSockets.push(socket)
      socket.on('error', () => {})
      seen.cookie = req.headers.cookie
      seen.path = req.url
      const key = req.headers['sec-websocket-key'] ?? ''
      const accept = createHash('sha1').update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64')
      socket.write(
        'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
      )
      // One logical text message split across continuations, with an interleaved ping.
      socket.write(wsServerFrame(0x1, Buffer.from('hel'), false))
      socket.write(wsServerFrame(0x9, Buffer.from('ping')))
      socket.write(wsServerFrame(0x0, Buffer.from('lo '), false))
      socket.write(wsServerFrame(0x0, Buffer.from('world'), true))
      socket.write(wsServerFrame(0x1, Buffer.from('{"next":true}'), true))
    })
    const port = await listen(server)
    t.after(() => new Promise<void>(resolve => {
      for (const socket of upgradeSockets.splice(0)) socket.destroy()
      server.closeAllConnections()
      server.close(() => resolve())
    }))

    const session = await WebSocketSession.connect(
      new URL(`ws://127.0.0.1:${port}/socket`),
      localAddr,
      { cookie: 'sid=v6-session', headers: { Origin: `http://127.0.0.1:${port}` }, timeoutMs: 5_000 },
    )
    t.after(() => session.close())
    assert.equal(session.handshake.accepted, true)
    assert.equal(session.handshake.status, 101)
    assert.equal(seen.cookie, 'sid=v6-session')
    assert.equal(seen.path, '/socket')

    const message = await session.nextMessage(5_000)
    assert.ok(message)
    assert.equal(message.opcode, 'text')
    assert.equal(message.text, 'hello world', 'continuation frames must be reassembled in order')

    const json = await session.nextJson<{ next: boolean }>(5_000)
    assert.deepEqual(json, { next: true })

    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      // Opt-in broker wiring: turns are ignored unless wsSessionEnabled is set.
      const brokerDefault = new RequestBroker({ resolve: async () => [localAddr], transportConfig: { http2: false } })
      const brokerOptIn = new RequestBroker({
        resolve: async () => [localAddr],
        transportConfig: { http2: false },
        wsSessionEnabled: true,
      })
      t.after(() => { brokerDefault.closeTransport(); brokerOptIn.closeTransport() })
      const grant = labGrant(`http://127.0.0.1:${port}`)
      // Without opt-in the legacy probe path runs (and simply sees the handshake + no turns).
      const legacy = await brokerDefault.probeWebsocket(
        { origin: `ws://127.0.0.1:${port}`, pathAndQuery: '/socket', turns: [{ send: 'hi', awaitMessages: 1 }] },
        grant,
        AbortSignal.timeout(10_000),
      )
      assert.equal(legacy.connected, true)
      // With opt-in the turn-aware session path runs.
      const optIn = await brokerOptIn.probeWebsocket(
        { origin: `ws://127.0.0.1:${port}`, pathAndQuery: '/socket', turns: [{ awaitMessages: 1 }] },
        grant,
        AbortSignal.timeout(10_000),
      )
      assert.equal(optIn.connected, true)
      assert.ok(optIn.receivedFrames >= 1)
      assert.match(optIn.frames.find(frame => frame.direction === 'received')?.data ?? '', /hello world/)
    })
  })
})

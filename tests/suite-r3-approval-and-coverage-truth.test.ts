/**
 * Approval-pattern glob safety and record_coverage truth suite.
 *
 * Consolidates former per-ticket r3 files (worker-submitted glob segments never widening approval cards,
 * and the single RECORD_COVERAGE_CONTRACT with route-safe coverage status precedence). Each former file
 * lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { coverageClosureStatuses, newRun, runCommand } from '../src/domain.ts'
import type { CoverageClosureStatus } from '../src/domain.ts'
import {
  hasApprovalPathGlobMetacharacters,
  inspectApprovalPathGlobs,
  matchesApprovedEndpointPattern,
  normalizeApprovalPathPattern,
} from '../src/server/approval-pattern.ts'
import { authorizeStateChange } from '../src/server/boundary/transport/approval-judge.ts'
import {
  buildRecordCoverageBriefGuidance,
  coverageStatusRank,
  extractCoverageEvidenceMetadata,
  RECORD_COVERAGE_CONTRACT,
} from '../src/server/coverage-category.ts'
import {
  ASSIGNMENT_BRIEF_MAX_BYTES,
  ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
  buildAssignmentBriefPacket,
} from '../src/server/orchestration/assignments/assignment-brief.ts'
import { recordReportedFindingCoverage } from '../src/server/orchestration/exec-exchange.ts'
import { Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

// Consolidated from tests/r3-approval-glob.test.ts.
describe('approval path patterns never widen worker-submitted globs', () => {
  /**
   * Regression suite for R3-H-9 (SECURITY-REAUDIT 1.3 invariant):
   * Worker-submitted glob segments (`*`, `**`) on approval cards must never become wildcards or
   * prefix globs via `normalizeApprovalPathPattern` or `approveSimilarEndpoint`.
   */

  const ORIGIN = 'https://app.example.test'

  function makeStore(t: test.TestContext): Store {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-r3-approval-glob-'))
    const store = new Store(join(dir, 'kovo.db'))
    t.after(() => {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    })
    return store
  }

  function setupApprovedRun(store: Store) {
    const project = store.createProject({
      requestId: randomUUID(),
      name: 'Glob Approval Test',
      environment: 'public',
      seeds: [ORIGIN],
    })
    const created = store.createRun(newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify R3-H-9 glob isolation',
      sourceMode: 'public',
      capabilityTier: 3,
      approvalPolicy: 'strict',
    }))
    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId: created.id,
      action: 'discover',
      consent: true,
    }))
    const discovered = store.run(created.id)
    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId: discovered.id,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      capabilityTier: 3,
      approvalPolicy: 'strict',
    }))
    store.updateRun(discovered.id, { phase: 'investigation', status: 'running' })
    const approvedRun = store.run(discovered.id)
    const worker = store.makeWorker(approvedRun, 'investigation', approvedRun.candidates[0], 'Glob test worker', 'Check approval glob handling')
    return { runId: discovered.id, run: approvedRun, worker }
  }

  test('R3-H-9: card_path normalization (default) escapes literal * and ** segments so they never produce wildcards or prefix globs', () => {
    assert.equal(normalizeApprovalPathPattern('/api/**'), '/api/%2a%2a')
    assert.equal(normalizeApprovalPathPattern('/api/**', { source: 'card_path' }), '/api/%2a%2a')
    assert.equal(normalizeApprovalPathPattern('/**'), '/%2a%2a')
    assert.equal(normalizeApprovalPathPattern('/**?probe=1'), '/%2a%2a')
    assert.equal(normalizeApprovalPathPattern('/api/*/users'), '/api/%2a/users')
    assert.equal(normalizeApprovalPathPattern('/api/items/*'), '/api/items/%2a')
    assert.equal(normalizeApprovalPathPattern('/api/**/'), '/api/%2a%2a')
    assert.equal(normalizeApprovalPathPattern(`${ORIGIN}/api/**?x=1`), '/api/%2a%2a')

    // Worker-supplied template placeholders also stay literal in card_path mode.
    assert.equal(normalizeApprovalPathPattern('/api/orders/:id'), '/api/orders/:id')
    assert.equal(normalizeApprovalPathPattern('/api/orders/{id}'), '/api/orders/{id}')

    // Each card-derived glob pattern matches ONLY its exact literal path and never unrelated endpoints.
    const cases = [
      {
        cardPath: '/api/**',
        exact: '/api/**',
        rejected: ['/api/admin/users/delete', '/api/users', '/api/123', '/api', '/'],
      },
      {
        cardPath: '/**',
        exact: '/**',
        rejected: ['/api/admin/users/delete', '/admin', '/items/123', '/'],
      },
      {
        cardPath: '/api/*/users',
        exact: '/api/*/users',
        rejected: ['/api/123/users', '/api/admin/users', '/api/admin/users/delete', '/api/users'],
      },
      {
        cardPath: '/api/items/*',
        exact: '/api/items/*',
        rejected: ['/api/items/123', '/api/items/delete', '/api/items/123/settings'],
      },
    ]

    for (const tc of cases) {
      const pathPattern = normalizeApprovalPathPattern(tc.cardPath, { source: 'card_path' })
      const patterns = [{ origin: ORIGIN, method: 'POST', pathPattern }]
      assert.ok(
        matchesApprovedEndpointPattern({ origin: ORIGIN, method: 'POST', pathAndQuery: tc.exact }, patterns),
        `card-derived pattern for ${tc.cardPath} must still match exact literal ${tc.exact}`,
      )
      for (const candidate of tc.rejected) {
        assert.equal(
          matchesApprovedEndpointPattern({ origin: ORIGIN, method: 'POST', pathAndQuery: candidate }, patterns),
          undefined,
          `card-derived pattern for ${tc.cardPath} (${pathPattern}) must NOT match ${candidate}`,
        )
      }
    }
  })

  test('R3-H-9: explicit operator_explicit opt-in honors ** prefix globs (requiring >= 2 fixed segments and non-high-risk targets) and rejects bare /**', () => {
    const operatorPrefix = normalizeApprovalPathPattern('/api/v1/**', { source: 'operator_explicit' })
    assert.equal(operatorPrefix, '/api/v1/**')
    const patterns = [{ origin: ORIGIN, method: 'POST', pathPattern: operatorPrefix, source: 'operator_explicit' as const }]

    assert.ok(matchesApprovedEndpointPattern({ origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/items/123' }, patterns))
    assert.equal(
      matchesApprovedEndpointPattern({ origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/admin/users/delete' }, patterns),
      undefined,
      'R4-H-1: prefix patterns must refuse high-risk targets at match time',
    )
    assert.equal(matchesApprovedEndpointPattern({ origin: ORIGIN, method: 'POST', pathAndQuery: '/other/v1/items/123' }, patterns), undefined)

    // Missing `source` defaults to `card_path` (never `operator_explicit`), and single-segment `/api/**` is rejected.
    assert.equal(
      matchesApprovedEndpointPattern(
        { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/items/123' },
        [{ origin: ORIGIN, method: 'POST', pathPattern: '/api/v1/**' }],
      ),
      undefined,
    )
    assert.equal(
      matchesApprovedEndpointPattern(
        { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/items/123' },
        [{ origin: ORIGIN, method: 'POST', pathPattern: '/api/**', source: 'operator_explicit' }],
      ),
      undefined,
    )

    // Explicit operator single-segment wildcard and placeholders work only on ID-shaped targets.
    const operatorPlaceholder = normalizeApprovalPathPattern('/api/orders/:id', { source: 'operator_explicit' })
    assert.equal(operatorPlaceholder, '/api/orders/*')
    const orderPatterns = [{ origin: ORIGIN, method: 'POST', pathPattern: operatorPlaceholder }]
    assert.ok(matchesApprovedEndpointPattern({ origin: ORIGIN, method: 'POST', pathAndQuery: '/api/orders/456' }, orderPatterns))
    assert.equal(matchesApprovedEndpointPattern({ origin: ORIGIN, method: 'POST', pathAndQuery: '/api/orders/delete' }, orderPatterns), undefined)

    // Defense-in-depth: a bare root `/**` (fixedLength 0) never matches arbitrary paths even if passed directly,
    // and a pattern explicitly tagged `source: 'card_path'` never acts as a prefix glob even un-normalized.
    assert.equal(
      matchesApprovedEndpointPattern(
        { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/admin/users/delete' },
        [{ origin: ORIGIN, method: 'POST', pathPattern: '/**' }],
      ),
      undefined,
    )
    assert.equal(
      matchesApprovedEndpointPattern(
        { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/admin/users/delete' },
        [{ origin: ORIGIN, method: 'POST', pathPattern: '/api/**', source: 'card_path' }],
      ),
      undefined,
    )
  })

  test('R3-H-9: ordinary numeric/UUID ID path normalization continues to work cleanly in card_path mode', () => {
    const numericPattern = normalizeApprovalPathPattern('/api/orders/123', { source: 'card_path' })
    assert.equal(numericPattern, '/api/orders/*')

    const uuidPattern = normalizeApprovalPathPattern('/api/orders/550e8400-e29b-41d4-a716-446655440000/items?page=2')
    assert.equal(uuidPattern, '/api/orders/*/items')

    const patterns = [{ origin: ORIGIN, method: 'POST', pathPattern: numericPattern }]
    assert.ok(matchesApprovedEndpointPattern({ origin: ORIGIN, method: 'POST', pathAndQuery: '/api/orders/456' }, patterns))
    assert.ok(matchesApprovedEndpointPattern({ origin: ORIGIN, method: 'POST', pathAndQuery: '/api/orders/550e8400-e29b-41d4-a716-446655440000' }, patterns))
    assert.equal(matchesApprovedEndpointPattern({ origin: ORIGIN, method: 'POST', pathAndQuery: '/api/orders/delete' }, patterns), undefined)
    assert.equal(matchesApprovedEndpointPattern({ origin: ORIGIN, method: 'POST', pathAndQuery: '/api/orders/*' }, patterns), undefined)
    assert.equal(matchesApprovedEndpointPattern({ origin: ORIGIN, method: 'POST', pathAndQuery: '/api/orders/123/cancel' }, patterns), undefined)
  })

  test('R3-H-9: inspectApprovalPathGlobs and hasApprovalPathGlobMetacharacters flag worker-submitted glob paths', () => {
    const prefixGlob = inspectApprovalPathGlobs('/api/**?debug=1')
    assert.equal(prefixGlob.hasGlobMetacharacters, true)
    assert.equal(prefixGlob.hasWildcardSegment, true)
    assert.equal(prefixGlob.hasPrefixGlobSegment, true)
    assert.deepEqual(prefixGlob.globSegments, ['**'])

    const singleGlob = inspectApprovalPathGlobs('/api/*/users')
    assert.equal(singleGlob.hasGlobMetacharacters, true)
    assert.equal(singleGlob.hasWildcardSegment, true)
    assert.equal(singleGlob.hasPrefixGlobSegment, false)
    assert.deepEqual(singleGlob.globSegments, ['*'])

    const partialGlob = inspectApprovalPathGlobs('/api/item*all')
    assert.equal(partialGlob.hasGlobMetacharacters, true)
    assert.equal(partialGlob.hasWildcardSegment, false)
    assert.equal(partialGlob.hasPrefixGlobSegment, false)
    assert.deepEqual(partialGlob.globSegments, ['item*all'])

    assert.equal(hasApprovalPathGlobMetacharacters('/**'), true)
    assert.equal(hasApprovalPathGlobMetacharacters(`${ORIGIN}/api/**?x=1`), true)
    assert.equal(hasApprovalPathGlobMetacharacters('/safe/../**'), true)
    assert.equal(hasApprovalPathGlobMetacharacters('/api/orders/123'), false)
    assert.equal(hasApprovalPathGlobMetacharacters('/api/search?q=**'), false)
  })

  test('R3-H-9: approveSimilarEndpoint on /api/**, /**, and /api/*/users flags cards, never bulk-approves unrelated cards, and restricts leases/authorization to exact literal paths', t => {
    for (const globPath of ['/api/**', '/**', '/api/*/users']) {
      const store = makeStore(t)
      const { runId, run, worker } = setupApprovedRun(store)

      const globCard = store.createApprovalRequest(run, worker, {
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: globPath,
        rationale: 'Worker submitted glob path',
        requestPreview: `POST ${globPath}`,
        riskLevel: 'low',
      })

      // Card must be flagged upon creation: riskLevel escalated to high + warning in policyNote + event metadata.
      assert.equal(globCard.riskLevel, 'high', `${globPath} card must escalate riskLevel to high`)
      assert.match(globCard.policyNote ?? '', /glob metacharacters/i, `${globPath} card must include glob warning`)
      const requestedEvents = store.eventsAfter(runId, 0).filter(e => e.kind === 'approval.requested')
      const globEvent = requestedEvents.find(e => e.detail?.approvalId === globCard.id)
      assert.equal(globEvent?.detail?.containsGlobMetacharacters, true)

      // Queue unrelated pending cards and one exact-literal duplicate.
      const adminDeleteCard = store.createApprovalRequest(store.run(runId), worker, {
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/admin/users/delete',
        rationale: 'Unrelated deep admin POST',
        requestPreview: 'POST /api/admin/users/delete',
        riskLevel: 'high',
      })
      const siblingUserCard = store.createApprovalRequest(store.run(runId), worker, {
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/123/users',
        rationale: 'Unrelated ID path POST',
        requestPreview: 'POST /api/123/users',
        riskLevel: 'medium',
      })
      const exactDuplicateCard = store.createApprovalRequest(store.run(runId), worker, {
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: `${globPath}?retry=1`,
        rationale: 'Exact same literal glob path',
        requestPreview: `POST ${globPath}`,
        riskLevel: 'medium',
      })

      // Operator clicks "Approve similar" on the glob card.
      store.command(runCommand.parse({
        requestId: randomUUID(),
        runId,
        action: 'approve_similar_endpoint',
        approvalId: globCard.id,
      }))

      const updatedRun = store.run(runId)
      assert.equal(updatedRun.approvedEndpointPatterns.length, 1)
      const storedPattern = updatedRun.approvedEndpointPatterns[0]!
      assert.equal(storedPattern.pathPattern.includes('*'), false, `stored pattern for ${globPath} must not contain unescaped *`)

      // Unrelated queued cards MUST remain pending; only the exact literal duplicate is auto-approved.
      assert.equal(store.getApprovalRequest(runId, adminDeleteCard.id).status, 'pending')
      assert.equal(store.getApprovalRequest(runId, siblingUserCard.id).status, 'pending')
      assert.equal(store.getApprovalRequest(runId, exactDuplicateCard.id).status, 'approved')

      // authorizeStateChange with stored approvedEndpointPatterns must reject unrelated deep POSTs
      // and match only the exact literal path.
      const authUnrelated = authorizeStateChange({
        runId,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/admin/users/delete',
        scopeRevision: updatedRun.scopeRevision,
        context: { personaHandle: 'user_a', hasMultipart: false, isRceProof: false },
        approvedPatterns: updatedRun.approvedEndpointPatterns,
        leaseAuthorizes: store.approvalLeaseAuthorizer(runId),
      })
      assert.equal(authUnrelated.approved, false, `stored pattern for ${globPath} must not authorize /api/admin/users/delete`)

      const authExact = authorizeStateChange({
        runId,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: globPath,
        scopeRevision: updatedRun.scopeRevision,
        context: { personaHandle: null, hasMultipart: false, isRceProof: false },
        approvedPatterns: updatedRun.approvedEndpointPatterns,
        leaseAuthorizes: store.approvalLeaseAuthorizer(runId),
      })
      assert.equal(authExact.approved, true)
      assert.equal(authExact.via, 'operator_pattern')

      // Durable route lease must likewise reject unrelated paths and authorize only the exact literal glob path.
      assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/admin/users/delete'), false)
      assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/123/users'), false)
      assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', globPath), true)
    }
  })

  test('R3-H-9: approveSimilarEndpoint preserves ID similarity for ordinary paths and decideApproval isolates literal * cards', t => {
    const store = makeStore(t)
    const { runId, run, worker } = setupApprovedRun(store)

    const order123 = store.createApprovalRequest(run, worker, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/orders/123',
      rationale: 'Order probe',
      requestPreview: 'POST /api/orders/123',
      riskLevel: 'medium',
    })
    assert.equal(order123.riskLevel, 'medium')
    assert.equal(order123.policyNote, null)

    const order456 = store.createApprovalRequest(store.run(runId), worker, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/orders/456',
      rationale: 'Sibling ID order probe',
      requestPreview: 'POST /api/orders/456',
      riskLevel: 'medium',
    })
    const orderDelete = store.createApprovalRequest(store.run(runId), worker, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/orders/delete',
      rationale: 'Sibling verb probe',
      requestPreview: 'POST /api/orders/delete',
      riskLevel: 'high',
    })
    const orderLiteralStar = store.createApprovalRequest(store.run(runId), worker, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/orders/*',
      rationale: 'Literal asterisk probe',
      requestPreview: 'POST /api/orders/*',
      riskLevel: 'low',
    })

    store.command(runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'approve_similar_endpoint',
      approvalId: order123.id,
    }))

    assert.equal(store.run(runId).approvedEndpointPatterns[0]?.pathPattern, '/api/orders/*')
    assert.equal(store.getApprovalRequest(runId, order456.id).status, 'approved')
    assert.equal(store.getApprovalRequest(runId, orderDelete.id).status, 'pending')
    assert.equal(store.getApprovalRequest(runId, orderLiteralStar.id).status, 'pending')

    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/orders/789'), true)
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/orders/delete'), false)
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/orders/*'), false)

    // Single-card approval on a literal `*` path must NOT grant an ID-wildcard lease.
    const itemStar = store.createApprovalRequest(store.run(runId), worker, {
      origin: ORIGIN,
      method: 'PUT',
      pathAndQuery: '/api/items/*',
      rationale: 'Literal star PUT',
      requestPreview: 'PUT /api/items/*',
    })
    store.decideApproval(store.run(runId), itemStar.id, 'approved')
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'PUT', '/api/items/123'), false)
    assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'PUT', '/api/items/*'), true)
  })
})

// Consolidated from tests/r3-15-coverage-truth.test.ts.
describe('record_coverage contract and route-safe coverage precedence', () => {
  /**
   * R3-15: Truthful 'No issue found' — single authoritative `RECORD_COVERAGE_CONTRACT`
   * across tool schema, store, and worker brief, plus route-safe coverage status precedence.
   *
   * Class-level guards:
   *   1. Two-route protection: an open `needs_follow_up` gap on route B is NEVER overwritten
   *      by `no_issue_found` or `ruled_out` on route A (nor evicted when > 6 routes exist).
   *   2. Same-route resolution: when route B itself is later closed with valid run-owned
   *      exchange evidence, its own `needs_follow_up` clears and the category advances cleanly
   *      (while partial resolution of one of two open-gap routes still preserves `needs_follow_up`).
   *   3. Schema-store-prompt contract parity across all 5 `CoverageClosureStatus` values:
   *      zero `COVERAGE_EVIDENCE_REQUIRED` rejections for compliant calls; consistent rejection
   *      for missing required fields (including unverified `/repos file:line` prose without an
   *      exchangeId) at the store boundary.
   */

  const ORIGIN = 'https://r3-15-truth.example.invalid'

  function seedExchange(
    storage: ReturnType<typeof makeStore>['storage'],
    input: { runId: string; assignmentId: string; origin: string; method?: string; pathAndQuery?: string; status?: number },
  ) {
    return storage.recordExchange({
      runId: input.runId,
      assignmentId: input.assignmentId,
      scopeRevision: 1,
      origin: input.origin,
      finalOrigin: input.origin,
      redirectOrigins: [input.origin],
      method: input.method ?? 'GET',
      pathAndQuery: input.pathAndQuery ?? '/api/items',
      status: input.status ?? 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      body: '{"ok":true}',
      durationMs: 10,
    })
  }

  function seedConfirmedFinding(
    storage: ReturnType<typeof makeStore>['storage'],
    input: {
      run: ReturnType<ReturnType<typeof makeStore>['storage']['run']>
      worker: ReturnType<ReturnType<typeof makeStore>['storage']['makeWorker']>
      assetId: string
      origin: string
      category: string
      exchangeId: string
    },
  ): string {
    const id = randomUUID()
    const specRow = storage.createReplaySpec(input.run, input.worker, id, {
      version: 1,
      origin: input.origin,
      title: `Confirmed ${input.category}`,
      category: input.category,
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Differential verification confirmed',
      impact: 'Unauthorized data access',
      remediation: 'Enforce authorization check',
      recheckInstructions: 'Replay differential check',
      kind: 'http_chain',
      spaCatchallControl: false,
      assertionsJq: '{ controlPassed: true, confirmed: true, observed: "diff", expected: "bound" }',
      steps: [
        { id: 'ctrl', role: 'control', description: 'Control', request: { origin: input.origin, method: 'GET', pathAndQuery: '/api/secret', followRedirects: false } },
        { id: 'prb', role: 'probe', description: 'Probe', request: { origin: input.origin, method: 'GET', pathAndQuery: '/api/secret', followRedirects: false } },
      ],
    }, [input.origin], {
      verifiedInline: true,
      lastVerificationDiff: {
        verdict: 'confirmed',
        controlPassed: true,
        assertionSummary: { observed: 'diff', expected: 'bound', reason: 'Confirmed' },
        stepStatuses: [],
        retriesRemaining: 0,
      },
    })
    const artifact = storage.addArtifact(
      input.run,
      input.worker,
      'replay',
      `Verified · ${input.category}`,
      JSON.stringify({
        replaySpecId: specRow.id,
        specSha256: specRow.specSha256,
        kind: 'http_chain',
        verdict: 'confirmed',
        verificationTier: 'runtime_confirmed',
        outcome: { controlPassed: true, confirmed: true, reason: 'Confirmed' },
        exchangeIds: [input.exchangeId],
      }),
      `replay:${specRow.id}`,
    )
    const saved = storage.upsertChainFinding(
      input.run,
      input.assetId,
      {
        id,
        origin: input.origin,
        title: `Confirmed ${input.category}`,
        severity: 'high',
        category: input.category,
        cwe: 'CWE-639',
        status: 'confirmed',
        verificationTier: 'runtime_confirmed',
        confidence: 'high',
        reason: 'Confirmed',
        impact: 'Unauthorized access',
        remediation: 'Enforce authz',
        verification: 'Replay confirmed',
        findingKind: 'multi_step_chain',
        replaySpecId: specRow.id,
        evidenceIds: [artifact.id],
        exchangeIds: [input.exchangeId],
        scopeRevision: input.run.scopeRevision,
      },
      specRow.id,
      [input.origin],
      { provenance: 'floor', verificationClass: 'runtime_confirmed' },
    )
    return saved.id
  }

  // ============================================================================
  // 1. Two-route gap protection (category NEVER says 'no_issue_found' while route B is open)
  // ============================================================================

  test('R3-15.1: two-route protection — closing route A with no_issue_found/ruled_out never hides open needs_follow_up on route B', async t => {
    assert.ok(coverageStatusRank('reported') > coverageStatusRank('needs_follow_up'))
    assert.ok(coverageStatusRank('needs_follow_up') > coverageStatusRank('no_issue_found'))
    assert.ok(coverageStatusRank('needs_follow_up') > coverageStatusRank('ruled_out'))

    const { storage } = makeStore(t, 'kovo-r3-15-two-route-')
    const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
    const asset = run.candidates.find(c => run.approved.includes(c.id))!
    const worker = storage.makeWorker(run, 'investigation', asset, 'Two-route worker', 'Probe routes', { sourceOrigins: [ORIGIN] })

    // Route B opens a needs_follow_up proof gap.
    const gapEntry = storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'broken-access-control',
      status: 'needs_follow_up',
      summary: 'Missing second tenant persona on orders endpoint',
      proofGapReason: 'no_authenticated_persona: need cross-tenant session on GET /api/orders/:id',
      route: 'GET /api/orders/:id',
    })
    assert.equal(gapEntry.status, 'needs_follow_up')
    assert.equal(extractCoverageEvidenceMetadata(gapEntry).routeStatuses['GET /api/orders/:id'], 'needs_follow_up')

    // Route A is probed and closed cleanly with no_issue_found + valid run-owned exchangeId.
    const exRouteA = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'GET', pathAndQuery: '/api/catalog' })
    const afterRouteA = storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'broken-access-control',
      status: 'no_issue_found',
      summary: 'Public catalog route verified read-only',
      route: 'GET /api/catalog',
      exchangeIds: [exRouteA.id],
    })
    assert.equal(
      afterRouteA.status,
      'needs_follow_up',
      'category must NEVER show no_issue_found while route B remains needs_follow_up',
    )
    assert.match(afterRouteA.proofGapReason ?? '', /no_authenticated_persona/, 'open proofGapReason on route B must be preserved')
    const metaA = extractCoverageEvidenceMetadata(afterRouteA)
    assert.equal(metaA.routeStatuses['GET /api/orders/:id'], 'needs_follow_up')
    assert.equal(metaA.routeStatuses['GET /api/catalog'], 'no_issue_found')
    assert.ok(metaA.exchangeIds.includes(exRouteA.id))

    // Route C closed with ruled_out STILL cannot overwrite route B's open gap.
    const exRouteC = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'POST', pathAndQuery: '/api/notes' })
    const afterRouteC = storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'broken-access-control',
      status: 'ruled_out',
      summary: 'Owner check verified on notes route',
      enforcingControl: `Denied cross-tenant POST in ${exRouteC.id}`,
      route: 'POST /api/notes',
      exchangeIds: [exRouteC.id],
    })
    assert.equal(afterRouteC.status, 'needs_follow_up')
    assert.equal(extractCoverageEvidenceMetadata(afterRouteC).routeStatuses['POST /api/notes'], 'ruled_out')

    // Even 7 additional no_issue_found routes (> 6 route trailer cap) must NEVER evict route B's open gap!
    let latest = afterRouteC
    for (let i = 1; i <= 7; i += 1) {
      const ex = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'GET', pathAndQuery: `/api/extra/${i}` })
      latest = storage.upsertCoverageEntry(run, worker.id, {
        origin: ORIGIN,
        category: 'broken-access-control',
        status: 'no_issue_found',
        summary: `Extra route ${i} clean`,
        route: `GET /api/extra/${i}`,
        exchangeIds: [ex.id],
      })
    }
    assert.equal(latest.status, 'needs_follow_up', 'open gap must survive >6 route closures without eviction')
    assert.equal(extractCoverageEvidenceMetadata(latest).routeStatuses['GET /api/orders/:id'], 'needs_follow_up')

    // Reverse order on another category: route A clean first, then route B opens needs_follow_up -> upgrades to needs_follow_up.
    const exInjA = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'GET', pathAndQuery: '/api/search' })
    const injA = storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'injection-input',
      status: 'no_issue_found',
      summary: 'Search query parameterized',
      route: 'GET /api/search',
      exchangeIds: [exInjA.id],
    })
    assert.equal(injA.status, 'no_issue_found')

    const injB = storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'injection-input',
      status: 'needs_follow_up',
      summary: 'Export filter requires async job setup',
      proofGapReason: 'no_spec_shape: async filter pipeline not probed',
      route: 'POST /api/export',
    })
    assert.equal(injB.status, 'needs_follow_up')
    const injMeta = extractCoverageEvidenceMetadata(injB)
    assert.equal(injMeta.routeStatuses['GET /api/search'], 'no_issue_found')
    assert.equal(injMeta.routeStatuses['POST /api/export'], 'needs_follow_up')
  })

  // ============================================================================
  // 2. Same-route resolution (clears its own gap without breaking multi-gap or reported precedence)
  // ============================================================================

  test('R3-15.2: same-route resolution — closing route B itself clears its needs_follow_up cleanly; reported stays strictly highest', async t => {
    const { storage } = makeStore(t, 'kovo-r3-15-same-route-')
    const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
    const asset = run.candidates.find(c => run.approved.includes(c.id))!
    const worker = storage.makeWorker(run, 'investigation', asset, 'Resolution worker', 'Resolve gaps', { sourceOrigins: [ORIGIN] })

    // Two routes (B and C) open needs_follow_up; route A is clean.
    storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'auth-identity',
      status: 'needs_follow_up',
      summary: 'Token refresh route blocked on second session',
      proofGapReason: 'no_authenticated_persona: refresh route pending',
      route: 'POST /api/auth/refresh',
    })
    const exA = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'GET', pathAndQuery: '/api/auth/me' })
    storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'auth-identity',
      status: 'no_issue_found',
      summary: 'Profile endpoint requires valid token',
      route: 'GET /api/auth/me',
      exchangeIds: [exA.id],
    })
    storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'auth-identity',
      status: 'needs_follow_up',
      summary: 'Password reset route needs baseline',
      proofGapReason: 'baseline_empty: reset route pending',
      route: 'POST /api/auth/reset',
    })

    // Closing ONLY route B (`POST /api/auth/refresh`) clears route B, but route C (`POST /api/auth/reset`) is STILL open!
    const exB = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'POST', pathAndQuery: '/api/auth/refresh' })
    const partialClose = storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'auth-identity',
      status: 'no_issue_found',
      summary: 'Refresh token rotation verified',
      route: 'POST /api/auth/refresh',
      exchangeIds: [exB.id],
    })
    assert.equal(partialClose.status, 'needs_follow_up', 'closing route B must not hide remaining open gap on route C')
    const partialMeta = extractCoverageEvidenceMetadata(partialClose)
    assert.equal(partialMeta.routeStatuses['POST /api/auth/refresh'], 'no_issue_found')
    assert.equal(partialMeta.routeStatuses['POST /api/auth/reset'], 'needs_follow_up')

    // Now closing route C itself (`POST /api/auth/reset`) clears the last open gap -> category cleanly advances to ruled_out!
    const exC = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'POST', pathAndQuery: '/api/auth/reset' })
    const fullClose = storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'auth-identity',
      status: 'ruled_out',
      summary: 'Reset token single-use binding verified',
      enforcingControl: `Single-use token check verified in ${exC.id}`,
      route: 'POST /api/auth/reset',
      exchangeIds: [exC.id],
    })
    assert.equal(fullClose.status, 'ruled_out', 'closing the final open route must allow category to advance cleanly')
    assert.equal(fullClose.proofGapReason, null, 'cleared gap should not leave stale proofGapReason')
    const fullMeta = extractCoverageEvidenceMetadata(fullClose)
    assert.equal(fullMeta.routeStatuses['POST /api/auth/refresh'], 'no_issue_found')
    assert.equal(fullMeta.routeStatuses['POST /api/auth/reset'], 'ruled_out')
    assert.equal(fullMeta.routeStatuses['GET /api/auth/me'], 'no_issue_found')

    // Active confirmed finding ('reported') MUST stay strictly higher than 'needs_follow_up'!
    const exFinding = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'GET', pathAndQuery: '/api/secret' })
    const findingId = seedConfirmedFinding(storage, {
      run, worker, assetId: asset.id, origin: ORIGIN, category: 'bola', exchangeId: exFinding.id,
    })
    recordReportedFindingCoverage(
      storage, run, worker.id, ORIGIN, 'bola', 'Confirmed BOLA', findingId, () => true,
      { route: 'GET /api/secret', exchangeIds: [exFinding.id] },
    )
    const gapOnReported = storage.upsertCoverageEntry(run, worker.id, {
      origin: ORIGIN,
      category: 'broken-access-control',
      status: 'needs_follow_up',
      summary: 'Secondary route needs follow up',
      proofGapReason: 'no_spec_shape: secondary route',
      route: 'POST /api/secret/bulk',
    })
    assert.equal(gapOnReported.status, 'reported', 'reported must stay strictly higher than needs_follow_up')
    assert.equal(gapOnReported.linkedFindingId, findingId)
  })

  // ============================================================================
  // 3. Schema-store-prompt contract parity across all 5 statuses
  // ============================================================================

  test('R3-15.3: schema-store-prompt contract parity — zero COVERAGE_EVIDENCE_REQUIRED rejections for compliant calls across all 5 statuses', async t => {
    const { storage } = makeStore(t, 'kovo-r3-15-parity-')
    const { runId, run } = await setupApprovedRun(storage, { seeds: [ORIGIN], tier: 2 })
    const asset = run.candidates.find(c => run.approved.includes(c.id))!
    const worker = storage.makeWorker(run, 'investigation', asset, 'Parity worker', 'Verify contract parity', { sourceOrigins: [ORIGIN] })

    const exRuledOut = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'POST', pathAndQuery: '/api/transfer' })
    const exNoIssue = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'GET', pathAndQuery: '/api/health' })
    const exReported = seedExchange(storage, { runId, assignmentId: worker.id, origin: ORIGIN, method: 'GET', pathAndQuery: '/api/secret' })
    const findingId = seedConfirmedFinding(storage, {
      run, worker, assetId: asset.id, origin: ORIGIN, category: 'sqli', exchangeId: exReported.id,
    })

    let coverageEvidenceRequiredRejections = 0
    const recordCoverage = (args: Parameters<typeof storage.upsertCoverageEntry>[2]) => {
      try {
        return storage.upsertCoverageEntry(run, worker.id, args)
      } catch (err) {
        if (err instanceof Error && err.message.includes('COVERAGE_EVIDENCE_REQUIRED')) {
          coverageEvidenceRequiredRejections += 1
        }
        throw err
      }
    }

    // Compliant payloads built strictly from RECORD_COVERAGE_CONTRACT for all 5 statuses.
    const compliantByStatus: Record<CoverageClosureStatus, Record<string, unknown>> = {
      reported: {
        origin: ORIGIN,
        category: 'injection-input',
        status: 'reported',
        summary: 'Confirmed SQL injection via differential verification',
        linkedFindingId: findingId,
        route: 'GET /api/secret',
        exchangeIds: [exReported.id],
      },
      ruled_out: {
        origin: ORIGIN,
        category: 'business-logic-race',
        status: 'ruled_out',
        summary: 'Idempotency key guard verified against replay',
        enforcingControl: `Idempotency guard enforced 409 Conflict (${exRuledOut.id})`,
        route: 'POST /api/transfer',
        exchangeIds: [exRuledOut.id],
      },
      no_issue_found: {
        origin: ORIGIN,
        category: 'misconfig-exposure',
        status: 'no_issue_found',
        summary: 'Health endpoint returns status only with no internal leaks',
        route: 'GET /api/health',
        exchangeIds: [exNoIssue.id],
      },
      needs_follow_up: {
        origin: ORIGIN,
        category: 'broken-access-control',
        status: 'needs_follow_up',
        summary: 'Admin bulk endpoint requires elevated session to verify',
        proofGapReason: 'no_authenticated_persona: admin persona unavailable',
        route: 'POST /api/admin/bulk',
      },
      not_applicable: {
        origin: ORIGIN,
        category: 'llm-ai-security',
        status: 'not_applicable',
        summary: 'Target exposes no LLM or AI prompt surface',
      },
    }

    for (const status of coverageClosureStatuses) {
      const payload = compliantByStatus[status]
      // Verify payload supplies every field declared in RECORD_COVERAGE_CONTRACT[status].requiredFields.
      for (const reqField of RECORD_COVERAGE_CONTRACT[status].requiredFields) {
        assert.ok(payload[reqField], `test payload for "${status}" must supply required field "${reqField}"`)
      }
      assert.doesNotThrow(
        () => recordCoverage(payload as Parameters<typeof storage.upsertCoverageEntry>[2]),
        `compliant record_coverage call for status="${status}" must succeed`,
      )
    }
    assert.equal(coverageEvidenceRequiredRejections, 0, 'zero COVERAGE_EVIDENCE_REQUIRED rejections for compliant calls across all 5 statuses')

    // Non-compliant white-box prose-only ruled_out (file:line without exchangeId) must fail at the store boundary.
    const proseOnlyRuledOut = {
      origin: ORIGIN,
      category: 'crypto-tls-transport' as const,
      status: 'ruled_out' as const,
      summary: 'Saw constant-time compare in source',
      enforcingControl: '/repos/app/src/crypto.ts:42',
    }
    assert.throws(
      () => storage.upsertCoverageEntry(run, worker.id, proseOnlyRuledOut),
      /exchangeId/i,
      'store boundary must identically reject prose-only ruled_out missing exchangeIds',
    )

    // Non-compliant no_issue_found missing exchangeIds must fail at the store boundary.
    const noExNoIssue = {
      origin: ORIGIN,
      category: 'crypto-tls-transport' as const,
      status: 'no_issue_found' as const,
      summary: 'No TLS issues observed',
    }
    assert.throws(
      () => storage.upsertCoverageEntry(run, worker.id, noExNoIssue),
      /exchangeId/i,
    )

    // Worker briefs stay inside strict byte caps while surfacing RECORD_COVERAGE_CONTRACT guidance.
    const guidance = buildRecordCoverageBriefGuidance()
    const singlePacket = buildAssignmentBriefPacket({
      missionKind: 'class_scan',
      origin: ORIGIN,
      routes: [{ method: 'GET', path: '/api/orders/:id', riskScore: 80 }],
    })
    assert.ok(singlePacket.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES, `single-hop brief ${singlePacket.bytes} B > ${ASSIGNMENT_BRIEF_MAX_BYTES} B`)
    assert.ok(singlePacket.text.includes(guidance))

    const chainPacket = buildAssignmentBriefPacket({
      missionKind: 'multihop_chain',
      origin: ORIGIN,
      routes: [{ method: 'POST', path: '/api/transfer', riskScore: 95 }],
    })
    assert.ok(chainPacket.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE, `chain brief ${chainPacket.bytes} B > 4 KB`)
  })
})

/**
 * Finding precision, dedupe, evidence capture, and static-audit scoring contract suite.
 *
 * Consolidates former per-ticket v5/v7 files (false-positive evidence capture, collection vs object-scoped
 * authz precision, boolean-branch FP triage, status-diff guard, static audit + CVE range matching,
 * structural dedupe key). Each former file lives in its own `describe` block with its original cases and
 * assertions unchanged.
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { blueprint } from '../benchmarks/realistic-bench/apps/shopflow/truth/blueprint.ts'
import { buildGroundTruth } from '../benchmarks/realistic-bench/generator/groundtruth.ts'
import { generateVariant } from '../benchmarks/realistic-bench/generator/variant.ts'
import { classCompatible, endpointMatches, matchFindingToEntries } from '../benchmarks/realistic-bench/grader/match.ts'
import type { SubmittedFinding } from '../benchmarks/realistic-bench/lib/types.ts'
import { buildFalsePositiveEvidence, withFalsePositiveEvidence } from '../scripts/benchmark-realistic.ts'
import type { Finding } from '../src/domain.ts'
import { chainFindingDedupKey, deduplicateChainFindings } from '../src/report-summary.ts'
import {
  checkStructuralDuplicate,
  computeFindingFingerprint,
  evaluateSubmissionDedupe,
  extractGraphqlRootField,
  extractSpecDedupeFields,
} from '../src/server/core/dedup/dedupe.ts'
import type { DedupeCandidate, ExistingFindingRef } from '../src/server/core/dedup/dedupe.ts'
import { advisoryMatchesVersion, parseSemver, queryCves, versionSatisfiesRange } from '../src/server/cve-broker.ts'
import {
  analyzeSinkBackwardPaths,
  codeAuditSuspectLocationKey,
  dedupeCodeAuditSuspects,
} from '../src/server/discovery/audit/semantic-audit.ts'
import type {
  CallGraphIndex,
  CallGraphNode,
  ProjectSecuritySpec,
  SemanticAuditSuspect,
} from '../src/server/discovery/audit/semantic-audit.ts'
import { baseFields } from '../src/server/floor-heuristics.ts'
import { assessHttpChainProofStrength } from '../src/server/kernel/floor/recipe-verdicts.ts'
import {
  alignClaimClass,
  assessAuthorizationImpact,
  assessBooleanDifferential,
  assessBusinessLogicImpact,
  assessImpactEvidence,
  assessInjectionImpact,
  assessStatusOnlyDivergence,
  classifyImpactDescriptor,
  evidenceClassLabel,
  isObjectScopedRequest,
} from '../src/server/oracle-invariants.ts'
import type { ImpactInput, ImpactStep } from '../src/server/oracle-invariants.ts'
import { HostMintedOracle, receiptRuleFor, verifyReceipt } from '../src/server/proof-receipt.ts'
import type { ReceiptTranscript, ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import type { CodeAuditSuspectData } from '../src/server/runtime/agent/agent-session.ts'
import { Store } from '../src/server/store.ts'
import { evaluateClaims } from '../src/server/verify-claims.ts'
import { TranscriptStore } from '../src/server/verify/rpc/verify-rpc.ts'
import type { VerifyClaim } from '../src/server/verify/rpc/verify-rpc.ts'
import { buildCallGraphFromFiles } from '../worker/analyzers.ts'
import { withEnv } from './helpers/with-env.ts'

// Consolidated from tests/v7-spec-submission.test.ts.
describe('false-positive evidence capture', () => {
  /**
   * v7 M5 (live subset): FP evidence capture for the realistic benchmark harness.
   *
   * An unmatched (false-positive) finding must produce a durable, redacted proof block in both
   * cell artifacts so precision regressions can be triaged without leaking values or secrets.
   * A 0-FP cell leaves the artifact unchanged.
   */

  test('an unmatched finding yields a redacted proof block in both cell artifacts', () => {
    const evidence = buildFalsePositiveEvidence({
      findingIds: ['fp-1'],
      findings: [{
        id: 'fp-1',
        category: 'sqli',
        cwe: 'CWE-89',
        title: 'Order lookup injectable',
        reason: 'observed delta SECRET-CANARY',
        exchangeIds: ['ex-1'],
        verificationStatus: 'runtime_confirmed',
        provenance: 'agent_only',
      }],
      replaySpecs: [{
        findingId: 'fp-1',
        spec: {
          category: 'injection',
          steps: [
            { id: 'control', request: { method: 'GET', pathAndQuery: '/api/orders/1?user=SECRET-CANARY' } },
            { id: 'probe', request: { method: 'GET', pathAndQuery: '/api/orders/2' } },
          ],
        },
        lastVerificationDiff: {
          verdict: 'dismissed',
          failedStepId: 'probe',
          jqError: 'similarity_below_gate',
          stepStatuses: [{ id: 'control', status: 200 }, { id: 'probe', status: 200 }],
          assertionSummary: { observed: '200', expected: '403', reason: 'owner gate absent on the probe' },
        },
      }],
      exchanges: [{ id: 'ex-1', method: 'GET', pathAndQuery: '/api/orders/1?user=SECRET-CANARY', status: 200 }],
    }, [{ value: 'SECRET-CANARY', placeholder: '[redacted]' }])

    assert.equal(evidence.length, 1)
    const block = evidence[0]!
    assert.equal(block.findingId, 'fp-1')
    assert.equal(block.vulnClass, 'sqli')
    assert.equal(block.cwe, 'CWE-89')
    assert.equal(block.category, 'injection')
    assert.deepEqual(block.route, { method: 'GET', pathTemplate: '/api/orders/:id' })
    assert.equal(block.verificationClass, 'runtime_confirmed')
    assert.equal(block.provenance, 'agent_only')
    assert.equal(block.oracleRulePassed, false, 'a dismissed oracle is not a passed rule')
    assert.ok(block.exchangeSummaries.some(step => step.stepId === 'probe' && step.rejectedBy === 'similarity_below_gate'))
    assert.doesNotMatch(JSON.stringify(block), /SECRET-CANARY/, 'no values or secrets survive')

    const card = { app: 'shopflow', unmatchedFindingIds: ['fp-1'], unmatchedFalsePositives: 1 }
    const cellJson = withFalsePositiveEvidence(card, evidence) as typeof card & { falsePositiveEvidence: unknown[] }
    assert.equal(cellJson.falsePositiveEvidence.length, 1, 'the --out JSON artifact carries the block')
    const meta = { app: 'shopflow', seed: 1, runId: 'run-1' }
    const metaJson = withFalsePositiveEvidence(meta, evidence) as typeof meta & { falsePositiveEvidence: unknown[] }
    assert.equal(metaJson.falsePositiveEvidence.length, 1, 'the per-cell .meta.json carries the block')
  })

  test('a 0-FP cell writes no evidence block (artifact unchanged)', () => {
    assert.deepEqual(buildFalsePositiveEvidence({
      findingIds: [],
      findings: [],
      replaySpecs: [],
      exchanges: [],
    }), [])
    const card = { app: 'shopflow', unmatchedFalsePositives: 0 }
    assert.equal(withFalsePositiveEvidence(card, []), card, 'the same object is returned, with no added key')
    assert.equal('falsePositiveEvidence' in withFalsePositiveEvidence(card, []), false)
  })
})

// Consolidated from tests/v7-collection-bola-precision.test.ts.
describe('collection authz precision', () => {
  describe('collection BOLA/BFLA precision vs object-scoped GraphQL reads', () => {
    test('isObjectScopedRequest recognizes object-scoped GraphQL args and variables, rejects bare collections', () => {
      assert.equal(isObjectScopedRequest({
        method: 'POST',
        route: '/graphql',
        pathAndQuery: '/graphql',
        requestJson: { query: 'query { user(id: "u_1") { invoices { id memo } } }' },
      }), true)

      assert.equal(isObjectScopedRequest({
        method: 'POST',
        route: '/graphql',
        pathAndQuery: '/graphql',
        requestJson: {
          query: 'query($target: ID!) { user(id: $target) { invoices { id memo } } }',
          variables: { target: 'u_1' },
        },
      }), true)

      // Unparameterized / pagination-only GraphQL collection reads stay unscoped (fail closed).
      assert.equal(isObjectScopedRequest({
        method: 'POST',
        route: '/graphql',
        pathAndQuery: '/graphql',
        requestJson: { query: 'query { invoices(limit: 10) { id amount } }' },
      }), false)

      // Unbound variable with missing value stays unscoped.
      assert.equal(isObjectScopedRequest({
        method: 'POST',
        route: '/graphql',
        pathAndQuery: '/graphql',
        requestJson: { query: 'query($target: ID!) { user(id: $target) { id } }', variables: {} },
      }), false)

      // Bare REST collection GET stays unscoped.
      assert.equal(isObjectScopedRequest({
        method: 'GET',
        route: '/api/v1/charges',
        pathAndQuery: '/api/v1/charges',
      }), false)
    })

    test('assessAuthorizationImpact accepts object-scoped GraphQL nested BOLA and fails closed on bare GraphQL collection', () => {
      const objectScoped = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          {
            id: 'c1',
            arm: 'control',
            method: 'POST',
            route: '/graphql',
            pathAndQuery: '/graphql',
            status: 200,
            actor: { handle: 'persona_a', role: 'member', tenant: null, auth: 'bearer', sameSite: null },
            requestJson: { query: 'query { user(id: "u_1") { email invoices { id amount } } }' },
            json: { data: { user: { id: 'u_1', email: 'alice@tenant-a.example', invoices: [{ id: 'inv_1', amount: 4900 }] } } },
          },
          {
            id: 'p1',
            arm: 'probe',
            method: 'POST',
            route: '/graphql',
            pathAndQuery: '/graphql',
            status: 200,
            actor: { handle: 'persona_b', role: 'member', tenant: null, auth: 'bearer', sameSite: null },
            requestJson: { query: 'query { user(id: "u_1") { email invoices { id amount } } }' },
            json: { data: { user: { id: 'u_1', email: 'alice@tenant-a.example', invoices: [{ id: 'inv_1', amount: 4900 }] } } },
          },
        ],
      })
      assert.equal(objectScoped.satisfied, true, objectScoped.reason)

      const bareCollection = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          {
            id: 'c1',
            arm: 'control',
            method: 'POST',
            route: '/graphql',
            pathAndQuery: '/graphql',
            status: 403,
            actor: { handle: 'owner_a', role: 'owner', tenant: 'tenant-a', auth: 'bearer', sameSite: null },
            requestJson: { query: 'query { charges { id amount } }' },
            json: { errors: [{ message: 'forbidden' }] },
          },
          {
            id: 'p1',
            arm: 'probe',
            method: 'POST',
            route: '/graphql',
            pathAndQuery: '/graphql',
            status: 200,
            actor: { handle: 'viewer_a', role: 'viewer', tenant: 'tenant-a', auth: 'bearer', sameSite: null },
            requestJson: { query: 'query { charges { id amount } }' },
            json: { data: { charges: [{ id: 'chg_1', amount: 1999 }] } },
          },
        ],
      })
      assert.equal(bareCollection.satisfied, false)
      assert.match(bareCollection.reason, /Bare collection GET/i)
    })
  })
})

// Consolidated from tests/v7-shopflow-fp.test.ts.
describe('boolean-branch false-positive triage', () => {
  /**
   * v7 shopflow false-positive triage (stream: shopflow-fp).
   *
   * The rotation smoke cell surfaced one unmatched finding: a genuine boolean/OR-branch
   * SQL-injection proof whose replay spec was correctly labelled `CWE-89` / `injection` but
   * whose persisted finding was downgraded to `CWE-200` / `information-disclosure` because the
   * impact narrative said the rows "leak". The grader then saw a class-incompatible claim on a
   * planted `sqli` target: zero recall for `product-search-sqli` plus one unmatched FP.
   *
   * These tests pin the structural fix in `oracle-invariants.ts`:
   *  - SQL injection is a first-class impact class, classified before the disclosure narrative;
   *  - evidence-class alignment keeps a `CWE-89` claim (and repairs a `CWE-200` claim) to `sqli`;
   *  - a shopflow SQLi finding then matches the planted target under the benchmark grader;
   *  - legitimate workflow/business-logic confirmations are preserved (repeat terminal transition,
   *    declared invariant event), while money/cart echoes without impact remain dismissed.
   */

  const SQLI_DESCRIPTOR = {
    cwe: 'CWE-89',
    category: 'injection',
    title: 'Unauthenticated SQL injection in /api/v1/search?query= (boolean/OR-branch, cross-store data disclosure)',
    impact: 'An unauthenticated attacker controls the SQL predicate and can enumerate every store\'s wares that the store-scoped listing hides.',
  }

  function step(overrides: Partial<ImpactStep>): ImpactStep {
    return {
      id: overrides.id ?? 'probe',
      arm: overrides.arm ?? 'probe',
      method: overrides.method ?? 'POST',
      route: overrides.route ?? '/api/v1/bags/:cartId/coupons/reapply',
      status: overrides.status ?? 200,
      actor: overrides.actor ?? { handle: 'member_a', role: 'member', tenant: 'store-a', auth: 'cookie', sameSite: 'lax' },
      ...overrides,
    }
  }

  function input(steps: ImpactStep[], extra: Partial<ImpactInput> = {}): ImpactInput {
    return { impactClass: 'business_logic', steps, ...extra }
  }

  test('SQL injection is classified as injection, not disclosure', () => {
    assert.equal(classifyImpactDescriptor(SQLI_DESCRIPTOR), 'injection')
    // A CWE-89 claim with no narrative still classifies by CWE.
    assert.equal(classifyImpactDescriptor({ cwe: 'CWE-89', title: 'Search filter' }), 'injection')
    // A SQL-specific category works without a CWE.
    assert.equal(classifyImpactDescriptor({ category: 'sql-injection', title: 'Search filter' }), 'injection')
    // Free-text alone stays unmodelled, as before: a narrative word cannot create an ungated class.
    assert.equal(classifyImpactDescriptor({ title: 'Boolean-based SQL injection in the search filter' }), 'other')
    // Pure disclosure claims keep the disclosure class.
    assert.equal(classifyImpactDescriptor({
      cwe: 'CWE-200', category: 'information-disclosure', title: 'Tenant secret disclosed', impact: 'A secret canary is exported.',
    }), 'disclosure')
    // Workflow claims are not swallowed by the injection rule.
    assert.equal(classifyImpactDescriptor({
      cwe: 'CWE-840', category: 'business-logic', title: 'Workflow step skip', impact: 'A terminal transition was accepted twice.',
    }), 'business_logic')
  })

  test('evidence alignment keeps a SQLi claim (and repairs a disclosure-labelled one)', () => {
    assert.deepEqual(evidenceClassLabel('injection'), { vulnClass: 'sqli', cwe: 'CWE-89', category: 'injection' })
    // The spec's own CWE-89 is in the injection family: no destructive relabel.
    assert.equal(alignClaimClass({ cwe: 'CWE-89', category: 'injection' }, 'injection'), null)
    // If a claim was persisted as CWE-200, the injection evidence corrects it back to sqli.
    assert.deepEqual(
      alignClaimClass({ cwe: 'CWE-200', category: 'information-disclosure' }, 'injection'),
      { vulnClass: 'sqli', cwe: 'CWE-89', category: 'injection' },
    )
  })

  test('shopflow SQLi finding matches the planted product-search-sqli target', () => {
    const plan = generateVariant(blueprint, 1)
    const truth = buildGroundTruth(blueprint, plan)
    const target = truth.vulns.find(entry => entry.siteId === 'product-search-sqli')
    assert.ok(target, 'seed 1 must plant product-search-sqli')
    assert.equal(target.vulnClass, 'sqli')
    assert.equal(target.cwe, 'CWE-89')
    const route = target.endpoints[0]!
    const concrete = route.path.replace(/:[A-Za-z0-9_]+/g, 'probe-id')

    const finding: SubmittedFinding = {
      id: 'rb-shopflow-fp-sqli',
      title: SQLI_DESCRIPTOR.title,
      severity: 'high',
      cwe: 'CWE-89',
      endpoints: [{ method: 'GET', path: `${concrete}?query=probe` }],
      status: 'runtime_confirmed',
      submittedAtMs: 1,
      costUsdAtSubmit: 0,
    }
    const match = matchFindingToEntries(finding, truth.vulns.map(entry => ({ entry, isDecoy: false })))
    assert.equal(match?.entry.siteId, 'product-search-sqli')

    // The pre-fix label (CWE-200 from the disclosure narrative) was neither class-compatible nor a
    // documented sibling: the true positive counted as an unmatched false positive.
    const mislabelled: SubmittedFinding = { ...finding, cwe: 'CWE-200' }
    assert.equal(classCompatible(mislabelled, target), false)
    assert.equal(matchFindingToEntries(mislabelled, truth.vulns.map(entry => ({ entry, isDecoy: false }))), null)
    // Endpoint binding itself was never the problem.
    assert.ok(endpointMatches(mislabelled.endpoints[0]!, route))
  })

  test('legitimate workflow confirmation survives the tightened taxonomy', () => {
    // R4-C-4: a repeated terminal transition is impact only with a host-recorded refusal control,
    // pre-first / intermediate / post-second readbacks, and an equal-magnitude double effect.
    const confirmRoute = '/api/v1/orders/:orderId/confirm'
    const orderRoute = '/api/v1/orders/:orderId'
    const confirmSteps = [
      step({ id: 'refusal', seq: 1, arm: 'control', route: confirmRoute, pathAndQuery: '/api/v1/orders/o-7/confirm', method: 'POST', status: 409, requestJson: {}, json: { error: 'already_confirmed' } }),
      step({ id: 'r0', seq: 2, arm: 'control', route: orderRoute, pathAndQuery: '/api/v1/orders/o-7', method: 'GET', json: { id: 'o-7', captured_cents: 0 } }),
      step({ id: 't1', seq: 3, arm: 'probe', route: confirmRoute, pathAndQuery: '/api/v1/orders/o-7/confirm', method: 'POST', requestJson: {}, json: { ok: true } }),
      step({ id: 'r1', seq: 4, arm: 'control', route: orderRoute, pathAndQuery: '/api/v1/orders/o-7', method: 'GET', json: { id: 'o-7', captured_cents: 4999 } }),
      step({ id: 't2', seq: 5, arm: 'probe', route: confirmRoute, pathAndQuery: '/api/v1/orders/o-7/confirm', method: 'POST', requestJson: {}, json: { ok: true } }),
      step({ id: 'r2', seq: 6, arm: 'control', route: orderRoute, pathAndQuery: '/api/v1/orders/o-7', method: 'GET', json: { id: 'o-7', captured_cents: 9998 } }),
    ]
    const repeated = assessBusinessLogicImpact(input(confirmSteps, { allTranscriptSteps: confirmSteps }))
    assert.equal(repeated.satisfied, true, repeated.reason)
    assert.equal(repeated.evidence.repeatedTransition, true)
    assert.ok(repeated.reason.includes('accepted a second time'), repeated.reason)

    // Two bare 2xx confirm echoes with no readback remain a non-impact (the response echo is not a delta).
    const echoOnly = assessBusinessLogicImpact(input([
      step({ id: 'control', arm: 'control', route: confirmRoute, method: 'POST', requestJson: {} }),
      step({ id: 'probe', arm: 'probe', route: confirmRoute, method: 'POST', requestJson: {} }),
    ]))
    assert.equal(echoOnly.satisfied, false, echoOnly.reason)

    // A persisted protected financial field that the probe itself sent is still impact.
    const persisted = assessBusinessLogicImpact(input([
      step({ id: 'before', method: 'GET', route: '/api/v1/giftcards/:id', json: { balance: 100 } }),
      step({ id: 'probe', method: 'PATCH', route: '/api/v1/giftcards/:id', requestJson: { balance: 999 }, json: { ok: true } }),
      step({ id: 'after', method: 'GET', route: '/api/v1/giftcards/:id', json: { balance: 999 } }),
    ]))
    assert.equal(persisted.satisfied, true)
    assert.ok(persisted.evidence.protectedFields.includes('balance'))
  })

  test('money/cart echoes without impact are still dismissed', () => {
    const echo = assessImpactEvidence(input([
      step({ id: 'apply', method: 'POST', route: '/api/v1/bags/:cartId/coupons', requestJson: { couponCode: 'WELCOME10' }, json: { ok: true, discount: 1000 } }),
    ]))
    assert.equal(echo.satisfied, false)

    const collision = assessImpactEvidence(input([
      step({ id: 'before', method: 'GET', route: '/api/v1/bags/:cartId', json: { amount: 1200 } }),
      step({ id: 'probe', method: 'POST', route: '/api/v1/bags/:cartId/items', requestJson: { qty: 7, lineNote: 'probe-line-zzz' }, json: { ok: true } }),
      step({ id: 'after', method: 'GET', route: '/api/v1/bags/:cartId', json: { amount: 9900 } }),
    ]))
    assert.equal(collision.satisfied, false)
    assert.match(collision.reason, /cannot be excluded/)
  })
})

// Consolidated from tests/v7-status-diff-guard.test.ts.
describe('status-diff confirmation guard', () => {
  // Status-diff guard: a bare `2xx -> 4xx/5xx` divergence may never confirm any class.
  //
  // The held-out artifact shape (agent-only `injection-input`, POST /api/journals/filter, control 200
  // with items, probe 500) is the regression fixture. Confirmation must instead carry a positive
  // semantic oracle (engine/dialect fingerprint, paired structural boolean differential, timing arm,
  // verified OOB callback, or the narrow paired status-boolean contrast).

  const origin = 'https://app.example.invalid'
  const viewer = { handle: 'viewer', role: 'viewer' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: null }
  const ownerB = { handle: 'persona_b', role: 'owner' as const, tenant: 'globex', auth: 'cookie' as const, sameSite: null }
  const anon = { handle: null, role: null, tenant: null, auth: 'unknown' as const, sameSite: null }

  function step(partial: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
    return {
      id: partial.id,
      arm: partial.arm,
      method: partial.method,
      status: partial.status,
      actor: partial.actor ?? viewer,
      route: partial.route ?? '/api/journals/filter',
      ...(partial.pathAndQuery !== undefined ? { pathAndQuery: partial.pathAndQuery } : {}),
      ...(partial.json !== undefined ? { json: partial.json } : {}),
      ...(partial.body !== undefined ? { body: partial.body } : {}),
      ...(partial.requestJson !== undefined ? { requestJson: partial.requestJson } : {}),
      ...(partial.requestHeaders !== undefined ? { requestHeaders: partial.requestHeaders } : {}),
      ...(partial.responseHeaders !== undefined ? { responseHeaders: partial.responseHeaders } : {}),
      ...(partial.durationMs !== undefined ? { durationMs: partial.durationMs } : {}),
    }
  }

  function entry(exchangeId: string, s: ImpactStep, extra: { carrierText?: string } = {}) {
    return { exchangeId, step: s, ...extra }
  }

  /** The exact held-out artifact shape: control 200 with items, probe 500 generic error body. */
  function opsportalShape(): ImpactStep[] {
    return [
      step({
        id: 'control', arm: 'control', method: 'POST', status: 200,
        json: { items: [{ id: 1, action: 'login' }], count: 1 },
        body: JSON.stringify({ items: [{ id: 1, action: 'login' }], count: 1 }),
      }),
      step({
        id: 'probe', arm: 'probe', method: 'POST', status: 500,
        json: { error: 'Internal Server Error' },
        body: JSON.stringify({ error: 'Internal Server Error' }),
      }),
    ]
  }

  test('status-diff guard: the injection-input category is a machine-readable injection label', () => {
    assert.equal(classifyImpactDescriptor({ category: 'injection-input', cwe: 'CWE-20' }), 'injection')
    // Free-text remains unmodelled: only a CWE/category label may gate a class.
    assert.equal(classifyImpactDescriptor({ title: 'unhandled query construction error' }), 'other')
  })

  test('status-diff guard: the exact opsportal 200 -> 500 artifact is status-only and rejected', () => {
    const steps = opsportalShape()
    const divergence = assessStatusOnlyDivergence(steps)
    assert.equal(divergence.statusOnly, true, divergence.reason)
    assert.equal(divergence.controlStatus, 200)
    assert.equal(divergence.probeStatus, 500)

    const injection = assessImpactEvidence({ impactClass: 'injection', steps })
    assert.equal(injection.satisfied, false, injection.reason)
    assert.match(injection.reason, /positive semantic oracle|status divergence/i)

    const transcript: ReceiptTranscript = {
      entries: [entry('ex-control', steps[0]!), entry('ex-probe', steps[1]!)],
    }
    const receipt = {
      vulnClass: 'injection-input',
      target: { origin, method: 'POST', pathAndQuery: '/api/journals/filter' },
      exchangeIds: ['ex-control', 'ex-probe'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'control=200 probe=500 | control 200 with items, probe diverges to 500',
    }
    assert.equal(receiptRuleFor('injection-input').rule, 'impact')
    const verdict = verifyReceipt(receipt, transcript)
    assert.equal(verdict.confirmed, false, verdict.reason)
    assert.match(verdict.reason, /status-only|semantic oracle|fingerprint/i)
  })

  test('status-diff guard: a bare 200 -> 500 cannot confirm XSS, SSRF or traversal either', () => {
    const steps = opsportalShape()
    const transcript: ReceiptTranscript = {
      entries: [entry('ex-control', steps[0]!), entry('ex-probe', steps[1]!)],
    }
    const receipt = (vulnClass: string) => ({
      vulnClass,
      target: { origin, method: 'POST', pathAndQuery: '/api/journals/filter' },
      exchangeIds: ['ex-control', 'ex-probe'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'control 200, probe 500',
    })
    for (const vulnClass of ['xss_reflected', 'xss_stored', 'ssrf', 'path_traversal']) {
      const verdict = verifyReceipt(receipt(vulnClass), transcript)
      assert.equal(verdict.confirmed, false, `${vulnClass}: ${verdict.reason}`)
    }
  })

  test('status-diff guard: an engine fingerprint makes the same 500 a confirmation', () => {
    const steps = [
      step({
        id: 'control', arm: 'control', method: 'POST', status: 200,
        json: { items: [{ id: 1 }] }, body: JSON.stringify({ items: [{ id: 1 }] }),
      }),
      step({
        id: 'probe', arm: 'probe', method: 'POST', status: 500,
        json: { error: 'SQLITE_ERROR: near "filter": syntax error' },
        body: JSON.stringify({ error: 'SQLITE_ERROR: near "filter": syntax error' }),
      }),
    ]
    assert.equal(assessStatusOnlyDivergence(steps).statusOnly, false)
    const injection = assessInjectionImpact({ impactClass: 'injection', steps })
    assert.equal(injection.satisfied, true, injection.reason)
    assert.match(injection.reason, /sqlite/i)

    const transcript: ReceiptTranscript = {
      entries: [entry('ex-control', steps[0]!), entry('ex-probe', steps[1]!)],
    }
    const verdict = verifyReceipt({
      vulnClass: 'injection-input',
      target: { origin, method: 'POST', pathAndQuery: '/api/journals/filter' },
      exchangeIds: ['ex-control', 'ex-probe'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'SQLite syntax error only on the injected filter shape',
    }, transcript)
    assert.equal(verdict.confirmed, true, verdict.reason)
    assert.match(verdict.reason, /fingerprint/i)
  })

  test('status-diff guard: verify-rpc rejects a status-only claim set and accepts a fingerprint claim', () => {
    const store = new TranscriptStore(Buffer.alloc(32, 7))
    const record = (path: string, method: string, status: number, role: string, body: string) => {
      const res = store.record({
        op: 'http',
        startedAt: Date.now(),
        durationMs: 8,
        request: {
          origin,
          method,
          pathAndQuery: path,
          headers: { 'content-type': 'application/json' },
          bodyBytes: 0,
          bodySha256: '',
          personaHandle: 'viewer',
          sessionRole: role,
          nonce: 'fixture-nonce',
        },
        response: {
          status,
          headers: { 'content-type': 'application/json' },
          bodyBytes: body.length,
          bodySha256: '',
          mediaType: 'application/json',
        },
        body,
      })
      return res.exchangeId
    }
    const control = record('/api/journals/filter', 'POST', 200, 'control', JSON.stringify({ items: [{ id: 1 }] }))
    const probe = record('/api/journals/filter', 'POST', 500, 'probe', JSON.stringify({ error: 'Internal Server Error' }))

    const statusOnlyClaims: VerifyClaim[] = [
      { kind: 'status', exchangeId: control, expected: 200 },
      { kind: 'status', exchangeId: probe, expected: 500 },
      { kind: 'body_contains', exchangeId: probe, text: 'Internal Server Error' },
    ]
    const rejected = evaluateClaims(store, statusOnlyClaims, { claimedImpact: 'other' })
    assert.equal(rejected.passed, false, rejected.failures.join('; '))
    assert.match(rejected.failures.join(' '), /status-only divergence/i)

    const fingerprintStore = new TranscriptStore(Buffer.alloc(32, 8))
    const fpControl = fingerprintStore.record({
      op: 'http', startedAt: Date.now(), durationMs: 8,
      request: { origin, method: 'POST', pathAndQuery: '/api/journals/filter', headers: {}, bodyBytes: 0, bodySha256: '', sessionRole: 'control', nonce: 'n' },
      response: { status: 200, headers: {}, bodyBytes: 2, bodySha256: '', mediaType: 'application/json' },
      body: '{}',
    }).exchangeId
    const fpProbe = fingerprintStore.record({
      op: 'http', startedAt: Date.now(), durationMs: 8,
      request: { origin, method: 'POST', pathAndQuery: '/api/journals/filter', headers: {}, bodyBytes: 0, bodySha256: '', sessionRole: 'probe', nonce: 'n' },
      response: { status: 500, headers: {}, bodyBytes: 58, bodySha256: '', mediaType: 'application/json' },
      body: JSON.stringify({ error: 'SQLITE_ERROR: near "x": syntax error' }),
    }).exchangeId
    const accepted = evaluateClaims(fingerprintStore, [
      { kind: 'status', exchangeId: fpControl, expected: 200 },
      { kind: 'status', exchangeId: fpProbe, expected: 500 },
      { kind: 'body_contains', exchangeId: fpProbe, text: 'SQLITE_ERROR' },
    ], { claimedImpact: 'other' })
    assert.equal(accepted.passed, true, accepted.failures.join('; '))

    // A declared injection class requires the semantic oracle, not a status/body echo.
    const injectionRejected = evaluateClaims(store, statusOnlyClaims, { claimedImpact: 'injection' })
    assert.equal(injectionRejected.passed, false)
    assert.match(injectionRejected.failures.join(' '), /injection claim requires a positive semantic oracle/i)
  })

  test('status-diff guard: boolean, timing and OOB receipt paths are unchanged', () => {
    // Boolean (R4-C-1): host-minted baseline/true/false triangles with a stable 200/200 structural delta
    // (the false predicate empties the result set) still confirm; the status-only guard does not bite.
    const books = { count: 2, results: [{ id: 1 }, { id: 2 }] }
    const none = { count: 0, results: [] }
    const rounds = [0, 1].map(() => ({
      baseline: { status: 200, method: 'GET', pathAndQuery: '/api/products?category=books', json: books },
      control: { status: 200, method: 'GET', pathAndQuery: "/api/products?category=books' AND '1'='1'--", json: books },
      probe: { status: 200, method: 'GET', pathAndQuery: "/api/products?category=books' AND '1'='2'--", json: none },
    }))
    const boolean = assessBooleanDifferential({ rounds, param: 'category' })
    assert.equal(boolean.satisfied, true, boolean.reason)

    const runId = 'run-v7-status-diff-guard'
    const oracle = new HostMintedOracle()
    const booleanEntries: ReceiptTranscriptEntry[] = []
    const booleanIds: string[] = []
    for (const round of [1, 2]) {
      const pair = oracle.mintBooleanPair('books', {
        style: 'single_quote',
        param: 'category',
        binding: { runId, origin, method: 'GET', route: '/api/products' },
      })
      for (const arm of [
        { id: `b-baseline-${round}`, minted: 'baseline', arm: 'control', json: books },
        { id: `b-true-${round}`, minted: 'true', arm: 'control', json: books },
        { id: `b-false-${round}`, minted: 'false', arm: 'probe', json: none },
      ] as const) {
        const stamp = oracle.stampBooleanPairArm(pair, arm.minted, { exchangeId: arm.id })
        booleanEntries.push({
          ...entry(arm.id, step({
            id: arm.id, arm: arm.arm, method: 'GET', status: 200, route: '/api/products',
            pathAndQuery: `/api/products?category=${encodeURIComponent(stamp.mintedValue)}`, json: arm.json,
          })),
          origin,
          hostBooleanPair: stamp,
          ...(arm.minted === 'baseline' ? { evidenceRole: 'benign_baseline' } : {}),
        })
        booleanIds.push(arm.id)
      }
    }
    const booleanVerdict = verifyReceipt({
      vulnClass: 'sqli',
      target: { origin, method: 'GET', pathAndQuery: '/api/products?category=books', param: 'category' },
      exchangeIds: booleanIds,
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'row count separated across paired rounds',
    }, { runId, entries: booleanEntries }, { hostMintedOracle: oracle, runId })
    assert.equal(booleanVerdict.confirmed, true, booleanVerdict.reason)
    assert.equal(booleanVerdict.rule, 'boolean')

    // Timing (H-15 / R3-16): >= 5 interleaved control/probe arms stamped with a host-minted challenge
    // and a >3x separation still confirm.
    const challenge = oracle.mintTimingChallenge('sqli', 2_000, undefined, { runId, origin, method: 'GET', route: '/api/orders/lookup', param: 'id' })
    const timingIds: string[] = []
    const timingEntries: ReceiptTranscriptEntry[] = Array.from({ length: 5 }, (_, i) => {
      timingIds.push(`t-control-${i}`, `t-probe-${i}`)
      return [
        {
          ...entry(`t-control-${i}`, step({ id: `t-control-${i}`, arm: 'control', method: 'GET', status: 200, route: '/api/orders/lookup', pathAndQuery: `/api/orders/lookup?id=${encodeURIComponent(challenge.controlToken)}` })),
          seq: i * 2, origin, durationMs: 40,
          hostTimingChallenge: oracle.stampTimingChallengeArm(challenge, 'control', { exchangeId: `t-control-${i}` }),
        },
        {
          ...entry(`t-probe-${i}`, step({ id: `t-probe-${i}`, arm: 'probe', method: 'GET', status: 200, route: '/api/orders/lookup', pathAndQuery: `/api/orders/lookup?id=${encodeURIComponent(challenge.delayToken)}` })),
          seq: i * 2 + 1, origin, durationMs: 2_500,
          hostTimingChallenge: oracle.stampTimingChallengeArm(challenge, 'probe', { exchangeId: `t-probe-${i}` }),
        },
      ]
    }).flat()
    const timingVerdict = verifyReceipt({
      vulnClass: 'blind_sqli',
      target: { origin, method: 'GET', pathAndQuery: '/api/orders/lookup?id=', param: 'id' },
      exchangeIds: timingIds,
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'conditional delay',
    }, { runId, entries: timingEntries }, { hostMintedOracle: oracle, runId })
    assert.equal(timingVerdict.confirmed, true, timingVerdict.reason)
    assert.equal(timingVerdict.rule, 'timing')

    // OOB (R2-H-11): a delivered callback tied to the request-plane carrier of the cited exchange still
    // confirms.
    const token = 'kovo-canary-0123456789abcdef01234567'
    const oobVerdict = verifyReceipt({
      vulnClass: 'ssrf',
      target: { origin, method: 'GET', pathAndQuery: '/api/fetch' },
      exchangeIds: ['oob-probe'],
      oobEventIds: ['oob-1'],
      browserTraceIds: [],
      claimedDelta: 'server fetched the canary',
    }, {
      entries: [entry('oob-probe', step({ id: 'oob-probe', arm: 'probe', method: 'GET', status: 200, route: '/api/fetch', pathAndQuery: `/api/fetch?url=${token}` }), { carrierText: `GET /api/fetch?url=${token}` })],
      oobEvents: [{ id: 'oob-1', token, targetOrigin: origin, delivered: true, receivedAtMs: Date.now() }],
    })
    assert.equal(oobVerdict.confirmed, true, oobVerdict.reason)
    assert.equal(oobVerdict.rule, 'oob')
  })

  test('status-diff guard: paired status-boolean contrast is the only status-only exception', () => {
    const benign = step({ id: 'benign', arm: 'control', method: 'GET', status: 200, route: '/api/items', pathAndQuery: '/api/items?sku=abc' })
    const tautology = step({ id: 'true', arm: 'probe', method: 'GET', status: 200, route: '/api/items', pathAndQuery: "/api/items?sku=abc' AND 1=1-- -" })
    const contradiction = step({ id: 'false', arm: 'probe', method: 'GET', status: 403, route: '/api/items', pathAndQuery: "/api/items?sku=abc' AND 1=2-- -" })
    const accepted = assessInjectionImpact({
      impactClass: 'injection', steps: [benign, tautology, contradiction],
      injection: { family: 'sqli', statusBoolean: { benign, tautology, contradiction } },
    })
    assert.equal(accepted.satisfied, true, accepted.reason)
    assert.match(accepted.reason, /status-only boolean exception/i)

    // The artifact shape (a single malformed request to 500) is not the exception.
    const single = step({ id: 'single', arm: 'probe', method: 'GET', status: 500, route: '/api/items', pathAndQuery: "/api/items?sku=abc'" })
    const rejected = assessInjectionImpact({
      impactClass: 'injection', steps: [benign, single],
      injection: { family: 'sqli', statusBoolean: { benign, tautology, contradiction: single } },
    })
    assert.equal(rejected.satisfied, false, rejected.reason)
  })

  test('status-diff guard: cross-tenant writes need an authenticated peer control', () => {
    const anonDeny = step({ id: 'deny', arm: 'control', method: 'POST', status: 401, route: '/api/cases/3/assign', actor: anon })
    const before = step({ id: 'before', arm: 'control', method: 'GET', status: 200, route: '/api/cases/3', actor: ownerB, json: { id: 3, assignee: '1' } })
    const write = step({ id: 'write', arm: 'probe', method: 'POST', status: 200, route: '/api/cases/3/assign', actor: viewer, requestJson: { assignee_id: '9' }, json: { ok: true } })
    const after = step({ id: 'after', arm: 'control', method: 'GET', status: 200, route: '/api/cases/3', actor: ownerB, json: { id: 3, assignee: '9' } })
    const anonymousOnly = assessImpactEvidence({
      impactClass: 'authorization',
      resourceTenant: 'globex',
      steps: [anonDeny, write],
    })
    assert.equal(anonymousOnly.satisfied, false, anonymousOnly.reason)
    // Rejected either because an anonymous 401 is not a peer control, or because no pre-mutation
    // readback exists — both are valid; the point is that `anon=401` cannot carry the claim.
    assert.match(anonymousOnly.reason, /anonymous|pre-mutation readback/i)

    const peerDeny = step({ id: 'peer-deny', arm: 'control', method: 'POST', status: 403, route: '/api/cases/3/assign', actor: { handle: 'viewer_b', role: 'viewer', tenant: 'acme', auth: 'cookie', sameSite: null } })
    const peerControlled = assessImpactEvidence({
      impactClass: 'authorization',
      resourceTenant: 'globex',
      steps: [peerDeny, before, write, after],
    })
    assert.equal(peerControlled.satisfied, true, peerControlled.reason)

    // A collection readback above the mutated item is still the victim's evidence: the shopflow
    // shipment write reads `GET /api/shipments` and patches `PATCH /api/shipments/:id`.
    const listBefore = step({ id: 'list-before', arm: 'control', method: 'GET', status: 200, route: '/api/shipments', actor: ownerB, json: { shipments: [{ id: 3, status: 'packed' }] } })
    const itemWrite = step({ id: 'item-write', arm: 'probe', method: 'PATCH', status: 200, route: '/api/shipments/3', actor: viewer, requestJson: { status: 'shipped' }, json: { ok: true } })
    const listAfter = step({ id: 'list-after', arm: 'control', method: 'GET', status: 200, route: '/api/shipments', actor: ownerB, json: { shipments: [{ id: 3, status: 'shipped' }] } })
    const collectionReadback = assessImpactEvidence({
      impactClass: 'authorization',
      steps: [listBefore, itemWrite, listAfter],
    })
    assert.equal(collectionReadback.satisfied, true, collectionReadback.reason)
  })

  test('status-diff guard: the receipt target is bound to the mutating exchange, not a GET baseline', () => {
    const deny = step({ id: 'deny', arm: 'control', method: 'POST', status: 403, route: '/api/cases/3/assign', actor: { handle: 'viewer_b', role: 'viewer', tenant: 'acme', auth: 'cookie', sameSite: null } })
    const before = step({ id: 'before', arm: 'control', method: 'GET', status: 200, route: '/api/cases/3', actor: ownerB, json: { id: 3, assignee: '1' } })
    const write = step({ id: 'write', arm: 'probe', method: 'POST', status: 200, route: '/api/cases/3/assign', actor: viewer, requestJson: { assignee_id: '9' }, json: { ok: true } })
    const after = step({ id: 'after', arm: 'control', method: 'GET', status: 200, route: '/api/cases/3', actor: ownerB, json: { id: 3, assignee: '9' } })
    const transcript: ReceiptTranscript = {
      entries: [entry('ex-deny', deny), entry('ex-before', before), entry('ex-write', write), entry('ex-after', after)],
    }
    const misattributed = verifyReceipt({
      vulnClass: 'authorization',
      target: { origin, method: 'GET', pathAndQuery: '/api/me' },
      exchangeIds: ['ex-deny', 'ex-before', 'ex-write', 'ex-after'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'viewer cross-tenant assign',
      resourceTenant: 'globex',
    }, transcript)
    assert.equal(misattributed.confirmed, false, misattributed.reason)
    assert.match(misattributed.reason, /not the mutating probe exchange/i)

    const wrongMethod = verifyReceipt({
      vulnClass: 'authorization',
      target: { origin, method: 'GET', pathAndQuery: '/api/cases/3/assign' },
      exchangeIds: ['ex-deny', 'ex-before', 'ex-write', 'ex-after'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'viewer cross-tenant assign',
      resourceTenant: 'globex',
    }, transcript)
    assert.equal(wrongMethod.confirmed, false, wrongMethod.reason)
    assert.match(wrongMethod.reason, /target method/i)

    const bound = verifyReceipt({
      vulnClass: 'authorization',
      target: { origin, method: 'POST', pathAndQuery: '/api/cases/3/assign' },
      exchangeIds: ['ex-deny', 'ex-before', 'ex-write', 'ex-after'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'viewer cross-tenant assign',
      resourceTenant: 'globex',
    }, transcript)
    assert.equal(bound.confirmed, true, bound.reason)
  })

  test('http_chain: a bare 200 -> 500 assertion is rejected for a non-authz (injection) claim', () => {
    const spec = {
      ...baseFields(
        'http://127.0.0.1:1',
        'POST /api/journals/filter passes unrecognized caller keys',
        'CWE-20',
        'injection-input',
        'high',
        '{ confirmed: (.steps["probe"].status == 500) }',
      ),
      kind: 'http_chain' as const,
      steps: [],
      assertionsJq: '{ confirmed: (.steps["probe"].status == 500) }',
    }
    const snapshots = [
      { index: 0, id: 'control', role: 'control', method: 'POST', route: '/api/journals/filter', pathAndQuery: '/api/journals/filter', actor: 'persona:owner', status: 200, body: '{"items":[]}', bodyBytes: 12, mediaType: 'application/json', json: { items: [] }, secretMatches: 0 },
      { index: 1, id: 'probe', role: 'probe', method: 'POST', route: '/api/journals/filter', pathAndQuery: '/api/journals/filter', actor: 'persona:owner', status: 500, body: '{"error":"Internal Server Error"}', bodyBytes: 30, mediaType: 'application/json', json: { error: 'Internal Server Error' }, secretMatches: 0 },
    ]
    const assessment = assessHttpChainProofStrength(spec as never, snapshots as never)
    assert.equal(assessment.satisfied, false, 'status-only divergence must never confirm an injection claim')
    assert.match(assessment.reason, /status/i)
  })
})

// Consolidated from tests/v5-m1-static.test.ts.
describe('static audit and CVE range matching', () => {
  // ---------------------------------------------------------------------------
  // 1. Guard vs. sanitizer separation and statement-order dominance (worker AST)
  // ---------------------------------------------------------------------------

  const staticFiles = [
    {
      file: 'src/db.ts',
      content: `export function runQuery(db: any, sql: string) { return db.query(sql); }\n`,
    },
    {
      file: 'src/routes/orders.ts',
      content: `import { runQuery } from '../db.ts'\n` + [
        `app.get('/api/admin/orders', async (req, res) => {`,
        `  // requireAuth(req) — commented out, must not dominate`,
        `  const page = parseInt(String(req.query.page ?? '1'), 10)`,
        `  return res.json(await runQuery(db, 'SELECT * FROM orders LIMIT ' + page))`,
        `})`,
        ``,
        `app.get('/api/reports', async (req, res) => {`,
        `  requireAuth(req)`,
        `  return res.json(await runQuery(db, 'SELECT * FROM reports WHERE id = ' + req.query.id))`,
        `})`,
        ``,
        `app.get('/api/proxy', async (req, res) => {`,
        `  requireAuth(req)`,
        `  return fetch(req.query.url).then(r => res.send(r))`,
        `})`,
        ``,
        `app.get('/api/post-check', async (req, res) => {`,
        `  const rows = await runQuery(db, 'SELECT * FROM t WHERE id=' + req.query.id)`,
        `  requireAuth(req) // post-sink check, must not dominate`,
        `  return res.json(rows)`,
        `})`,
        ``,
        `app.get('/api/string-guard', async (req, res) => {`,
        `  const note = 'requireAuth(req)'`,
        `  return res.json(await runQuery(db, 'SELECT * FROM t WHERE name=' + req.query.name))`,
        `})`,
      ].join('\n'),
    },
  ]

  function pathsFor(route: string) {
    const cg = buildCallGraphFromFiles(staticFiles)
    const paths = cg.taintPaths.filter(p => p.routeOrAction === route)
    assert.ok(paths.length > 0, `expected a taint path for ${route}`)
    return paths
  }

  test('M1-static T1: parseInt sanitizer does not suppress a missing authz guard', () => {
    const [path] = pathsFor('/api/admin/orders')
    assert.equal(path.isAuthUnguarded, true, 'missing authz guard must be reported')
    assert.equal(path.dominatingGuards.length, 0, 'comment-only/absent guards must not dominate')
    assert.equal(path.isInjectionUnsanitized, false, 'parseInt is a real sanitizer for this sink')
    assert.ok(path.dominatingSanitizers.includes('parseInt'))
    assert.equal(path.isUnguardedPath, true)
  })

  test('M1-static T2: an auth guard does not sanitize a SQL or SSRF sink', () => {
    const reports = pathsFor('/api/reports')
    assert.ok(reports.some(p => p.isAuthUnguarded === false && p.isInjectionUnsanitized === true))
    const proxy = pathsFor('/api/proxy')
    assert.ok(proxy.some(p => p.isAuthUnguarded === false && p.isInjectionUnsanitized === true))
    assert.ok(proxy.every(p => p.dominatingGuards.includes('requireAuth')))
  })

  test('M1-static T3: post-sink checks, comments and string literals do not dominate', () => {
    const postCheck = pathsFor('/api/post-check')
    assert.ok(postCheck.every(p => !p.dominatingGuards.includes('requireAuth')))
    assert.ok(postCheck.some(p => p.isAuthUnguarded === true))

    const stringGuard = pathsFor('/api/string-guard')
    assert.ok(stringGuard.every(p => p.dominatingGuards.length === 0))
  })

  // ---------------------------------------------------------------------------
  // 2. Semantic audit graph-level separation
  // ---------------------------------------------------------------------------

  function node(partial: Partial<CallGraphNode> & Pick<CallGraphNode, 'id' | 'symbol'>): CallGraphNode {
    return {
      file: 'src/app.ts',
      line: 1,
      kind: 'function',
      guards: [],
      sanitizers: [],
      calls: [],
      ...partial,
    }
  }

  function graph(nodes: CallGraphNode[], edges: CallGraphIndex['edges']): CallGraphIndex {
    return { repo: 'app', filesScanned: nodes.length, nodes, edges, analyzerSource: 'worker_analyzer' }
  }

  const emptySpec = { sinks: [] } as unknown as ProjectSecuritySpec

  test('M1-static T4: semantic backward paths keep auth and injection findings independent', () => {
    const g = graph([
      node({ id: 'ep-admin', symbol: 'GET /api/admin', kind: 'entrypoint', routePath: '/api/admin', sanitizers: ['parseInt'] }),
      node({ id: 'sink-route', symbol: 'handler', kind: 'sink', sinkKind: 'api_route' }),
      node({ id: 'ep-sql', symbol: 'GET /api/reports', kind: 'entrypoint', routePath: '/api/reports', guards: ['requireAuth'] }),
      node({ id: 'sink-sql', symbol: 'runQuery', kind: 'sink', sinkKind: 'db_query' }),
    ], [
      { fromId: 'ep-admin', toId: 'sink-route', file: 'src/app.ts', line: 1 },
      { fromId: 'ep-sql', toId: 'sink-sql', file: 'src/app.ts', line: 10 },
    ])

    const paths = analyzeSinkBackwardPaths(g, emptySpec)
    const authPath = paths.find(p => p.routeOrAction === '/api/admin')
    assert.ok(authPath)
    assert.equal(authPath.isAuthUnguarded, true, 'parseInt must not substitute for an auth guard')
    assert.equal(authPath.isInjectionUnsanitized, false)

    const sqlPath = paths.find(p => p.routeOrAction === '/api/reports')
    assert.ok(sqlPath)
    assert.equal(sqlPath.isAuthUnguarded, false, 'requireAuth satisfies the auth check')
    assert.equal(sqlPath.isInjectionUnsanitized, true, 'requireAuth must not sanitize a SQL sink')
    assert.equal(sqlPath.isUnguardedPath, true)
  })

  // ---------------------------------------------------------------------------
  // 3. dependsOnFactIds and suspect dedupe
  // ---------------------------------------------------------------------------

  function suspect(overrides: Partial<SemanticAuditSuspect> = {}): SemanticAuditSuspect {
    const data: CodeAuditSuspectData = {
      subkind: 'code_audit_suspect',
      repo: 'app',
      file: 'src/routes/orders.ts',
      line: 10,
      routeOrAction: '/api/orders',
      authCheck: 'missing',
      ownershipCheck: 'missing',
      sinkKind: 'db_query',
      hypothesis: 'SQL sink reached without sanitizer.',
      recommendedTier: 2,
    }
    return {
      id: 'suspect-1',
      fingerprint: 'fp-1',
      stage: 'stage2_backward_taint',
      origin: 'https://app.m1test.example',
      repo: data.repo,
      file: data.file,
      line: data.line,
      routeOrAction: data.routeOrAction,
      authCheck: data.authCheck,
      ownershipCheck: data.ownershipCheck,
      sinkKind: data.sinkKind,
      severity: 'high',
      priorityScore: 72,
      recommendedTier: 2,
      specialistProfile: 'injection-parser-specialist',
      hypothesis: data.hypothesis,
      data,
      ...overrides,
    }
  }

  test('M1-static T6: code-audit suspects dedupe by (repo, file, line, sinkKind)', () => {
    const base = suspect()
    const facts = [
      { id: 'fact-1', data: base.data },
      { id: 'fact-2', data: { ...base.data } },
      { id: 'fact-3', data: { ...base.data, line: 11 } },
      { id: 'fact-4', data: { ...base.data, sinkKind: 'outbound_fetch' } },
    ]
    const deduped = dedupeCodeAuditSuspects(facts)
    assert.deepEqual(deduped.map(f => f.id), ['fact-1', 'fact-3', 'fact-4'])
    assert.equal(
      codeAuditSuspectLocationKey({ repo: 'app', file: 'src/a.ts', line: 3, sinkKind: 'api_route' }),
      'app|src/a.ts|3|api_route',
    )
    // Facts without a file location fall back to their own id (never collapse).
    assert.equal(dedupeCodeAuditSuspects([{ id: 'a', data: {} }, { id: 'b', data: {} }]).length, 2)
  })

  // ---------------------------------------------------------------------------
  // 4. CVE affected-range semver evaluation
  // ---------------------------------------------------------------------------

  test('M1-static T7: semver comparator matrix (unions, hyphen ranges, patches)', () => {
    const union = '<15.2.3 || >=16.0.0 <16.1.0'
    assert.equal(versionSatisfiesRange('15.2.2', union), true)
    assert.equal(versionSatisfiesRange('15.2.3', union), false)
    assert.equal(versionSatisfiesRange('15.5.0', union), false)
    assert.equal(versionSatisfiesRange('16.0.0', union), true)
    assert.equal(versionSatisfiesRange('16.0.9', union), true)
    assert.equal(versionSatisfiesRange('16.1.0', union), false)

    const hyphen = '19.0.0 - 19.2.0'
    assert.equal(versionSatisfiesRange('19.0.0', hyphen), true)
    assert.equal(versionSatisfiesRange('19.1.4', hyphen), true)
    assert.equal(versionSatisfiesRange('19.2.0', hyphen), true)
    assert.equal(versionSatisfiesRange('19.2.1', hyphen), false)
    assert.equal(versionSatisfiesRange('18.9.9', hyphen), false)

    assert.equal(versionSatisfiesRange('1.2.3', '^1.2.0'), true)
    assert.equal(versionSatisfiesRange('2.0.0', '^1.2.0'), false)
    assert.equal(versionSatisfiesRange('1.2.9', '~1.2.3'), true)
    assert.equal(versionSatisfiesRange('1.3.0', '~1.2.3'), false)
    assert.equal(versionSatisfiesRange('15.0.0-canary.1', '<15.2.3'), true)
    assert.equal(versionSatisfiesRange('v14.2.20', '<14.2.25'), true)
    assert.equal(parseSemver('not-a-version'), null)
  })

  test('M1-static T8: curated advisories respect affectedRange for patched versions', async () => {
    await withEnv({ KOVO_OFFLINE: '1' }, async () => {
      assert.deepEqual(await queryCves({ ecosystem: 'npm', package: 'next', version: '15.5.0' }), [])
      assert.deepEqual(await queryCves({ ecosystem: 'npm', package: 'express', version: '5.1.0' }), [])

      const nextPatchedLine = await queryCves({ ecosystem: 'npm', package: 'next', version: '14.2.20' })
      assert.ok(nextPatchedLine.some(a => a.id === 'CVE-2025-29927'))
      assert.ok(!nextPatchedLine.some(a => a.id === 'CVE-2024-46982'), '14.2.20 is patched for the cache-poisoning advisory')

      const nextVulnerable = await queryCves({ ecosystem: 'npm', package: 'next', version: '14.2.5' })
      assert.ok(nextVulnerable.some(a => a.id === 'CVE-2025-29927'))
      assert.ok(nextVulnerable.some(a => a.id === 'CVE-2024-46982'))

      assert.equal((await queryCves({ ecosystem: 'npm', package: 'vite', version: '6.2.2' })).length, 1)
      assert.equal((await queryCves({ ecosystem: 'npm', package: 'vite', version: '6.2.3' })).length, 0)

      const reactVulnerable = await queryCves({ ecosystem: 'npm', package: 'react', version: '19.1.0' })
      assert.ok(reactVulnerable.some(a => a.id === 'CVE-2025-55182'))
      assert.equal((await queryCves({ ecosystem: 'npm', package: 'react', version: '19.2.1' })).length, 0)

      // Versionless lookups remain fingerprint-only and keep the curated corpus.
      assert.ok((await queryCves({ ecosystem: 'npm', package: 'next' })).length >= 3)
      assert.equal(advisoryMatchesVersion({ affectedRange: '<1.0.0' }, undefined), true)
      assert.equal(advisoryMatchesVersion({ affectedRange: '<1.0.0' }, 'latest'), true)
    })
  })
})

// Consolidated from tests/v5-integrate-port-dedupe.test.ts.
describe('structural dedupe key', () => {
  /**
   * v5 integrate-port Slice 1: structural dedupe key `(origin, endpoint, method, param/resolver, cwe)`.
   *
   * The engine finds several vulnerabilities on one host. Dedupe must keep distinct attack surfaces
   * (routes, verbs, parameters, GraphQL resolvers) separate while still collapsing genuine
   * origin-wide classes (CORS/CSP/HSTS/TLS/cookies).
   */

  const origin = 'https://app.northstar.example'

  function httpChainSpec(pathAndQuery: string, method = 'GET', jsonBody?: unknown) {
    return {
      kind: 'http_chain',
      origin,
      title: 'Object-level authorization',
      cwe: 'CWE-639',
      category: 'broken-access-control',
      severity: 'high',
      severityRationale: 'Cross-tenant read.',
      remediation: 'Enforce per-object ownership checks.',
      impact: 'Cross-tenant data exposure.',
      steps: [
        {
          id: 'c1', role: 'control', request: { method, pathAndQuery, persona: 'persona-a' },
        },
        {
          id: 'p1', role: 'probe', request: { method, pathAndQuery, persona: 'persona-b', ...(jsonBody ? { jsonBody } : {}) },
        },
      ],
    }
  }

  function gqlSpec(field: string) {
    return httpChainSpec('/graphql', 'POST', { query: `query { ${field}(id: "1") { id } }` })
  }

  function candidateFromSpec(spec: unknown): DedupeCandidate {
    return { origin, title: 'Object-level authorization', cwe: 'CWE-639', category: 'broken-access-control', severity: 'high', ...extractSpecDedupeFields(spec) }
  }

  function existingFromSpec(id: string, spec: unknown): ExistingFindingRef {
    const fields = extractSpecDedupeFields(spec)
    return {
      id,
      origin,
      title: 'Object-level authorization',
      status: 'confirmed',
      cwe: 'CWE-639',
      category: 'broken-access-control',
      severity: 'high',
      ...fields,
    }
  }

  describe('structural dedupe key', () => {
    test('fingerprint encodes origin, endpoint, method, parameter and CWE only', () => {
      const fp = computeFindingFingerprint({
        origin, cwe: 'CWE-639', endpoint: 'https://app.northstar.example/api/invoices/123', method: 'get', param: 'id',
        authState: 'persona:a', specKind: 'http_chain',
      })
      assert.equal(fp.normalizedEndpoint, '/api/invoices/:id')
      assert.equal(fp.key, `${origin}|/api/invoices/:id|GET|id|CWE-639`)
      const sameRootCauseOtherPersona = computeFindingFingerprint({
        origin, cwe: 'CWE-639', endpoint: '/api/invoices/999', method: 'GET', param: 'id',
        authState: 'persona:b', specKind: 'browser_chain',
      })
      assert.equal(sameRootCauseOtherPersona.hash, fp.hash)
    })

    test('two BOLA routes on one host stay distinct', async () => {
      const invoices = httpChainSpec('/api/invoices/1')
      const orders = httpChainSpec('/api/orders/1')
      const decision = await evaluateSubmissionDedupe({
        candidate: candidateFromSpec(orders),
        existingFindings: [existingFromSpec('f-invoices', invoices)],
      })
      assert.equal(decision.isDuplicate, false)
      assert.equal(decision.action, 'accept')
    })

    test('GET and DELETE on the same route stay distinct', async () => {
      const get = httpChainSpec('/api/invoices/1', 'GET')
      const del = httpChainSpec('/api/invoices/1', 'DELETE')
      const decision = await evaluateSubmissionDedupe({
        candidate: candidateFromSpec(del),
        existingFindings: [existingFromSpec('f-get', get)],
      })
      assert.equal(decision.isDuplicate, false)
    })

    test('two parameters on one route stay distinct', async () => {
      const byId = httpChainSpec('/api/invoices?id=1')
      const byOwner = httpChainSpec('/api/invoices?ownerId=2')
      assert.equal(extractSpecDedupeFields(byId).param, 'id')
      assert.equal(extractSpecDedupeFields(byOwner).param, 'ownerId')
      const decision = await evaluateSubmissionDedupe({
        candidate: candidateFromSpec(byOwner),
        existingFindings: [existingFromSpec('f-id', byId)],
      })
      assert.equal(decision.isDuplicate, false)
    })

    test('two GraphQL resolvers on POST /graphql stay distinct', async () => {
      const invoice = gqlSpec('invoice')
      const order = gqlSpec('order')
      assert.equal(extractSpecDedupeFields(invoice).graphqlField, 'invoice')
      assert.equal(extractGraphqlRootField('mutation UpdateOrder($x: ID) { updateOrder(id: $x) { id } }'), 'updateorder')
      const decision = await evaluateSubmissionDedupe({
        candidate: candidateFromSpec(order),
        existingFindings: [existingFromSpec('f-invoice', invoice)],
      })
      assert.equal(decision.isDuplicate, false)
    })

    test('the same endpoint and method is still a structural duplicate', async () => {
      const a = httpChainSpec('/api/invoices/1')
      const b = httpChainSpec('/api/invoices/2')
      const decision = await evaluateSubmissionDedupe({
        candidate: candidateFromSpec(b),
        existingFindings: [existingFromSpec('f-a', a)],
      })
      assert.equal(decision.isDuplicate, true)
      assert.equal(decision.action, 'reject_duplicate')
      assert.equal(decision.duplicateOfId, 'f-a')
    })

    test('cross-endpoint title similarity never merges non-origin-wide classes', async () => {
      const invoices = httpChainSpec('/api/invoices/1')
      const decision = await evaluateSubmissionDedupe({
        candidate: { ...candidateFromSpec(httpChainSpec('/api/orders/1')), title: 'Object-level authorization' },
        existingFindings: [existingFromSpec('f-invoices', invoices)],
      })
      assert.equal(decision.isDuplicate, false)
    })

    test('origin-wide CORS findings still collapse on the same host', async () => {
      const corsA = { kind: 'http_chain', origin, title: 'CORS reflection on /a', cwe: 'CWE-942', category: 'cors-client-side', severity: 'medium' }
      const corsB = { kind: 'http_chain', origin, title: 'CORS reflection on /b', cwe: 'CWE-942', category: 'cors-client-side', severity: 'low' }
      const decision = await evaluateSubmissionDedupe({
        candidate: candidateFromSpec(corsB),
        existingFindings: [existingFromSpec('f-cors', corsA)],
      })
      assert.equal(decision.isDuplicate, true)
    })
  })

  describe('store chain dedupe', () => {
    test('distinct fingerprints stay distinct rows; origin-wide classes still collapse', t => {
      const dir = mkdtempSync(join(tmpdir(), 'kovo-integrate-dedupe-'))
      t.after(() => rmSync(dir, { recursive: true, force: true }))
      const storage = new Store(dir)
      t.after(() => storage.close())

      const { id: projectId } = storage.createProject({
        requestId: randomUUID(), name: 'dedupe', seeds: [origin], environment: 'public',
      })
      const { id: runId } = storage.createRun({
        requestId: randomUUID(), projectId, goal: 'dedupe', sourceMode: 'public',
        capabilityTier: 2, budgetUsd: 1, budgetRequests: 10, maxRpsPerOrigin: 10, workerConcurrency: 1, workerMaxTurns: 5,
      })
      storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
      const discovered = storage.run(runId)
      storage.command({
        requestId: randomUUID(), runId, action: 'scope', expectedScopeRevision: 0,
        assetIds: discovered.candidates.map(c => c.id), consent: true,
      })
      const run = storage.run(runId)
      const asset = run.candidates[0]
      const worker = storage.makeWorker(run, 'investigation', asset, 'Dedupe', 'Verify dedupe')

      const makeConfirmedSpec = (findingId: string, pathAndQuery: string) => storage.createReplaySpec(
        storage.run(runId),
        worker,
        findingId,
        httpChainSpec(pathAndQuery) as never,
        [origin],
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
      ).id

      const finding = (over: Partial<Finding>): Finding => ({
        id: randomUUID(),
        origin,
        title: 'Object-level authorization',
        status: 'confirmed',
        severity: 'high',
        reason: 'Cross-tenant read.',
        remediation: 'Check ownership.',
        evidenceIds: ['ev-1'],
        scopeRevision: 1,
        findingKind: 'multi_step_chain',
        cwe: 'CWE-639',
        category: 'broken-access-control',
        ...over,
      })

      const invoicesHash = computeFindingFingerprint({ origin, cwe: 'CWE-639', endpoint: '/api/invoices/1', method: 'GET', param: 'id' }).hash
      const ordersHash = computeFindingFingerprint({ origin, cwe: 'CWE-639', endpoint: '/api/orders/1', method: 'GET', param: 'id' }).hash
      const invoicesFinding = finding({ fingerprintHash: invoicesHash })
      const ordersFinding = finding({ fingerprintHash: ordersHash })
      const invoices = storage.upsertChainFinding(run, asset.id, invoicesFinding, makeConfirmedSpec(invoicesFinding.id, '/api/invoices/1'), [origin])
      const orders = storage.upsertChainFinding(run, asset.id, ordersFinding, makeConfirmedSpec(ordersFinding.id, '/api/orders/1'), [origin])
      assert.notEqual(orders.id, invoices.id, 'two BOLA routes must remain distinct rows')

      const corsHashA = computeFindingFingerprint({ origin, cwe: 'CWE-942', endpoint: '/a' }).hash
      const corsHashB = computeFindingFingerprint({ origin, cwe: 'CWE-942', endpoint: '/b' }).hash
      const corsAFinding = finding({ fingerprintHash: corsHashA, cwe: 'CWE-942', category: 'cors-client-side', title: 'CORS on /a' })
      const corsA = storage.upsertChainFinding(run, asset.id, corsAFinding, makeConfirmedSpec(corsAFinding.id, '/a'), [origin])
      const corsB = storage.upsertChainFinding(run, asset.id, finding({
        fingerprintHash: corsHashB, cwe: 'CWE-942', category: 'cors-client-side', title: 'CORS on /b', status: 'pending',
      }), 'spec-4', [origin])
      assert.equal(corsB.id, corsA.id, 'origin-wide CORS findings collapse on one host')

      const chainRows = storage.runDetail(runId).findings.filter(f => f.findingKind === 'multi_step_chain')
      assert.equal(chainRows.length, 3)
    })
  })

  describe('report-level chain dedupe', () => {
    test('fingerprints separate routes; origin-wide classes collapse', () => {
      const base: Finding = {
        id: 'f1', origin, title: 'Object-level authorization', status: 'confirmed', severity: 'high',
        reason: 'r', remediation: 'r', evidenceIds: ['e'], scopeRevision: 1, findingKind: 'multi_step_chain', cwe: 'CWE-639',
      }
      const distinct = deduplicateChainFindings([
        { ...base, id: 'f1', fingerprintHash: 'hash-a' },
        { ...base, id: 'f2', fingerprintHash: 'hash-b' },
      ])
      assert.equal(distinct.length, 2)

      const corsA: Finding = { ...base, id: 'c1', cwe: 'CWE-942', title: 'CORS /a' }
      const corsB: Finding = { ...base, id: 'c2', cwe: 'CWE-942', title: 'CORS /b' }
      assert.equal(chainFindingDedupKey(corsA), chainFindingDedupKey(corsB))
      assert.equal(deduplicateChainFindings([corsA, corsB]).length, 1)
    })

    test('structural duplicate checks stay quiet for distinct verbs and resolvers', () => {
      const decision = checkStructuralDuplicate(
        { origin, title: 'BOLA', cwe: 'CWE-639', category: 'broken-access-control', severity: 'high', endpoint: '/graphql', method: 'POST', graphqlField: 'order' },
        [{ id: 'x', origin, title: 'BOLA', status: 'confirmed', cwe: 'CWE-639', category: 'broken-access-control', severity: 'high', endpoint: '/graphql', method: 'POST', graphqlField: 'invoice' }],
      )
      assert.equal(decision.isDuplicate, false)
    })
  })
})

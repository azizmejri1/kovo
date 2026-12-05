/**
 * `floor-recipe-engine.ts` is a backward-compatible facade over cohesive sibling modules (`-tier1`,
 * `-results`, `-runner-support`, `-replay-steps`). These checks pin the facade's public surface, prove
 * every re-export is the very binding its sibling owns, and smoke the moved pure helpers through the facade.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/verify/floor/floor-recipe-engine.ts'
import type {
  BflaImpactAssessment,
  BuiltReplayReceipt,
  FloorRecipePlan,
  HttpChainAssertionEvidence,
  HttpChainDifferential,
  HttpChainProofStrength,
  LegacySpecRunnerContext,
  PersistedFloorRecipeArgs,
  PersistedFloorRecipeId,
  ReceiptCheckInput,
  ReceiptGateCheck,
  ReceiptGateResult,
  RetestFailureReason,
  RetestHealthAssessment,
  RetestHealthCode,
} from '../src/server/verify/floor/floor-recipe-engine.ts'
import * as tier1 from '../src/server/verify/floor/floor-recipe-engine-tier1.ts'
import * as results from '../src/server/verify/floor/floor-recipe-engine-results.ts'
import * as runnerSupport from '../src/server/verify/floor/floor-recipe-engine-runner-support.ts'
import * as replaySteps from '../src/server/verify/floor/floor-recipe-engine-replay-steps.ts'
import type { ReplayStep } from '../src/replay-spec.ts'

/** Compile-time pin: every public type stays importable from the facade (erased at runtime). */
export type FloorRecipeEngineFacadeTypes = [
  BflaImpactAssessment,
  BuiltReplayReceipt,
  FloorRecipePlan,
  HttpChainAssertionEvidence,
  HttpChainDifferential,
  HttpChainProofStrength,
  LegacySpecRunnerContext,
  PersistedFloorRecipeArgs,
  PersistedFloorRecipeId,
  ReceiptCheckInput,
  ReceiptGateCheck,
  ReceiptGateResult,
  RetestFailureReason,
  RetestHealthAssessment,
  RetestHealthCode,
]

/** The pre-split engine's runtime export surface, byte-for-byte. */
const FACADE_VALUE_EXPORTS = [
  'CWE_TO_RECEIPT_CLASS',
  'RECEIPT_EXEMPT_HOST_SPEC_KINDS',
  'RETIRED_LEGACY_SPEC_KINDS',
  'RETIRED_LEGACY_SPEC_REASON',
  'SEVERITY_BY_CLASS',
  'applyTier1Gate',
  'authProtocolTier1Decision',
  'browserSessionSeam',
  'buildReplayReceipt',
  'cacheDifferentialDecision',
  'classifyHttpChainAssertion',
  'classifyRetestHealth',
  'defaultRequireControlNonError',
  'executeFloorRecipeById',
  'extractVariables',
  'hasDestructiveContent',
  'impactStepsFromStepsOut',
  'inconclusiveResult',
  'isReceiptExemptHostSpec',
  'isSuccessStatus',
  'isUnexpectedErrorStatus',
  'mutationBindingError',
  'proofReceiptMode',
  'rceWitnessDecision',
  'receiptVulnClassFor',
  'recipeRetestResult',
  'retestPersistedRecipe',
  'retiredFloorRecipeResult',
  'retiredLegacyResult',
  'runAuthProtocolProofRecipe',
  'runCacheDifferentialRecipe',
  'runRceProofRecipe',
  'runStaticAstProofRecipe',
  'stepToBrokerRequest',
  'summarizeExchange',
  'tier1HostSigner',
  'tier1PrimitiveForRecipe',
  'tier1TranscriptRecords',
]

/** Facade export -> owning sibling namespace (re-exports must be the identical binding). */
const SIBLING_OWNERS: ReadonlyArray<readonly [Record<string, unknown>, readonly string[]]> = [
  [
    tier1,
    [
      'cacheDifferentialDecision',
      'mutationBindingError',
      'rceWitnessDecision',
      'tier1HostSigner',
      'tier1PrimitiveForRecipe',
      'tier1TranscriptRecords',
    ],
  ],
  [results, ['SEVERITY_BY_CLASS', 'browserSessionSeam', 'recipeRetestResult']],
  [runnerSupport, ['runStaticAstProofRecipe']],
  [
    replaySteps,
    [
      'RETIRED_LEGACY_SPEC_KINDS',
      'RETIRED_LEGACY_SPEC_REASON',
      'defaultRequireControlNonError',
      'extractVariables',
      'inconclusiveResult',
      'isUnexpectedErrorStatus',
      'retiredFloorRecipeResult',
      'retiredLegacyResult',
      'stepToBrokerRequest',
    ],
  ],
]

describe('floor-recipe-engine module split facade', () => {
  test('facade runtime export surface is unchanged', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_VALUE_EXPORTS].sort())
  })

  test('facade re-exports are the identical bindings owned by the sibling modules', () => {
    const facadeExports = facade as unknown as Record<string, unknown>
    for (const [owner, names] of SIBLING_OWNERS) {
      for (const name of names) {
        assert.ok(name in owner, `${name} must be defined by its sibling module`)
        assert.equal(
          facadeExports[name],
          owner[name],
          `${name} must be re-exported, not re-implemented`,
        )
      }
    }
  })

  test('Tier-1 primitive selection and the host signer round-trip through the facade', () => {
    assert.equal(facade.tier1PrimitiveForRecipe('disclosure', 'idor'), 'access_differential')
    assert.equal(
      facade.tier1PrimitiveForRecipe('oob_callback', 'ssrf'),
      'oob_and_execution_witness',
    )
    assert.equal(
      facade.tier1PrimitiveForRecipe('persisted_mutation', 'mass_assignment'),
      'state_delta_and_conservation',
    )
    assert.equal(facade.tier1PrimitiveForRecipe('persisted_mutation', 'idor'), null)
    const signer = facade.tier1HostSigner()
    const signed = signer.sign({ id: 'x1', timestampMs: 1, status: 200 })
    assert.equal(signer.verify(signed), true)
    assert.equal(signer.verify({ ...signed, status: 201 }), false)
    assert.equal(
      facade.mutationBindingError({ body: { plan: 'pro' } }, { plan: 'free' }, { plan: 'pro' }),
      null,
    )
    assert.equal(
      facade.mutationBindingError({ body: { plan: 'pro' } }, { plan: 'pro' }, { plan: 'pro' }),
      'probe_value_not_newly_persisted',
    )
  })

  test('replay step helpers keep their request shaping and result projections', () => {
    assert.equal(facade.isUnexpectedErrorStatus(404), true)
    assert.equal(facade.isUnexpectedErrorStatus(404, 404), false)
    assert.equal(facade.isUnexpectedErrorStatus(403), false)
    assert.equal(facade.isUnexpectedErrorStatus(502, [500, 502]), false)
    const step = {
      id: 'p1',
      role: 'probe',
      description: 'probe',
      request: {
        origin: 'https://app.test',
        method: 'POST',
        pathAndQuery: '/items/{{item_id}}',
        persona: 'alice',
        session: 'a-very-long-session-name-for-jar',
        jsonBody: { id: '{{item_id}}' },
      },
    } as unknown as ReplayStep
    const req = facade.stepToBrokerRequest(
      step,
      { item_id: '42' },
      { replayJarPrefix: 'abcd1234', runId: 'run-1' },
    )
    assert.equal(req.pathAndQuery, '/items/42')
    assert.equal(req.body, JSON.stringify({ id: '42' }))
    assert.equal(req.headers?.['Content-Type'], 'application/json')
    assert.equal(req.sessionGroupRole, 'probe')
    assert.equal(req.runId, 'run-1')
    assert.ok(req.session && req.session.startsWith('rv-abcd1234-') && req.session.length <= 32)

    const vars: Record<string, string> = {}
    facade.extractVariables(
      {
        ...step,
        extract: [{ from: 'json', selector: '$.data[0].id', varName: 'first' }],
      } as unknown as ReplayStep,
      { body: JSON.stringify({ data: [{ id: 'row-7' }] }), status: 200, respHeaders: {} } as never,
      vars,
    )
    assert.deepEqual(vars, { first: 'row-7' })

    const retired = facade.retiredFloorRecipeResult('race_burst', 'race_burst', true)
    assert.equal(retired.verdict, 'inconclusive')
    assert.equal(retired.outcome.reason, facade.RETIRED_LEGACY_SPEC_REASON)
    assert.equal(
      (retired.evidencePayload.retestHealth as { code?: string }).code,
      'receipt_unbuildable',
    )
    assert.equal(facade.retiredLegacyResult('tls_audit', [], []).verdict, 'dismissed')
    assert.equal(facade.RETIRED_LEGACY_SPEC_KINDS.has('tls_audit'), true)
  })

  test('result helpers keep the severity table', () => {
    assert.equal(facade.SEVERITY_BY_CLASS.cross_tenant_write, 'critical')
    assert.equal(facade.SEVERITY_BY_CLASS.open_redirect, 'medium')
  })
})

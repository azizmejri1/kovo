/**
 * `core/dedup/dedupe.ts` is a facade over cohesive `dedupe-*.ts` sub-modules (types, structural
 * fingerprint matching, same-surface predicate, semantic judge). These tests pin the
 * backward-compatible runtime surface (same keys, identical re-exported bindings) and walk the
 * moved structural / semantic / veto paths once through the facade.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/core/dedup/dedupe.ts'
import type { DedupeCandidate, ExistingFindingRef } from '../src/server/core/dedup/dedupe.ts'
import * as sameFinding from '../src/server/core/dedup/dedupe-same-finding.ts'
import * as semantic from '../src/server/core/dedup/dedupe-semantic.ts'
import * as structural from '../src/server/core/dedup/dedupe-structural.ts'
import * as fingerprint from '../src/server/core/dedup/finding-fingerprint.ts'

const ORIGIN = 'https://app.example.test'

function candidate(overrides: Partial<DedupeCandidate> = {}): DedupeCandidate {
  return {
    origin: ORIGIN,
    title: 'Object-level authorization bypass',
    cwe: 'CWE-639',
    severity: 'medium',
    endpoint: '/api/orders/42',
    method: 'GET',
    ...overrides,
  }
}

function existing(overrides: Partial<ExistingFindingRef> = {}): ExistingFindingRef {
  return {
    id: 'f-1',
    origin: ORIGIN,
    title: 'Object-level authorization bypass',
    status: 'confirmed',
    cwe: 'CWE-639',
    severity: 'medium',
    endpoint: '/api/orders/7',
    method: 'GET',
    ...overrides,
  }
}

describe('dedupe facade surface', () => {
  test('exports exactly the pre-split runtime symbols', () => {
    assert.deepEqual(Object.keys(facade).sort(), [
      'ORIGIN_WIDE_CWE_KEYS',
      'checkStructuralDuplicate',
      'computeFindingFingerprint',
      // C24: shared with captured-wire-vault path-entity-id extraction (single safe-decode primitive).
      'decodeURIComponentSafe',
      'evaluateSubmissionDedupe',
      'extractGraphqlRootField',
      'extractSpecDedupeFields',
      'findNearbyFindings',
      'isOriginWideCwe',
      'judgeSemanticDuplicate',
      'normalizeCwe',
      'normalizeEndpointTemplate',
      'normalizeHandlerRef',
      'normalizeMutatedInput',
      'normalizeOrigin',
      'sameFindingPredicate',
      'severityRank',
    ])
  })

  test('re-exports the sub-module bindings by identity', () => {
    assert.strictEqual(facade.checkStructuralDuplicate, structural.checkStructuralDuplicate)
    assert.strictEqual(facade.severityRank, structural.severityRank)
    assert.strictEqual(facade.sameFindingPredicate, sameFinding.sameFindingPredicate)
    assert.strictEqual(facade.judgeSemanticDuplicate, semantic.judgeSemanticDuplicate)
    assert.strictEqual(facade.ORIGIN_WIDE_CWE_KEYS, fingerprint.ORIGIN_WIDE_CWE_KEYS)
    assert.strictEqual(facade.normalizeEndpointTemplate, fingerprint.normalizeEndpointTemplate)
  })
})

describe('dedupe moved paths through the facade', () => {
  test('structural match collapses templated ids and upgrades on higher severity', () => {
    const result = facade.checkStructuralDuplicate(candidate({ severity: 'high' }), [existing()])
    assert.equal(result.isDuplicate, true)
    assert.equal(result.duplicateOfId, 'f-1')
    assert.equal(result.shouldUpgrade, true)
  })

  test('structural precedence prefers confirmed over pending and skips dismissed rows', () => {
    const rows = [
      existing({ id: 'f-dismissed', status: 'dismissed' }),
      existing({ id: 'f-pending', status: 'pending', severity: 'critical' }),
      existing({ id: 'f-confirmed', status: 'confirmed', severity: 'low' }),
    ]
    assert.equal(facade.checkStructuralDuplicate(candidate(), rows).duplicateOfId, 'f-confirmed')
  })

  test('same-surface predicate vetoes method and mutation conflicts', () => {
    assert.equal(facade.sameFindingPredicate(candidate(), existing()), true)
    assert.equal(facade.sameFindingPredicate(candidate({ method: 'DELETE' }), existing()), false)
    const header = candidate({ mutated: { kind: 'header', name: 'x-tenant' } })
    const param = existing({ mutated: { kind: 'param', name: 'id' } })
    const evaluation = sameFinding.evaluateSameFindingPredicate(header, param)
    assert.equal(evaluation.allowed, false)
    assert.equal(evaluation.reason, 'mutation_conflict')
  })

  test('semantic judge vetoes an LLM merge onto a distinct sibling', async () => {
    const sibling = existing({ id: 'f-sib', endpoint: '/api/invoices/7' })
    const llm = async () =>
      JSON.stringify({
        isDuplicate: true,
        duplicateOfId: 'f-sib',
        shouldUpgrade: false,
        rationale: 'same',
      })
    const result = await facade.judgeSemanticDuplicate(candidate(), [sibling], llm)
    assert.equal(result.isDuplicate, false)
    assert.equal(result.usedLlm, true)
    assert.equal(result.vetoedDuplicateOfId, 'f-sib')
    assert.equal(result.vetoReason, 'endpoint_mismatch')
  })

  test('semantic judge falls back deterministically on malformed LLM output', async () => {
    const result = await facade.judgeSemanticDuplicate(
      candidate(),
      [existing()],
      async () => 'not json',
    )
    assert.equal(result.usedLlm, false)
    assert.equal(result.isDuplicate, true)
    assert.equal(result.duplicateOfId, 'f-1')
  })

  test('evaluateSubmissionDedupe records the sibling veto on accept', async () => {
    const sibling = existing({ id: 'f-sib', endpoint: '/api/invoices/7' })
    const llmCall = async () =>
      JSON.stringify({
        isDuplicate: true,
        duplicateOfId: 'f-sib',
        shouldUpgrade: false,
        rationale: 'same',
      })
    const decision = await facade.evaluateSubmissionDedupe({
      candidate: candidate(),
      existingFindings: [sibling],
      llmCall,
    })
    assert.equal(decision.action, 'accept')
    assert.equal(decision.stage, 'none')
    assert.equal(decision.siblingOfId, 'f-sib')
    assert.equal(decision.vetoReason, 'endpoint_mismatch')
  })
})

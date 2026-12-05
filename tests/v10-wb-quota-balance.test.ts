/**
 * v10 Stream 2: white-box route-bound-first dossier ranking.
 *
 * Locks the deterministic-first comparator: route-bound dossiers lead unbound ones within the same evidence +
 * severity band, while severity and evidence tier still dominate route binding. (The sharded-auditor cap / balanced
 * quota selection these guards originally covered was retired with the WB-3 LLM pre-pass.)
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { CodeGuidedHypothesis } from '../src/server/engine/whitebox-dossiers.ts'
import { compareDossiersDeterministicFirst, isRouteBoundDossier } from '../src/server/engine/whitebox-hypothesis-selection.ts'

type Source = CodeGuidedHypothesis['evidenceSource']

function dossier(id: string, evidenceSource: Source, over: Partial<CodeGuidedHypothesis> = {}): CodeGuidedHypothesis {
  return {
    id, summary: `lead ${id}`, appId: 'acme/web', evidenceSource, priority: 90, file: `src/${id}.ts`, line: 1,
    method: 'POST', pathTemplate: `/api/${id}`, ...over,
  } as CodeGuidedHypothesis
}
const obligation = (i: number, over: Partial<CodeGuidedHypothesis> = {}): CodeGuidedHypothesis =>
  dossier(`dao${i}`, 'data_access_obligation', { priority: 94, ...over })
const rbacLead = (i: number): CodeGuidedHypothesis =>
  dossier(`rbac${i}`, 'sibling_diff', { priority: 90, anomalyKind: 'intra_tenant_rbac_bfla', rolePremise: { kind: 'sibling_handler_premise' } as unknown as CodeGuidedHypothesis['rolePremise'] })

// ---- route-bound-first ranking ------------------------------------------------------------------------------------

test('comparator: route-bound dossiers strictly lead unbound ones within the same evidence + severity band', () => {
  const unbound = obligation(1, { method: undefined, pathTemplate: undefined, priority: 99 })
  const bound = obligation(2, { priority: 97 }) // same severity band (>= 97), lower priority
  assert.equal(isRouteBoundDossier(bound), true)
  assert.equal(isRouteBoundDossier(unbound), false)
  assert.equal(isRouteBoundDossier(obligation(3, { method: 'GET', pathTemplate: '' })), false, 'empty template is unbound')
  assert.deepEqual([unbound, bound].sort(compareDossiersDeterministicFirst).map(h => h.id), ['dao2', 'dao1'])
  // Severity still dominates route binding; evidence tier still dominates both.
  const boundLow = obligation(4, { severity: 'low' } as Partial<CodeGuidedHypothesis>)
  const unboundHigh = obligation(5, { method: undefined, pathTemplate: undefined, severity: 'high' } as Partial<CodeGuidedHypothesis>)
  assert.deepEqual([boundLow, unboundHigh].sort(compareDossiersDeterministicFirst).map(h => h.id), ['dao5', 'dao4'])
  const unboundObl = obligation(6, { method: undefined, pathTemplate: undefined })
  assert.deepEqual([rbacLead(1), unboundObl].sort(compareDossiersDeterministicFirst).map(h => h.id), ['dao6', 'rbac1'])
})

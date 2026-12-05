/**
 * `src/server/verify/inline/exec-verify.ts` module split: the facade keeps re-exporting the exact
 * sibling bindings (no wrapper drift), and `ExecVerifier` methods whose bodies moved into sibling
 * modules still delegate to the host's storage with unchanged early-exit behavior.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import * as facade from '../src/server/verify/inline/exec-verify.ts'
import { ExecVerifier, type ExecVerifyHost } from '../src/server/verify/inline/exec-verify.ts'
import * as identity from '../src/server/verify/inline/exec-verify-finding-identity.ts'
import * as findingStore from '../src/server/verify/inline/exec-verify-finding-store.ts'
import type { Candidate, Finding } from '../src/domain.ts'
import type { EvidenceReview } from '../src/server/evidence-checks.ts'
import type { Run } from '../src/server/store.ts'

type QueryResult = { all: () => unknown[]; get: () => unknown }

function fakeStorage(opts: { rows?: unknown[]; row?: unknown; runThrows?: boolean } = {}) {
  const calls: Array<{ op: string; args: unknown[] }> = []
  const query: QueryResult = { all: () => opts.rows ?? [], get: () => opts.row }
  const storage = {
    db: { select: () => ({ from: () => ({ where: () => query }) }) },
    run: (runId: string) => {
      calls.push({ op: 'run', args: [runId] })
      if (opts.runThrows) throw new Error('store closed')
      return { id: runId, status: 'finalizing' }
    },
    updateProposedFinding: (...args: unknown[]) => {
      calls.push({ op: 'updateProposedFinding', args })
      return {}
    },
    upsertFindingRecord: (record: unknown) => {
      calls.push({ op: 'upsertFindingRecord', args: [record] })
    },
    findingsRepo: {
      resolveRunOriginPolicy: () => {
        calls.push({ op: 'resolveRunOriginPolicy', args: [] })
        return undefined
      },
    },
  }
  return { storage, calls }
}

function verifierWith(storage: unknown, approved = new Set<string>()): ExecVerifier {
  const host = { storage, approvedOriginsSet: () => approved } as unknown as ExecVerifyHost
  return new ExecVerifier(host)
}

const RUN = {
  id: 'run-split',
  goalRevision: 1,
  scopeRevision: 2,
  candidates: [],
  approved: [],
} as unknown as Run

describe('exec-verify facade re-exports', () => {
  test('finding-identity and OOB spec matching resolve to the sibling bindings', () => {
    const pairs: Array<[unknown, unknown]> = [
      [facade.agentProofAttribution, identity.agentProofAttribution],
      [facade.bindConfirmedFindingIdentity, identity.bindConfirmedFindingIdentity],
      [facade.cweFamilyForReceiptClass, identity.cweFamilyForReceiptClass],
      [facade.deriveSeverityBandForClass, identity.deriveSeverityBandForClass],
      [facade.extractSpecEndpointAndMethod, identity.extractSpecEndpointAndMethod],
      [facade.isLiveRuntimeVerificationRun, identity.isLiveRuntimeVerificationRun],
      [facade.probeCanaryClass, identity.probeCanaryClass],
      [facade.replayUnclassifiedConfirmationNote, identity.replayUnclassifiedConfirmationNote],
      [facade.findOobMatchingReplaySpec, findingStore.findOobMatchingReplaySpec],
    ]
    for (const [fromFacade, fromSibling] of pairs) assert.equal(fromFacade, fromSibling)
  })

  test('re-exported helpers keep their behavior', () => {
    assert.equal(facade.deriveSeverityBandForClass({ receiptVulnClass: 'open_redirect' }), 'medium')
    assert.deepEqual(facade.probeCanaryClass('xxe:general_entity (https://app.test)'), {
      vulnClass: 'xxe',
      origin: 'https://app.test',
      param: null,
    })
    const live = { capabilityTier: 1, sourceMode: 'public' } as const
    assert.equal(facade.isLiveRuntimeVerificationRun(live, true), true)
    assert.equal(
      facade.isLiveRuntimeVerificationRun({ ...live, sourceMode: 'prepared' }, true),
      false,
    )
  })
})

describe('ExecVerifier delegation to split modules', () => {
  test('convertOobPromotions keeps its early exits (no promotions, closed store, non-running run)', () => {
    const { storage, calls } = fakeStorage({ runThrows: true })
    const verifier = verifierWith(storage)
    assert.equal(verifier.convertOobPromotions(RUN.id, []), 0)
    assert.equal(calls.length, 0, 'empty promotions never touch storage')
    const promotions = [{}] as unknown as Parameters<ExecVerifier['convertOobPromotions']>[1]
    assert.equal(verifier.convertOobPromotions(RUN.id, promotions), 0)
    const idle = fakeStorage()
    assert.equal(verifierWith(idle.storage).convertOobPromotions(RUN.id, promotions), 0)
    assert.deepEqual(
      idle.calls.map(c => c.op),
      ['run'],
    )
  })

  test('persistReceiptFinding refuses origins without an approved asset', () => {
    const { storage, calls } = fakeStorage()
    const input = { origin: 'https://other.test' } as Parameters<
      ExecVerifier['persistReceiptFinding']
    >[1]
    assert.equal(verifierWith(storage).persistReceiptFinding(RUN, input), false)
    assert.equal(calls.length, 0)
  })

  test('restoreSupersededDependents and baselineFinding read through the host storage', () => {
    const row = { id: 'baseline-row' }
    const { storage, calls } = fakeStorage({ rows: [], row })
    const verifier = verifierWith(storage)
    const restore = (
      verifier as unknown as {
        restoreSupersededDependents: (run: Run, findingId: string) => string[]
      }
    ).restoreSupersededDependents.bind(verifier)
    assert.deepEqual(restore(RUN, 'finding-1'), [])
    assert.equal(calls.length, 0, 'no dependents → no origin-policy lookup or updates')
    const review = { rule: { id: 'hsts' }, coverage: { caseId: 'c1' } } as unknown as EvidenceReview
    assert.equal(verifier.baselineFinding(RUN, { id: 'a1' } as Candidate, review), row)
  })

  test('saveBaselineFinding persists the verification-class mapping', () => {
    const { storage, calls } = fakeStorage()
    const review = {
      rule: { id: 'hsts', title: 'HSTS', category: 'misconfig-exposure', cwe: 'CWE-319' },
      coverage: { caseId: 'c1', expected: 'x', observed: 'y' },
    } as unknown as EvidenceReview
    const asset = { id: 'a1', origin: 'https://app.test' } as Candidate
    const status: Finding['status'] = 'inconclusive'
    verifierWith(storage).saveBaselineFinding(
      RUN,
      asset,
      review,
      status,
      'no record',
      ['ev1'],
      'f1',
    )
    const [call] = calls
    assert.equal(call?.op, 'upsertFindingRecord')
    const record = call?.args[0] as Record<string, unknown> & { finding: Finding }
    assert.equal(record.verificationClass, 'open_proof_gap')
    assert.equal(record.existingId, 'f1')
    assert.equal(record.finding.title, 'HSTS could not be assessed')
    assert.equal(record.finding.scopeRevision, 2)
  })
})

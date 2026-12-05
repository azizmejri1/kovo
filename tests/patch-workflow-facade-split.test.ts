/**
 * Patch-workflow facade split: the facade keeps its exact runtime export surface, binds the split stages'
 * host port to the confirmation-kernel primitives at load, and the moved proof-artifact helpers behave
 * identically through the facade.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as facade from '../src/server/remediation/patch-workflow.ts'
import type { CompositePatchRetestProof } from '../src/server/remediation/patch-workflow.ts'
import { patchWorkflowHost } from '../src/server/remediation/patch-workflow-types.ts'
import {
  compositeProofReceiptSchema,
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  verifyHostRecordSignature,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { hasVaultScrubbedToken } from '../src/server/host-fact-log.ts'
import { assessRetestHealth } from '../src/server/retest-health.ts'

const FACADE_VALUE_EXPORTS = [
  'buildUnifiedDiffFromSnippet',
  'computeCompositeRetestProofDigest',
  'copyRepoTreeWithoutSymlinks',
  'deriveGate6EnvelopeTrust',
  'detectUnconditionalCallerBreak',
  'extractFocusedFileContext',
  'generateAndReviewPatch',
  'retestCompositeChainPatch',
  'runPatchAuthor',
  'runPatchReviewer',
  'summarizeCompositePatchClosure',
  'synthesizeGate6BaselineCaller',
  'toPortablePatchRetestProof',
  'verifyCompositePatchRetestProofIntegrity',
  'verifyPatchApplicability',
  'verifyStaticAstPostPatch',
]

test('patch-workflow facade keeps its exact runtime export surface', () => {
  assert.deepEqual(Object.keys(facade).sort(), [...FACADE_VALUE_EXPORTS].sort())
  for (const name of FACADE_VALUE_EXPORTS)
    assert.equal(typeof (facade as Record<string, unknown>)[name], 'function', name)
})

test('loading the facade binds the host port to the confirmation-kernel primitives', () => {
  const port = patchWorkflowHost()
  assert.equal(port.sha256Hex, sha256Hex)
  assert.equal(port.signHostRecord, signHostRecord)
  assert.equal(port.verifyHostRecordSignature, verifyHostRecordSignature)
  assert.equal(port.compositeProofReceiptSchema, compositeProofReceiptSchema)
  assert.equal(port.verifyCompositeReceipt, verifyCompositeReceipt)
  assert.equal(port.hasVaultScrubbedToken, hasVaultScrubbedToken)
  assert.equal(port.assessRetestHealth, assessRetestHealth)
})

test('facade-owned classifiers answer through the host port', () => {
  const port = patchWorkflowHost()
  assert.match(
    port.detectHttpPreconditionDrift({
      status: 405,
      body: '',
      isTerminalHop: false,
      hopIndex: 0,
    }) ?? '',
    /405/,
  )
  assert.equal(
    port.detectHttpPreconditionDrift({ status: 200, body: '', isTerminalHop: true, hopIndex: 2 }),
    null,
  )
  const entry = {
    exchangeId: 'ex-1',
    origin: 'http://127.0.0.1:1',
    entityId: 'ent-42',
    step: { pathAndQuery: '/items/ent-42' },
  } as unknown as HostTranscriptEntry
  assert.equal(port.entryHasToken(entry, 'ent-42', false), true)
  assert.equal(port.entryHasToken(entry, 'ent-99', false), false)
  assert.deepEqual(port.buildActorDescriptor({ personas: new Map() } as never, null), {
    handle: null,
    role: null,
    tenant: null,
    auth: 'unknown',
    sameSite: null,
  })
})

test('moved proof-artifact helpers keep digest integrity, portability and closure accounting', () => {
  const base: Omit<CompositePatchRetestProof, 'proofSha256'> = {
    schemaVersion: 1,
    retestId: 'rt-1',
    chainId: 'chain-1',
    terminalVulnClass: 'idor',
    terminalHopId: 'h2',
    verdict: 'fixed',
    patchClosed: true,
    patchBrokeHopId: 'h2',
    brokeCausalEdge: null,
    brokeReason: 'blocked',
    benignPrefixHops: ['h1'],
    topoOrder: ['h1', 'h2'],
    hopResults: [],
    exchangeIds: ['ex-1'],
    summary: 'Fixed',
    testedAt: '2026-12-04T00:00:00.000Z',
  }
  const proof: CompositePatchRetestProof = {
    ...base,
    proofSha256: facade.computeCompositeRetestProofDigest(base),
  }
  assert.match(proof.proofSha256, /^[0-9a-f]{64}$/)
  assert.equal(facade.verifyCompositePatchRetestProofIntegrity(proof), true)
  assert.equal(
    facade.verifyCompositePatchRetestProofIntegrity({ ...proof, summary: 'tampered' }),
    false,
  )
  assert.equal(facade.toPortablePatchRetestProof(proof).verdict, 'fixed')
  assert.equal(
    facade.toPortablePatchRetestProof({ ...proof, verdict: 'still_vulnerable' }).verdict,
    'reproduced',
  )
  const summary = facade.summarizeCompositePatchClosure([
    proof,
    { ...proof, verdict: 'inconclusive' },
  ])
  assert.deepEqual(summary, {
    total: 2,
    fixed: 1,
    stillVulnerable: 0,
    inconclusive: 1,
    preconditionChanged: 0,
    closureRate: 0.5,
    meetsM4ClosureGate: false,
  })
})
